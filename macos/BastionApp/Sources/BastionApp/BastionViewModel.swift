import AppKit
import Foundation
import Observation

@MainActor
@Observable
final class BastionViewModel {
    var currentDirectory: URL = FileManager.default.homeDirectoryForCurrentUser
    var scanReport: VaultScanReportDTO?
    var providers: [ProviderInventoryItemDTO] = []
    var activeSessions: [SessionSnapshotDTO] = []
    var selectedEntry: ScannedEntryDTO?
    var errorMessage: String?
    var statusNotice: String?
    var isLoadingDirectory: Bool = false
    var showInitVaultSheet: Bool = false
    var showManageKeysSheet: Bool = false
    var showGoToFolderSheet: Bool = false
    var isRekeyingVault: Bool = false
    var recoveryGuide: RecoveryGuideDTO?
    var hardwarePromptSession: SessionSnapshotDTO?
    var guiGnupgStatus: GuiGnupgStatusDTO?
    static let allowedAutoLockMinutes = [1, 5, 15]
    private static let autoLockDefaultsKey = "bastion.tokenAutoLockMinutes"

    var connectedCardAid: String?
    var liveProviderStatus: ProviderStatusDTO?
    var isTokenUnlocked: Bool = false
    var autoLockRemainingSeconds: Int? = nil
    var autoLockMinutes: Int = {
        let saved = UserDefaults.standard.integer(forKey: "bastion.tokenAutoLockMinutes")
        return [1, 5, 15].contains(saved) ? saved : 5
    }()

    private var backStack: [URL] = []
    private var forwardStack: [URL] = []
    private var pollingTasks: [String: Task<Void, Never>] = [:]
    private var hasBootstrapped: Bool = false
    private var directoryLoadGeneration: UInt64 = 0
    private var directoryLoadTask: Task<Void, Never>?
    private var tokenMonitor: HardwareTokenMonitor?
    private var tokenSettleTask: Task<Void, Never>?
    private var autoLockCountdownTask: Task<Void, Never>?

    var canGoBack: Bool { !backStack.isEmpty }
    var canGoForward: Bool { !forwardStack.isEmpty }

    var favorites: [(name: String, icon: String, url: URL)] {
        let fm = FileManager.default
        let home = fm.homeDirectoryForCurrentUser
        return [
            ("Home", "house", home),
            ("Desktop", "menubar.dock.rectangle", home.appendingPathComponent("Desktop")),
            ("Documents", "doc.text", home.appendingPathComponent("Documents")),
            ("Downloads", "arrow.down.circle", home.appendingPathComponent("Downloads")),
        ]
    }

    func bootstrap(initialOpenURLs: [URL] = []) {
        guard !hasBootstrapped else { return }
        hasBootstrapped = true

        NSApplication.shared.setActivationPolicy(.regular)
        NSApplication.shared.activate(ignoringOtherApps: true)

        var fileToOpenAfterBootstrap: String? = nil
        if let first = initialOpenURLs.first {
            var isDir: ObjCBool = false
            if FileManager.default.fileExists(atPath: first.path, isDirectory: &isDir) {
                if isDir.boolValue {
                    currentDirectory = first.standardizedFileURL
                } else {
                    currentDirectory = first.deletingLastPathComponent().standardizedFileURL
                    if first.pathExtension.lowercased() == "bastion" {
                        fileToOpenAfterBootstrap = first.path
                    }
                }
            }
        } else if let initialURL = Self.resolveStartupDirectoryArgument() {
            currentDirectory = initialURL
        }

        refreshProviders()
        refreshPinentryStatus()
        loadDirectory(currentDirectory, pushHistory: false)
        refreshTokenPresenceOnly()
        tokenMonitor = HardwareTokenMonitor { [weak self] in
            self?.handleHardwareTokenEvent()
        }
        if let encryptedFilePath = fileToOpenAfterBootstrap {
            openEncryptedFile(encryptedFilePath)
        }
        Task.detached {
            let guide = try? BastionBridge.disasterRecoveryGuide()
            await MainActor.run {
                self.recoveryGuide = guide
            }
        }
    }

    private static func resolveStartupDirectoryArgument() -> URL? {
        guard let arg = CommandLine.arguments.dropFirst().first(where: { !$0.hasPrefix("-") }) else {
            return nil
        }
        return resolveFolderURL(from: arg)
    }

    static func resolveFolderURL(from rawPath: String) -> URL? {
        let trimmed = rawPath.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        let expanded = NSString(string: trimmed).expandingTildeInPath
        let url: URL
        if expanded.hasPrefix("/") {
            url = URL(fileURLWithPath: expanded).standardizedFileURL
        } else {
            let cwd = URL(fileURLWithPath: FileManager.default.currentDirectoryPath)
            url = cwd.appendingPathComponent(expanded).standardizedFileURL
        }
        var isDir: ObjCBool = false
        guard FileManager.default.fileExists(atPath: url.path, isDirectory: &isDir) else {
            return nil
        }
        return isDir.boolValue ? url : url.deletingLastPathComponent()
    }

    func openFolderPanel() {
        let panel = NSOpenPanel()
        panel.canChooseDirectories = true
        panel.canChooseFiles = false
        panel.allowsMultipleSelection = false
        panel.showsHiddenFiles = true
        panel.directoryURL = currentDirectory
        panel.prompt = "Open Folder"
        if panel.runModal() == .OK, let selected = panel.url {
            navigate(to: selected)
        }
    }

    func navigateToPathString(_ rawPath: String) -> Bool {
        guard let url = Self.resolveFolderURL(from: rawPath) else {
            errorMessage = "Folder not found: \(rawPath)"
            return false
        }
        navigate(to: url)
        return true
    }

    func handleOpenURLs(_ urls: [URL]) {
        guard let first = urls.first else { return }
        var isDir: ObjCBool = false
        guard FileManager.default.fileExists(atPath: first.path, isDirectory: &isDir) else {
            return
        }
        if isDir.boolValue {
            navigate(to: first)
        } else {
            navigate(to: first.deletingLastPathComponent())
            if first.pathExtension.lowercased() == "bastion" {
                openEncryptedFile(first.path)
            }
        }
    }

    private func formatError(_ raw: String) -> String {
        if raw.contains("No pinentry") || raw.contains("Inappropriate ioctl for device") {
            return raw + " (Tip: run `brew install pinentry-mac` and configure `pinentry-program /opt/homebrew/bin/pinentry-mac` in ~/.gnupg/gpg-agent.conf for GUI PIN prompts outside Terminal.)"
        }
        return raw
    }

    func navigate(to url: URL) {
        loadDirectory(url, pushHistory: true)
    }

    func goBack() {
        guard let prev = backStack.popLast() else { return }
        forwardStack.append(currentDirectory)
        loadDirectory(prev, pushHistory: false)
    }

    func goForward() {
        guard let next = forwardStack.popLast() else { return }
        backStack.append(currentDirectory)
        loadDirectory(next, pushHistory: false)
    }

    func goUp() {
        let parent = currentDirectory.deletingLastPathComponent()
        if parent.path != currentDirectory.path {
            navigate(to: parent)
        }
    }

    func loadDirectory(_ url: URL, pushHistory: Bool) {
        let normalized = url.standardizedFileURL
        let changingDirectory = normalized != currentDirectory.standardizedFileURL
        if pushHistory && changingDirectory {
            backStack.append(currentDirectory)
            forwardStack.removeAll()
        }
        if changingDirectory {
            selectedEntry = nil
            scanReport = nil
        }

        currentDirectory = normalized
        isLoadingDirectory = true
        errorMessage = nil

        directoryLoadTask?.cancel()
        directoryLoadGeneration &+= 1
        let expectedGeneration = directoryLoadGeneration

        let targetPath = normalized.path
        directoryLoadTask = Task.detached {
            do {
                let report = try BastionBridge.inspectDirectory(
                    path: targetPath,
                    recursive: false,
                    verifyHeaders: true
                )
                await MainActor.run {
                    guard self.directoryLoadGeneration == expectedGeneration, !Task.isCancelled else {
                        return
                    }
                    self.scanReport = report
                    self.liveProviderStatus = report.provider_status
                    self.isLoadingDirectory = false
                }
            } catch {
                await MainActor.run {
                    guard self.directoryLoadGeneration == expectedGeneration, !Task.isCancelled else {
                        return
                    }
                    self.errorMessage = error.localizedDescription
                    self.isLoadingDirectory = false
                }
            }
        }
    }

    func refresh() {
        refreshProviders()
        refreshPinentryStatus()
        loadDirectory(currentDirectory, pushHistory: false)
        refreshTokenPresenceOnly()
    }

    func handleHardwareTokenEvent() {
        tokenSettleTask?.cancel()
        // USB CCID / PC/SC enumeration takes ~150-600ms after physical insertion.
        // Run two debounced checks (300ms + 1100ms) per hardware event with zero idle polling.
        tokenSettleTask = Task { @MainActor [weak self] in
            try? await Task.sleep(nanoseconds: 300_000_000)
            guard !Task.isCancelled else { return }
            self?.refreshTokenPresenceOnly()
            try? await Task.sleep(nanoseconds: 800_000_000)
            guard !Task.isCancelled else { return }
            self?.refreshTokenPresenceOnly()
        }
    }

    func refreshTokenPresenceOnly() {
        // Never interrupt an active PIN / touch decryption or vault re-key handshake with SCD DISCONNECT.
        guard hardwarePromptSession == nil && !isRekeyingVault else { return }
        let dirPath = currentDirectory.path
        Task.detached {
            guard let snap = try? BastionBridge.checkTokenPresence(currentDir: dirPath) else {
                return
            }
            await MainActor.run {
                guard self.hardwarePromptSession == nil && !self.isRekeyingVault else { return }
                let wasConnected = self.connectedCardAid != nil
                let nowConnected = snap.connected_card_aid != nil
                self.connectedCardAid = snap.connected_card_aid
                self.liveProviderStatus = snap.vault_provider_status

                if !nowConnected && self.isTokenUnlocked {
                    self.lockTokenNow()
                }

                let hasHardwareStubs = self.providers.flatMap(\.keys).contains(where: \.hardware_backed)
                if !wasConnected && nowConnected && !hasHardwareStubs {
                    self.refreshProviders()
                }
            }
        }
    }

    func refreshProviders() {
        Task.detached {
            do {
                let list = try BastionBridge.listProviders()
                await MainActor.run {
                    self.providers = list
                }
            } catch {
                await MainActor.run {
                    self.errorMessage = error.localizedDescription
                }
            }
        }
    }

    func handleDoubleClick(_ entry: ScannedEntryDTO) {
        if entry.is_dir {
            navigate(to: URL(fileURLWithPath: entry.path))
            return
        }
        if entry.security.status == "encrypted" {
            openEncryptedFile(entry.path)
        } else {
            NSWorkspace.shared.open(URL(fileURLWithPath: entry.path))
        }
    }

    func encryptEntry(_ entry: ScannedEntryDTO) {
        let path = entry.path
        let isDir = entry.is_dir
        Task.detached {
            do {
                _ = try BastionBridge.encryptPath(path: path, recursive: isDir, keepPlaintext: false)
                await MainActor.run {
                    self.refresh()
                }
            } catch {
                await MainActor.run {
                    self.errorMessage = error.localizedDescription
                }
            }
        }
    }

    func openEncryptedFile(_ path: String, readOnly: Bool = false) {
        errorMessage = nil
        Task.detached {
            do {
                let sessionId = try BastionBridge.startOpenSession(
                    encryptedPath: path,
                    appName: nil,
                    readOnly: readOnly
                )
                await MainActor.run {
                    self.startPollingSession(sessionId)
                }
            } catch {
                await MainActor.run {
                    self.errorMessage = error.localizedDescription
                }
            }
        }
    }

    func closeSession(_ sessionId: String) {
        Task.detached {
            try? BastionBridge.closeSession(sessionId: sessionId)
        }
    }

    func setAutoLockMinutes(_ minutes: Int) {
        let valid = Self.allowedAutoLockMinutes.contains(minutes) ? minutes : 5
        UserDefaults.standard.set(valid, forKey: Self.autoLockDefaultsKey)
        autoLockMinutes = valid
        syncAutoLockTimerState(resetCountdownIfIdle: true)
    }

    func lockTokenNow() {
        guard hardwarePromptSession == nil && !isRekeyingVault else { return }
        autoLockCountdownTask?.cancel()
        autoLockCountdownTask = nil
        isTokenUnlocked = false
        autoLockRemainingSeconds = nil
        Task.detached {
            try? BastionBridge.lockTokenSession()
        }
    }

    private func syncAutoLockTimerState(resetCountdownIfIdle: Bool = false) {
        guard isTokenUnlocked else {
            autoLockCountdownTask?.cancel()
            autoLockCountdownTask = nil
            autoLockRemainingSeconds = nil
            return
        }

        // Pause the idle auto-lock countdown while at least one encrypted file is open in RAM.
        if !activeSessions.isEmpty {
            autoLockCountdownTask?.cancel()
            autoLockCountdownTask = nil
            autoLockRemainingSeconds = nil
            return
        }

        if autoLockCountdownTask == nil || resetCountdownIfIdle {
            autoLockCountdownTask?.cancel()
            let totalSeconds = autoLockMinutes * 60
            autoLockRemainingSeconds = totalSeconds
            autoLockCountdownTask = Task { @MainActor [weak self] in
                while !Task.isCancelled {
                    try? await Task.sleep(nanoseconds: 1_000_000_000)
                    guard let self,
                          !Task.isCancelled,
                          self.isTokenUnlocked,
                          self.activeSessions.isEmpty
                    else {
                        return
                    }
                    let next = (self.autoLockRemainingSeconds ?? totalSeconds) - 1
                    if next <= 0 {
                        self.lockTokenNow()
                        return
                    }
                    self.autoLockRemainingSeconds = next
                }
            }
        }
    }

    func cancelAllBackgroundTasks() {
        autoLockCountdownTask?.cancel()
        autoLockCountdownTask = nil
        tokenMonitor?.stop()
        tokenMonitor = nil
        tokenSettleTask?.cancel()
        tokenSettleTask = nil
        directoryLoadTask?.cancel()
        directoryLoadTask = nil
        for (_, task) in pollingTasks {
            task.cancel()
        }
        pollingTasks.removeAll()
    }

    func submitSessionPin(sessionId: String, pin: String) {
        Task.detached {
            do {
                try BastionBridge.submitSessionPin(sessionId: sessionId, pin: pin)
            } catch {
                await MainActor.run {
                    self.errorMessage = error.localizedDescription
                }
            }
        }
    }

    func refreshPinentryStatus() {
        Task.detached {
            if let status = try? BastionBridge.guiGnupgStatus() {
                await MainActor.run {
                    self.guiGnupgStatus = status
                }
            }
        }
    }

    func initializeVault(
        name: String,
        keyId: String,
        cardSerial: String?,
        recoveryKeyId: String?,
        requireHardware: Bool,
        acknowledged: Bool
    ) {
        let req = InitVaultRequestDTO(
            directory: currentDirectory.path,
            name: name.isEmpty ? nil : name,
            provider_type: "yubikey-openpgp",
            key_id: keyId,
            require_hardware_token: requireHardware,
            card_serial: cardSerial?.isEmpty == true ? nil : cardSerial,
            recovery_key_id: recoveryKeyId?.isEmpty == true ? nil : recoveryKeyId,
            acknowledged_offline_backup: acknowledged,
            force: false
        )
        Task.detached {
            do {
                _ = try BastionBridge.initVault(req)
                await MainActor.run {
                    self.showInitVaultSheet = false
                    self.refresh()
                }
            } catch {
                await MainActor.run {
                    self.errorMessage = error.localizedDescription
                }
            }
        }
    }

    func rekeyCurrentVault(
        newPrimaryKeyId: String?,
        updateBackup: Bool,
        backupKeyId: String?,
        reencryptExistingFiles: Bool
    ) {
        let vaultPath = scanReport?.vault_root ?? currentDirectory.path
        let trimmedPrimary = newPrimaryKeyId?.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedBackup = backupKeyId?.trimmingCharacters(in: .whitespacesAndNewlines)
        let req = RekeyVaultRequestDTO(
            vault_path: vaultPath,
            new_primary_key_id: (trimmedPrimary?.isEmpty == false) ? trimmedPrimary : nil,
            new_primary_card_serial: nil,
            clear_primary_card_serial: false,
            update_backup_recipient: updateBackup,
            backup_key_id: (trimmedBackup?.isEmpty == false) ? trimmedBackup : nil,
            reencrypt_existing_files: reencryptExistingFiles
        )
        isRekeyingVault = true
        errorMessage = nil
        statusNotice = nil
        Task.detached {
            do {
                let report = try BastionBridge.rekeyVault(req)
                await MainActor.run {
                    self.isRekeyingVault = false
                    self.showManageKeysSheet = false
                    if report.files_rekeyed > 0 {
                        let usesHardware = self.connectedCardAid != nil
                            || (self.scanReport?.provider_type ?? "yubikey-openpgp") == "yubikey-openpgp"
                        if usesHardware {
                            self.isTokenUnlocked = true
                            self.syncAutoLockTimerState()
                        }
                    }
                    let backupLabel = report.backup_key_id.map { String($0.suffix(16)) } ?? "None"
                    if reencryptExistingFiles {
                        self.statusNotice = "Vault keys updated — \(report.files_rekeyed) file(s) re-encrypted in RAM (Backup Key: \(backupLabel))."
                    } else {
                        self.statusNotice = "Vault configuration updated (Backup Key: \(backupLabel)). Existing files were not re-encrypted."
                    }
                    self.refresh()
                }
            } catch {
                await MainActor.run {
                    self.isRekeyingVault = false
                    self.errorMessage = self.formatError(error.localizedDescription)
                }
            }
        }
    }

    func cleanupOrphanedMounts() {
        Task.detached {
            do {
                _ = try BastionBridge.cleanupOrphans(force: false)
            } catch {
                await MainActor.run {
                    self.errorMessage = error.localizedDescription
                }
            }
        }
    }

    private func startPollingSession(_ sessionId: String) {
        let task = Task { [weak self] in
            while !Task.isCancelled {
                let result: Result<SessionSnapshotDTO, Error> = await Task.detached {
                    Result { try BastionBridge.pollSession(sessionId: sessionId) }
                }.value

                guard let self else { return }
                switch result {
                case .success(let snap):
                    self.updateSession(snap)
                    let phase = snap.phase.phase
                    if phase == "completed" || phase == "failed" {
                        if phase == "failed", let msg = snap.phase.message {
                            self.errorMessage = self.formatError(msg)
                        }
                        self.pollingTasks.removeValue(forKey: sessionId)
                        self.refresh()
                        return
                    }
                case .failure(let err):
                    self.errorMessage = err.localizedDescription
                    self.pollingTasks.removeValue(forKey: sessionId)
                    return
                }
                try? await Task.sleep(nanoseconds: 250_000_000)
            }
        }
        pollingTasks[sessionId] = task
    }

    private func updateSession(_ snap: SessionSnapshotDTO) {
        let phase = snap.phase.phase
        if phase == "mounting_ram_disk"
            || phase == "awaiting_token"
            || phase == "awaiting_pin"
            || phase == "awaiting_inline_pin"
            || phase == "awaiting_touch"
        {
            hardwarePromptSession = snap
        } else if hardwarePromptSession?.session_id == snap.session_id {
            hardwarePromptSession = nil
        }

        if phase == "active" {
            let usesHardware = connectedCardAid != nil
                || (scanReport?.provider_type ?? "yubikey-openpgp") == "yubikey-openpgp"
            if usesHardware {
                isTokenUnlocked = true
            }
        }

        if phase == "completed" || phase == "failed" {
            activeSessions.removeAll { $0.session_id == snap.session_id }
        } else if let idx = activeSessions.firstIndex(where: { $0.session_id == snap.session_id }) {
            activeSessions[idx] = snap
        } else {
            activeSessions.append(snap)
        }

        syncAutoLockTimerState()
    }
}
