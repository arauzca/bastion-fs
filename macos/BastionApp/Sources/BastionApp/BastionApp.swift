import AppKit
import Darwin
import SwiftUI

@MainActor
final class BastionAppDelegate: NSObject, NSApplicationDelegate {
    weak var viewModel: BastionViewModel?
    private var pendingURLs: [URL] = []
    private var isTerminating: Bool = false
    private var keyMonitor: Any?

    func applicationWillFinishLaunching(_ notification: Notification) {
        NSApplication.shared.setActivationPolicy(.regular)
        if let iconURL = Bundle.main.url(forResource: "AppIcon", withExtension: "icns"),
           let iconImage = NSImage(contentsOf: iconURL)
        {
            NSApplication.shared.applicationIconImage = iconImage
        }
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApplication.shared.activate(ignoringOtherApps: true)

        // Intercept Cmd+Q directly at the AppKit event level so SwiftPM menu/responder quirks
        // or open sheets can never swallow Cmd+Q.
        keyMonitor = NSEvent.addLocalMonitorForEvents(matching: .keyDown) { [weak self] event in
            let flags = event.modifierFlags.intersection([.command, .option, .control, .shift])
            if flags == .command, event.charactersIgnoringModifiers?.lowercased() == "q" {
                Task { @MainActor [weak self] in
                    self?.performCleanQuit()
                }
                return nil
            }
            return event
        }

        // Also quit cleanly when the last primary window closes (red button or Cmd+W).
        NotificationCenter.default.addObserver(
            self,
            selector: #selector(handleWindowWillClose(_:)),
            name: NSWindow.willCloseNotification,
            object: nil
        )

        // Immediately lock the YubiKey hardware session on Mac sleep or screen lock.
        let wsCenter = NSWorkspace.shared.notificationCenter
        wsCenter.addObserver(
            self,
            selector: #selector(handleSystemSleepOrLock(_:)),
            name: NSWorkspace.willSleepNotification,
            object: nil
        )
        wsCenter.addObserver(
            self,
            selector: #selector(handleSystemSleepOrLock(_:)),
            name: NSWorkspace.screensDidSleepNotification,
            object: nil
        )
        DistributedNotificationCenter.default().addObserver(
            self,
            selector: #selector(handleSystemSleepOrLock(_:)),
            name: Notification.Name("com.apple.screenIsLocked"),
            object: nil
        )
    }

    @objc private func handleSystemSleepOrLock(_ note: Notification) {
        Task { @MainActor [weak self] in
            self?.viewModel?.lockTokenNow()
        }
    }

    @objc private func handleWindowWillClose(_ note: Notification) {
        guard let closedWindow = note.object as? NSWindow,
              !closedWindow.isSheet,
              !(closedWindow is NSPanel),
              closedWindow.level == .normal
        else {
            return
        }
        let closedNumber = closedWindow.windowNumber
        Task { @MainActor [weak self] in
            guard let self, !self.isTerminating else { return }
            try? await Task.sleep(nanoseconds: 50_000_000)
            let remainingNormal = NSApplication.shared.windows.filter {
                $0.windowNumber != closedNumber && $0.isVisible && !$0.isSheet && !($0 is NSPanel) && $0.level == .normal
            }
            if remainingNormal.isEmpty {
                self.performCleanQuit()
            }
        }
    }

    func takeInitialURLsAndAttach(_ model: BastionViewModel) -> [URL] {
        self.viewModel = model
        let urls = pendingURLs
        pendingURLs.removeAll()
        return urls
    }

    func application(_ application: NSApplication, open urls: [URL]) {
        if let model = viewModel {
            model.handleOpenURLs(urls)
        } else {
            pendingURLs.append(contentsOf: urls)
        }
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        true
    }

    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        performCleanQuit()
        return .terminateLater
    }

    func performCleanQuit() {
        guard !isTerminating else { return }
        isTerminating = true

        viewModel?.cancelAllBackgroundTasks()
        for window in NSApplication.shared.windows {
            window.orderOut(nil)
        }

        // Hard watchdog guarantees BastionApp can never linger in the Dock as a zombie.
        DispatchQueue.global(qos: .userInitiated).asyncAfter(deadline: .now() + 3.0) {
            Darwin.exit(0)
        }

        // Flush, wipe, and unmount all active RAM sessions + stop isolated ~/.bastion/gnupg-gui daemons.
        DispatchQueue.global(qos: .userInitiated).async {
            BastionBridge.shutdown()
            Darwin.exit(0)
        }
    }
}

@main
struct BastionApp: App {
    @NSApplicationDelegateAdaptor(BastionAppDelegate.self) private var appDelegate
    @State private var model = BastionViewModel()

    var body: some Scene {
        WindowGroup("bastion-fs") {
            ContentView(model: model)
                .frame(minWidth: 920, minHeight: 580)
                .onAppear {
                    let initialURLs = appDelegate.takeInitialURLsAndAttach(model)
                    model.bootstrap(initialOpenURLs: initialURLs)
                }
        }
        .commands {
            CommandGroup(replacing: .appTermination) {
                Button("Quit Bastion") {
                    appDelegate.performCleanQuit()
                }
                .keyboardShortcut("q", modifiers: [.command])
            }

            CommandGroup(after: .newItem) {
                Button("Open Folder...") {
                    model.openFolderPanel()
                }
                .keyboardShortcut("o", modifiers: [.command])

                Button("Go to Folder...") {
                    model.showGoToFolderSheet = true
                }
                .keyboardShortcut("g", modifiers: [.command, .shift])

                Divider()

                Button("Initialize Encrypted Folder...") {
                    model.showInitVaultSheet = true
                }
                .keyboardShortcut("i", modifiers: [.command, .shift])

                Button("Manage Vault Keys & Recovery...") {
                    model.showManageKeysSheet = true
                }
                .keyboardShortcut("k", modifiers: [.command, .shift])
                .disabled(model.scanReport?.config_path == nil || model.isRekeyingVault)

                Button("Lock YubiKey Session Now") {
                    model.lockTokenNow()
                }
                .keyboardShortcut("l", modifiers: [.command, .shift])
                .disabled(model.hardwarePromptSession != nil || model.isRekeyingVault)

                Button("Cleanup Orphaned RAM Volumes") {
                    model.cleanupOrphanedMounts()
                }
            }
        }
    }
}

struct ContentView: View {
    @Bindable var model: BastionViewModel

    var body: some View {
        NavigationSplitView {
            List {
                Section("Favorites") {
                    ForEach(model.favorites, id: \.url) { item in
                        Button {
                            model.navigate(to: item.url)
                        } label: {
                            Label(item.name, systemImage: item.icon)
                        }
                        .buttonStyle(.plain)
                    }
                }

                Section("Hardware Providers") {
                    ForEach(model.providers, id: \.provider) { item in
                        VStack(alignment: .leading, spacing: 4) {
                            Label(item.provider, systemImage: "key.radiowaves.forward")
                                .font(.headline)
                            if let err = item.error {
                                Text(err)
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            } else if item.keys.isEmpty {
                                Text("No keys discovered")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            } else {
                                ForEach(item.keys) { key in
                                    HStack(spacing: 6) {
                                        Image(systemName: key.hardware_backed ? "cpu.fill" : "exclamationmark.triangle")
                                            .foregroundStyle(key.hardware_backed ? .green : .orange)
                                        VStack(alignment: .leading) {
                                            Text(key.label)
                                                .font(.caption)
                                                .lineLimit(1)
                                            Text(String(key.key_id.suffix(16)))
                                                .font(.caption2.monospaced())
                                                .foregroundStyle(.secondary)
                                        }
                                    }
                                }
                            }
                        }
                        .padding(.vertical, 4)
                    }

                    if let gui = model.guiGnupgStatus {
                        VStack(alignment: .leading, spacing: 2) {
                            Label(
                                gui.pinentry_backend == "pinentry_mac"
                                    ? "PIN: pinentry-mac"
                                    : "PIN: Built-in macOS Dialog",
                                systemImage: "lock.rectangle.on.rectangle"
                            )
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            Text("Isolated from ~/.gnupg")
                                .font(.caption2)
                                .foregroundStyle(.tertiary)
                        }
                        .padding(.top, 4)
                    }
                }
            }
            .navigationSplitViewColumnWidth(min: 210, ideal: 240)
        } detail: {
            VStack(spacing: 0) {
                if let report = model.scanReport, report.config_path != nil {
                    VaultHeaderBanner(
                        report: report,
                        onManageKeys: { model.showManageKeysSheet = true }
                    )
                }

                if !model.activeSessions.isEmpty {
                    ActiveSessionsBar(
                        sessions: model.activeSessions,
                        onClose: { model.closeSession($0) }
                    )
                }

                if let notice = model.statusNotice {
                    HStack {
                        Image(systemName: "checkmark.circle.fill")
                            .foregroundStyle(.green)
                        Text(notice)
                            .font(.callout)
                            .lineLimit(2)
                        Spacer()
                        Button("Dismiss") { model.statusNotice = nil }
                            .buttonStyle(.borderless)
                    }
                    .padding(.horizontal, 14)
                    .padding(.vertical, 8)
                    .background(Color.green.opacity(0.1))
                }

                if let err = model.errorMessage {
                    HStack {
                        Image(systemName: "exclamationmark.triangle.fill")
                            .foregroundStyle(.red)
                        Text(err)
                            .font(.callout)
                            .lineLimit(2)
                        Spacer()
                        Button("Dismiss") { model.errorMessage = nil }
                            .buttonStyle(.borderless)
                    }
                    .padding(.horizontal, 14)
                    .padding(.vertical, 8)
                    .background(Color.red.opacity(0.1))
                }

                fileListView
            }
            .navigationTitle(model.currentDirectory.lastPathComponent)
            .navigationSubtitle(model.currentDirectory.path)
            .toolbar {
                ToolbarItemGroup(placement: .navigation) {
                    Button(action: model.goBack) {
                        Image(systemName: "chevron.left")
                    }
                    .disabled(!model.canGoBack)

                    Button(action: model.goForward) {
                        Image(systemName: "chevron.right")
                    }
                    .disabled(!model.canGoForward)

                    Button(action: model.goUp) {
                        Image(systemName: "arrow.up")
                    }
                }

                ToolbarItemGroup(placement: .primaryAction) {
                    TokenStatusPill(
                        status: model.liveProviderStatus ?? model.scanReport?.provider_status,
                        connectedCardAid: model.connectedCardAid,
                        providers: model.providers
                    )

                    TokenLockControlView(model: model)

                    Button(action: model.openFolderPanel) {
                        Label("Open Folder", systemImage: "folder")
                    }
                    .help("Open Folder (⌘O)")

                    Button {
                        model.showGoToFolderSheet = true
                    } label: {
                        Label("Go to Folder", systemImage: "arrow.right.doc.on.clipboard")
                    }
                    .help("Go to Folder (⇧⌘G)")

                    if model.scanReport?.config_path == nil {
                        Button {
                            model.showInitVaultSheet = true
                        } label: {
                            Label("Protect Folder", systemImage: "lock.badge.plus")
                        }
                    }

                    Button(action: model.refresh) {
                        Image(systemName: "arrow.clockwise")
                    }
                }
            }
        }
        .sheet(isPresented: $model.showInitVaultSheet) {
            InitVaultSheet(model: model)
        }
        .sheet(isPresented: $model.showManageKeysSheet) {
            ManageVaultKeysSheet(model: model)
        }
        .sheet(isPresented: $model.showGoToFolderSheet) {
            GoToFolderSheet(model: model)
        }
        .sheet(item: $model.hardwarePromptSession) { snap in
            HardwarePromptSheet(
                snapshot: snap,
                onSubmitPin: { pin in
                    model.submitSessionPin(sessionId: snap.session_id, pin: pin)
                },
                onCancel: {
                    model.closeSession(snap.session_id)
                }
            )
        }
    }

    @ViewBuilder
    private var fileListView: some View {
        let entries = model.scanReport?.entries ?? []
        if model.isLoadingDirectory && entries.isEmpty {
            ProgressView("Scanning directory...")
                .frame(maxWidth: .infinity, maxHeight: .infinity)
        } else if entries.isEmpty {
            ContentUnavailableView(
                "Folder is Empty",
                systemImage: "folder",
                description: Text("Drop files here or click Protect Folder to initialize a .bastion.toml vault.")
            )
        } else {
            List(entries, selection: $model.selectedEntry) { entry in
                FileRowView(
                    entry: entry,
                    activeProvider: model.scanReport?.provider_type,
                    inVault: model.scanReport?.config_path != nil,
                    onEncrypt: { model.encryptEntry(entry) },
                    onOpen: { model.handleDoubleClick(entry) }
                )
                .contentShape(Rectangle())
                .onTapGesture(count: 2) {
                    model.handleDoubleClick(entry)
                }
            }
            .listStyle(.inset(alternatesRowBackgrounds: true))
        }
    }
}

struct VaultHeaderBanner: View {
    let report: VaultScanReportDTO
    let onManageKeys: () -> Void

    var body: some View {
        HStack(spacing: 12) {
            Image(systemName: "lock.shield.fill")
                .font(.title3)
                .foregroundStyle(.green)

            VStack(alignment: .leading, spacing: 2) {
                Text(report.vault_name ?? "Encrypted Vault")
                    .font(.headline)
                HStack(spacing: 8) {
                    Text("Provider: \(report.provider_type ?? "-") • Primary: \(String((report.key_id ?? "").suffix(16)))")
                        .font(.caption.monospaced())
                        .foregroundStyle(.secondary)
                    if let backup = report.backup_key_id, !backup.isEmpty {
                        Label("Backup: \(String(backup.suffix(16)))", systemImage: "key.2.on.ring.fill")
                            .font(.caption.monospaced())
                            .foregroundStyle(.blue)
                    } else {
                        Label("No Backup Key", systemImage: "exclamationmark.triangle")
                            .font(.caption)
                            .foregroundStyle(.orange)
                    }
                }
            }

            Spacer()

            HStack(spacing: 12) {
                Label("\(report.encrypted_count) Encrypted", systemImage: "lock.fill")
                    .foregroundStyle(.green)
                if report.plaintext_count > 0 {
                    Label("\(report.plaintext_count) Unprotected", systemImage: "lock.open.fill")
                        .foregroundStyle(.orange)
                }
                if report.corrupted_count > 0 {
                    Label("\(report.corrupted_count) Corrupted", systemImage: "exclamationmark.octagon.fill")
                        .foregroundStyle(.red)
                }

                Button {
                    onManageKeys()
                } label: {
                    Label("Manage Keys…", systemImage: "key.2.on.ring")
                }
                .controlSize(.small)
                .help("Attach a Backup YubiKey or rotate Primary/Backup vault keys (⇧⌘K)")
            }
            .font(.caption.weight(.medium))
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 10)
        .background(Color.green.opacity(0.08))
    }
}

struct TokenStatusPill: View {
    let status: ProviderStatusDTO?
    let connectedCardAid: String?
    let providers: [ProviderInventoryItemDTO]

    private var summary: (label: String, color: Color, icon: String) {
        if let st = status {
            switch st.state {
            case "ready":
                if st.token_label?.localizedCaseInsensitiveContains("backup") == true {
                    return ("Backup YubiKey Connected", .blue, "checkmark.shield.fill")
                }
                return ("Token Connected", .green, "checkmark.shield.fill")
            case "encryption_only":
                return ("Token Unplugged (Encrypt-Only)", .orange, "key.slash")
            default:
                return ("Provider Unavailable", .red, "xmark.shield.fill")
            }
        }
        if connectedCardAid != nil {
            return ("YubiKey Connected", .green, "checkmark.shield.fill")
        }
        let hasHw = providers.flatMap(\.keys).contains(where: \.hardware_backed)
        if hasHw {
            return ("YubiKey Unplugged", .orange, "key.slash")
        }
        return ("No Hardware Token", .secondary, "key")
    }

    var body: some View {
        let info = summary
        HStack(spacing: 6) {
            Circle()
                .fill(info.color)
                .frame(width: 8, height: 8)
            Image(systemName: info.icon)
                .font(.caption)
            Text(info.label)
                .font(.caption.weight(.medium))
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 4)
        .background(info.color.opacity(0.12))
        .clipShape(Capsule())
    }
}

struct TokenLockControlView: View {
    @Bindable var model: BastionViewModel

    private var formattedCountdown: String {
        guard let rem = model.autoLockRemainingSeconds else {
            return "\(model.autoLockMinutes)m"
        }
        let mins = rem / 60
        let secs = rem % 60
        return String(format: "%d:%02d", mins, secs)
    }

    private var menuLabel: String {
        if model.isTokenUnlocked {
            if !model.activeSessions.isEmpty {
                return "Unlocked • File Open"
            }
            return "Unlocked • \(formattedCountdown)"
        }
        return "Auto-Lock: \(model.autoLockMinutes)m"
    }

    var body: some View {
        HStack(spacing: 6) {
            Menu {
                Button {
                    model.lockTokenNow()
                } label: {
                    Label("Lock YubiKey Now", systemImage: "lock.fill")
                }
                .disabled(model.hardwarePromptSession != nil || model.isRekeyingVault)

                Divider()

                Picker(
                    "Auto-Lock After Last File Closes",
                    selection: Binding(
                        get: { model.autoLockMinutes },
                        set: { model.setAutoLockMinutes($0) }
                    )
                ) {
                    Text("1 Minute").tag(1)
                    Text("5 Minutes (Default)").tag(5)
                    Text("15 Minutes").tag(15)
                }
            } label: {
                HStack(spacing: 5) {
                    Image(systemName: model.isTokenUnlocked ? "lock.open.fill" : "timer")
                        .font(.caption)
                    Text(menuLabel)
                        .font(.caption.monospacedDigit().weight(.medium))
                }
                .foregroundStyle(model.isTokenUnlocked ? .green : .secondary)
            }
            .help("Configure YubiKey idle auto-lock timeout or lock the hardware session")

            if model.isTokenUnlocked {
                Button {
                    model.lockTokenNow()
                } label: {
                    Label("Lock Now", systemImage: "lock.fill")
                }
                .disabled(model.hardwarePromptSession != nil || model.isRekeyingVault)
                .help("Lock YubiKey Session Immediately (⇧⌘L)")
            }
        }
    }
}

struct ActiveSessionsBar: View {
    let sessions: [SessionSnapshotDTO]
    let onClose: (String) -> Void

    var body: some View {
        VStack(spacing: 4) {
            ForEach(sessions) { sess in
                HStack {
                    Image(systemName: "memorychip")
                        .foregroundStyle(.blue)
                    Text(URL(fileURLWithPath: sess.encrypted_path).lastPathComponent)
                        .font(.callout.weight(.medium))
                    Text("• Decrypted in APFS RAM Disk (syncs: \(sess.phase.sync_count ?? 0))")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Spacer()
                    Button("Sync & Close") {
                        onClose(sess.session_id)
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                }
                .padding(.horizontal, 14)
                .padding(.vertical, 6)
            }
        }
        .background(Color.blue.opacity(0.08))
    }
}

struct FileRowView: View {
    let entry: ScannedEntryDTO
    let activeProvider: String?
    let inVault: Bool
    let onEncrypt: () -> Void
    let onOpen: () -> Void

    var body: some View {
        HStack(spacing: 12) {
            Image(systemName: entry.is_dir ? "folder.fill" : iconForEntry)
                .foregroundStyle(colorForEntry)
                .frame(width: 20)

            VStack(alignment: .leading, spacing: 2) {
                Text(displayName)
                    .font(.body)
                if entry.security.status == "encrypted", let orig = entry.security.original_filename, orig != entry.name {
                    Text(entry.name)
                        .font(.caption2.monospaced())
                        .foregroundStyle(.secondary)
                }
            }

            Spacer()

            statusBadge

            if !entry.is_dir && inVault && entry.security.status == "plaintext_unprotected" {
                Button("Encrypt") {
                    onEncrypt()
                }
                .controlSize(.small)
            }

            Text(ByteCountFormatter.string(fromByteCount: Int64(entry.size_bytes), countStyle: .file))
                .font(.caption.monospacedDigit())
                .foregroundStyle(.secondary)
                .frame(width: 72, alignment: .trailing)
        }
        .padding(.vertical, 3)
        .contextMenu {
            Button(entry.security.status == "encrypted" ? "Open Ephemerally in RAM" : "Open") {
                onOpen()
            }
            if !entry.is_dir && inVault && entry.security.status == "plaintext_unprotected" {
                Button("Encrypt & Wipe Plaintext") {
                    onEncrypt()
                }
            }
        }
    }

    private var displayName: String {
        if entry.security.status == "encrypted", let orig = entry.security.original_filename {
            return orig
        }
        return entry.name
    }

    private var iconForEntry: String {
        switch entry.security.status {
        case "encrypted": return "lock.doc.fill"
        case "corrupted": return "exclamationmark.triangle.fill"
        case "excluded": return "doc"
        default: return inVault ? "lock.open.fill" : "doc.text"
        }
    }

    private var colorForEntry: Color {
        if entry.is_dir {
            return entry.security.status == "encrypted" ? .green : .blue
        }
        switch entry.security.status {
        case "encrypted": return .green
        case "corrupted": return .red
        case "excluded": return .secondary
        default: return inVault ? .orange : .secondary
        }
    }

    @ViewBuilder
    private var statusBadge: some View {
        switch entry.security.status {
        case "encrypted":
            let label = entry.is_dir ? "Bastion Vault" : "Encrypted • \(activeProvider ?? "bastion")"
            Text(label)
                .font(.caption2.weight(.semibold))
                .padding(.horizontal, 8)
                .padding(.vertical, 2)
                .background(Color.green.opacity(0.14))
                .foregroundStyle(.green)
                .clipShape(Capsule())
        case "plaintext_unprotected" where inVault && !entry.is_dir:
            Text("Plaintext")
                .font(.caption2.weight(.semibold))
                .padding(.horizontal, 8)
                .padding(.vertical, 2)
                .background(Color.orange.opacity(0.14))
                .foregroundStyle(.orange)
                .clipShape(Capsule())
        case "corrupted":
            Text("Integrity Error")
                .font(.caption2.weight(.semibold))
                .padding(.horizontal, 8)
                .padding(.vertical, 2)
                .background(Color.red.opacity(0.14))
                .foregroundStyle(.red)
                .clipShape(Capsule())
        default:
            EmptyView()
        }
    }
}

struct HardwarePromptSheet: View {
    let snapshot: SessionSnapshotDTO
    let onSubmitPin: (String) -> Void
    let onCancel: () -> Void
    @State private var pinInput: String = ""

    private var isInlinePin: Bool {
        snapshot.phase.phase == "awaiting_inline_pin"
    }

    var body: some View {
        VStack(spacing: 16) {
            Image(systemName: iconName)
                .font(.system(size: 44))
                .foregroundStyle(isInlinePin ? .orange : .blue)
                .symbolEffect(.pulse)

            Text(titleText)
                .font(.title3.weight(.semibold))

            Text(subtitleText)
                .font(.callout)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)

            if isInlinePin {
                SecureField("OpenPGP User PIN", text: $pinInput)
                    .textFieldStyle(.roundedBorder)
                    .frame(width: 260)
                    .onSubmit {
                        submitPin()
                    }

                Text("Single attempt — PIN is zeroed immediately in memory after submission.")
                    .font(.caption2)
                    .foregroundStyle(.secondary)

                HStack(spacing: 12) {
                    Button("Cancel") {
                        pinInput = ""
                        onCancel()
                    }
                    .keyboardShortcut(.cancelAction)

                    Button("Unlock") {
                        submitPin()
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(pinInput.isEmpty)
                }
            } else {
                ProgressView()
                    .controlSize(.small)

                Button("Cancel") {
                    onCancel()
                }
                .keyboardShortcut(.cancelAction)
            }
        }
        .padding(28)
        .frame(width: 440)
    }

    private func submitPin() {
        guard !pinInput.isEmpty else { return }
        let value = pinInput
        pinInput = ""
        onSubmitPin(value)
    }

    private var iconName: String {
        switch snapshot.phase.phase {
        case "awaiting_touch": return "hand.tap.fill"
        case "awaiting_pin", "awaiting_inline_pin": return "key.fill"
        case "awaiting_token": return "usb.c"
        default: return "memorychip"
        }
    }

    private var titleText: String {
        switch snapshot.phase.phase {
        case "awaiting_touch": return "Touch Your YubiKey Now"
        case "awaiting_pin", "awaiting_inline_pin": return "Enter YubiKey OpenPGP PIN"
        case "awaiting_token": return "Insert Your Hardware Token"
        default: return "Mounting Ephemeral APFS RAM Volume..."
        }
    }

    private var subtitleText: String {
        switch snapshot.phase.phase {
        case "awaiting_touch":
            return "Physical presence confirmation required to unwrap the file key inside your YubiKey. Plaintext will only exist in volatile RAM."
        case "awaiting_inline_pin":
            return snapshot.phase.prompt ?? "Enter your OpenPGP User PIN to authorize hardware decryption."
        case "awaiting_pin":
            return "Complete the gpg-agent PIN prompt to authorize hardware decryption."
        case "awaiting_token":
            return "Connect your YubiKey OpenPGP Card to decrypt \(URL(fileURLWithPath: snapshot.encrypted_path).lastPathComponent)."
        default:
            return "Preparing isolated volatile memory storage (no internal SSD writes)."
        }
    }
}

struct InitVaultSheet: View {
    private static let customKeySentinel = "__custom__"

    @Bindable var model: BastionViewModel
    @State private var vaultName: String = ""
    @State private var selectedKeyId: String = ""
    @State private var backupSelection: String = ""
    @State private var customRecoveryKeyId: String = ""
    @State private var confirmationText: String = ""
    @State private var requireHardware: Bool = true

    private var availableKeys: [KeyDescriptorDTO] {
        model.providers.flatMap(\.keys)
    }

    private var backupCandidates: [KeyDescriptorDTO] {
        availableKeys.filter { $0.key_id.caseInsensitiveCompare(selectedKeyId) != .orderedSame }
    }

    private var effectiveRecoveryKeyId: String {
        if backupSelection == Self.customKeySentinel {
            return customRecoveryKeyId.trimmingCharacters(in: .whitespacesAndNewlines)
        }
        return backupSelection.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private var requiredPhrase: String {
        model.recoveryGuide?.confirmation_phrase ?? "BACKUP VERIFIED"
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Initialize Encrypted Folder (.bastion.toml)")
                .font(.title3.weight(.semibold))
            Text("Target folder: \(model.currentDirectory.path)")
                .font(.caption.monospaced())
                .foregroundStyle(.secondary)

            Form {
                TextField("Vault Name", text: $vaultName, prompt: Text(model.currentDirectory.lastPathComponent))
                if !availableKeys.isEmpty {
                    Picker("Primary Key", selection: $selectedKeyId) {
                        ForEach(availableKeys) { k in
                            Text(keyDisplayLabel(k)).tag(k.key_id)
                        }
                    }
                    .onChange(of: selectedKeyId) { _, newValue in
                        if backupSelection.caseInsensitiveCompare(newValue) == .orderedSame {
                            backupSelection = ""
                        }
                    }
                } else {
                    TextField("OpenPGP Key Fingerprint", text: $selectedKeyId)
                }

                Picker("Backup / Recovery Key", selection: $backupSelection) {
                    Text("None").tag("")
                    ForEach(backupCandidates) { k in
                        Text(keyDisplayLabel(k)).tag(k.key_id)
                    }
                    Divider()
                    Text("Custom Fingerprint…").tag(Self.customKeySentinel)
                }

                if backupSelection == Self.customKeySentinel {
                    TextField("Recovery Key Fingerprint", text: $customRecoveryKeyId)
                }

                Toggle("Require Hardware Smartcard Token (YubiKey)", isOn: $requireHardware)
            }

            Divider()

            VStack(alignment: .leading, spacing: 6) {
                Label("Disaster Recovery Warning", systemImage: "exclamationmark.shield.fill")
                    .font(.headline)
                    .foregroundStyle(.orange)
                Text("Private keys cannot be extracted from a YubiKey. Before encrypting real data, attach a Backup YubiKey above or maintain an offline backup of your master key stored in physical security (see docs/DISASTER_RECOVERY.md).")
                    .font(.caption)
                    .foregroundStyle(.secondary)

                TextField("Type '\(requiredPhrase)' to confirm recovery plan", text: $confirmationText)
                    .textFieldStyle(.roundedBorder)
            }

            HStack {
                Spacer()
                Button("Cancel") { model.showInitVaultSheet = false }
                    .keyboardShortcut(.cancelAction)
                Button("Initialize Vault") {
                    model.initializeVault(
                        name: vaultName,
                        keyId: selectedKeyId,
                        cardSerial: nil,
                        recoveryKeyId: effectiveRecoveryKeyId,
                        requireHardware: requireHardware,
                        acknowledged: confirmationText.trimmingCharacters(in: .whitespacesAndNewlines) == requiredPhrase
                    )
                }
                .buttonStyle(.borderedProminent)
                .disabled(
                    selectedKeyId.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                        || confirmationText.trimmingCharacters(in: .whitespacesAndNewlines) != requiredPhrase
                )
            }
        }
        .padding(22)
        .frame(width: 560)
        .onAppear {
            model.refreshProviders()
            if selectedKeyId.isEmpty, let first = availableKeys.first {
                selectedKeyId = first.key_id
            }
        }
    }

    private func keyDisplayLabel(_ k: KeyDescriptorDTO) -> String {
        let kind = k.hardware_backed ? "YubiKey" : "Software"
        return "\(k.label) [\(kind)] (\(String(k.key_id.suffix(16))))"
    }
}

struct ManageVaultKeysSheet: View {
    private static let customKeySentinel = "__custom__"

    @Bindable var model: BastionViewModel
    @State private var primarySelection: String = ""
    @State private var customPrimaryKeyId: String = ""
    @State private var backupSelection: String = ""
    @State private var customBackupKeyId: String = ""
    @State private var reencryptExistingFiles: Bool = true
    @State private var initialized: Bool = false

    private var availableKeys: [KeyDescriptorDTO] {
        model.providers.flatMap(\.keys)
    }

    private var currentPrimaryKeyId: String {
        model.scanReport?.key_id ?? ""
    }

    private var currentBackupKeyId: String {
        model.scanReport?.backup_key_id ?? ""
    }

    private var effectivePrimaryKeyId: String {
        if primarySelection == Self.customKeySentinel {
            return customPrimaryKeyId.trimmingCharacters(in: .whitespacesAndNewlines)
        }
        return primarySelection.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private var effectiveBackupKeyId: String {
        if backupSelection == Self.customKeySentinel {
            return customBackupKeyId.trimmingCharacters(in: .whitespacesAndNewlines)
        }
        return backupSelection.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private var backupCandidates: [KeyDescriptorDTO] {
        availableKeys.filter {
            $0.key_id.caseInsensitiveCompare(effectivePrimaryKeyId) != .orderedSame
        }
    }

    private var primaryChanged: Bool {
        effectivePrimaryKeyId.caseInsensitiveCompare(currentPrimaryKeyId) != .orderedSame
    }

    private var backupChanged: Bool {
        effectiveBackupKeyId.caseInsensitiveCompare(currentBackupKeyId) != .orderedSame
    }

    private var samePrimaryAndBackup: Bool {
        !effectiveBackupKeyId.isEmpty
            && effectiveBackupKeyId.caseInsensitiveCompare(effectivePrimaryKeyId) == .orderedSame
    }

    private var canSubmit: Bool {
        !model.isRekeyingVault
            && !effectivePrimaryKeyId.isEmpty
            && !samePrimaryAndBackup
            && (primaryChanged || backupChanged || reencryptExistingFiles)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                Image(systemName: "key.2.on.ring.fill")
                    .font(.title2)
                    .foregroundStyle(.blue)
                VStack(alignment: .leading, spacing: 2) {
                    Text("Manage Vault Keys & Dual-YubiKey Recovery")
                        .font(.title3.weight(.semibold))
                    Text(model.scanReport?.vault_root ?? model.currentDirectory.path)
                        .font(.caption.monospaced())
                        .foregroundStyle(.secondary)
                }
            }

            Form {
                Picker("Primary Key", selection: $primarySelection) {
                    if !currentPrimaryKeyId.isEmpty
                        && !availableKeys.contains(where: { $0.key_id.caseInsensitiveCompare(currentPrimaryKeyId) == .orderedSame })
                    {
                        Text("Current Primary (\(String(currentPrimaryKeyId.suffix(16))))")
                            .tag(currentPrimaryKeyId)
                    }
                    ForEach(availableKeys) { k in
                        Text(keyDisplayLabel(k)).tag(k.key_id)
                    }
                    Divider()
                    Text("Custom Fingerprint…").tag(Self.customKeySentinel)
                }
                .onChange(of: primarySelection) { _, _ in
                    if samePrimaryAndBackup {
                        backupSelection = ""
                    }
                }

                if primarySelection == Self.customKeySentinel {
                    TextField("Primary Key Fingerprint", text: $customPrimaryKeyId)
                }

                Picker("Backup / Recovery Key", selection: $backupSelection) {
                    Text("None (Single Key Only)").tag("")
                    if !currentBackupKeyId.isEmpty
                        && currentBackupKeyId.caseInsensitiveCompare(effectivePrimaryKeyId) != .orderedSame
                        && !backupCandidates.contains(where: { $0.key_id.caseInsensitiveCompare(currentBackupKeyId) == .orderedSame })
                    {
                        Text("Current Backup (\(String(currentBackupKeyId.suffix(16))))")
                            .tag(currentBackupKeyId)
                    }
                    ForEach(backupCandidates) { k in
                        Text(keyDisplayLabel(k)).tag(k.key_id)
                    }
                    Divider()
                    Text("Custom Fingerprint…").tag(Self.customKeySentinel)
                }

                if backupSelection == Self.customKeySentinel {
                    TextField("Backup Key Fingerprint", text: $customBackupKeyId)
                }

                Toggle("Re-encrypt all existing .bastion files in RAM", isOn: $reencryptExistingFiles)
            }

            VStack(alignment: .leading, spacing: 6) {
                if samePrimaryAndBackup {
                    Label("Primary Key and Backup Key must be different keys.", systemImage: "exclamationmark.triangle.fill")
                        .font(.caption)
                        .foregroundStyle(.red)
                } else {
                    Text(
                        reencryptExistingFiles
                            ? "Re-keying streams every .bastion file in 64 KiB zeroized RAM chunks with fresh per-file encryption keys (zero plaintext on SSD). Keep one currently authorized YubiKey plugged in for a single PIN unlock."
                            : "Config-only mode updates .bastion.toml for future files only. Previously encrypted files will not include the new key until re-encrypted."
                    )
                    .font(.caption)
                    .foregroundStyle(.secondary)
                }

                if primaryChanged {
                    Label(
                        "Rotating the Primary Key with re-encryption enabled revokes the previous primary key from all updated vault files.",
                        systemImage: "shield.lefthalf.filled"
                    )
                    .font(.caption)
                    .foregroundStyle(.blue)
                }
            }

            if model.isRekeyingVault {
                HStack(spacing: 10) {
                    ProgressView()
                        .controlSize(.small)
                    Text("Re-encrypting vault files in RAM — complete any YubiKey PIN or touch prompt…")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                }
                .padding(.vertical, 4)
            }

            if let err = model.errorMessage {
                Text(err)
                    .font(.caption)
                    .foregroundStyle(.red)
                    .lineLimit(3)
            }

            HStack {
                Button {
                    model.refreshProviders()
                } label: {
                    Label("Refresh Keys", systemImage: "arrow.clockwise")
                }
                .disabled(model.isRekeyingVault)

                Spacer()

                Button("Cancel") {
                    model.showManageKeysSheet = false
                }
                .keyboardShortcut(.cancelAction)
                .disabled(model.isRekeyingVault)

                Button(reencryptExistingFiles ? "Save & Re-key Vault" : "Update Config Only") {
                    model.rekeyCurrentVault(
                        newPrimaryKeyId: effectivePrimaryKeyId,
                        updateBackup: true,
                        backupKeyId: effectiveBackupKeyId.isEmpty ? nil : effectiveBackupKeyId,
                        reencryptExistingFiles: reencryptExistingFiles
                    )
                }
                .buttonStyle(.borderedProminent)
                .disabled(!canSubmit)
            }
        }
        .padding(22)
        .frame(width: 580)
        .interactiveDismissDisabled(model.isRekeyingVault)
        .onAppear {
            model.refreshProviders()
            if !initialized {
                primarySelection = currentPrimaryKeyId
                backupSelection = currentBackupKeyId
                initialized = true
            }
        }
    }

    private func keyDisplayLabel(_ k: KeyDescriptorDTO) -> String {
        let kind = k.hardware_backed ? "YubiKey" : "Software"
        return "\(k.label) [\(kind)] (\(String(k.key_id.suffix(16))))"
    }
}

struct GoToFolderSheet: View {
    @Bindable var model: BastionViewModel
    @State private var pathInput: String = ""

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Go to Folder")
                .font(.title3.weight(.semibold))
            TextField("Folder path (e.g., /tmp/bastion-demo)", text: $pathInput)
                .textFieldStyle(.roundedBorder)
                .onSubmit {
                    submit()
                }
            HStack {
                Spacer()
                Button("Cancel") {
                    model.showGoToFolderSheet = false
                }
                .keyboardShortcut(.cancelAction)
                Button("Go") {
                    submit()
                }
                .buttonStyle(.borderedProminent)
                .disabled(pathInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }
        }
        .padding(20)
        .frame(width: 440)
        .onAppear {
            pathInput = model.currentDirectory.path
        }
    }

    private func submit() {
        if model.navigateToPathString(pathInput) {
            model.showGoToFolderSheet = false
        }
    }
}
