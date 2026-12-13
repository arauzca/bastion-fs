import CBastionFFI
import Foundation

struct FfiEnvelope<T: Decodable & Sendable>: Decodable, Sendable {
    let ok: Bool
    let data: T?
    let error: String?
}

struct KeyDescriptorDTO: Codable, Identifiable, Sendable, Hashable {
    let provider: String
    let key_id: String
    let label: String
    let hardware_backed: Bool
    let device_serial: String?
    let public_material: String?

    var id: String { "\(provider):\(key_id)" }
}

struct ProviderInventoryItemDTO: Codable, Sendable {
    let provider: String
    let keys: [KeyDescriptorDTO]
    let error: String?
}

struct ProviderStatusDTO: Codable, Sendable {
    let state: String
    let token_label: String?
    let serial: String?
    let touch_required: Bool?
    let reason: String?
    let expected_serial: String?
}

struct FileSecurityStateDTO: Codable, Sendable, Hashable {
    let status: String
    let original_filename: String?
    let vault_matches: Bool?
    let recipient_key_ids: [String]?
    let integrity_verified: Bool?
    let reason: String?
}

struct ScannedEntryDTO: Codable, Identifiable, Sendable, Hashable {
    let path: String
    let relative_path: String
    let name: String
    let is_dir: Bool
    let size_bytes: UInt64
    let security: FileSecurityStateDTO

    var id: String { path }
}

struct VaultScanReportDTO: Codable, Sendable {
    let scanned_dir: String
    let vault_root: String?
    let config_path: String?
    let vault_id: String?
    let vault_name: String?
    let provider_type: String?
    let key_id: String?
    let backup_key_id: String?
    let provider_status: ProviderStatusDTO?
    let entries: [ScannedEntryDTO]
    let encrypted_count: Int
    let plaintext_count: Int
    let excluded_count: Int
    let corrupted_count: Int
}

struct SessionPhaseDTO: Codable, Sendable {
    let phase: String
    let provider: String?
    let key_id: String?
    let prompt: String?
    let serial: String?
    let expected_serial: String?
    let ram_file: String?
    let sync_count: Int?
    let stateless_reader: Bool?
    let modified: Bool?
    let message: String?
}

struct GuiGnupgStatusDTO: Codable, Sendable {
    let gui_gnupg_home: String
    let pinentry_backend: String
    let pinentry_program: String
}

struct TokenPresenceSnapshotDTO: Codable, Sendable {
    let connected_card_aid: String?
    let vault_provider_status: ProviderStatusDTO?
}

struct SessionSnapshotDTO: Codable, Identifiable, Sendable {
    let session_id: String
    let encrypted_path: String
    let phase: SessionPhaseDTO

    var id: String { session_id }
}

struct StartSessionResponseDTO: Codable, Sendable {
    let session_id: String
}

struct RecoveryStepDTO: Codable, Identifiable, Sendable {
    let title: String
    let detail: String

    var id: String { title }
}

struct RecoveryGuideDTO: Codable, Sendable {
    let confirmation_phrase: String
    let steps: [RecoveryStepDTO]
}

struct InitVaultRequestDTO: Encodable, Sendable {
    let directory: String
    let name: String?
    let provider_type: String
    let key_id: String
    let require_hardware_token: Bool
    let card_serial: String?
    let recovery_key_id: String?
    let acknowledged_offline_backup: Bool
    let force: Bool
}

struct InitVaultResponseDTO: Codable, Sendable {
    let config_path: String
}

struct RekeyVaultRequestDTO: Encodable, Sendable {
    let vault_path: String
    let new_primary_key_id: String?
    let new_primary_card_serial: String?
    let clear_primary_card_serial: Bool
    let update_backup_recipient: Bool
    let backup_key_id: String?
    let reencrypt_existing_files: Bool
}

struct RekeyVaultReportDTO: Codable, Sendable {
    let vault_root: String
    let config_path: String
    let primary_key_id: String
    let backup_key_id: String?
    let files_rekeyed: Int
    let files_skipped: Int
    let bytes_rekeyed: UInt64
}

struct CleanupReportDTO: Codable, Sendable {
    let volume_id: String
    let raw_disk: String
    let mount_point: String
    let detached: Bool
    let skipped_active_pid: UInt32?
}

struct EncryptBatchReportDTO: Codable, Sendable {
    let vault_root: String
}

enum BastionBridgeError: LocalizedError {
    case coreError(String)
    case decodingError(String)

    var errorDescription: String? {
        switch self {
        case .coreError(let msg): return msg
        case .decodingError(let msg): return "Bridge decoding error: \(msg)"
        }
    }
}

enum BastionBridge {
    private static func decodeResponse<T: Decodable & Sendable>(
        _ rawPtr: UnsafeMutablePointer<CChar>?,
        as type: T.Type
    ) throws -> T {
        guard let rawPtr else {
            throw BastionBridgeError.coreError("Null response returned from bastion-core")
        }
        defer { bastion_ffi_free_string(rawPtr) }
        let jsonString = String(cString: rawPtr)
        guard let data = jsonString.data(using: .utf8) else {
            throw BastionBridgeError.decodingError("Invalid UTF-8 payload")
        }
        let envelope = try JSONDecoder().decode(FfiEnvelope<T>.self, from: data)
        if envelope.ok, let payload = envelope.data {
            return payload
        }
        throw BastionBridgeError.coreError(envelope.error ?? "Unknown bastion-core error")
    }

    static func listProviders() throws -> [ProviderInventoryItemDTO] {
        try decodeResponse(bastion_ffi_list_providers(), as: [ProviderInventoryItemDTO].self)
    }

    static func inspectDirectory(
        path: String,
        recursive: Bool = false,
        verifyHeaders: Bool = true
    ) throws -> VaultScanReportDTO {
        let ptr = path.withCString { cPath in
            bastion_ffi_inspect_directory(cPath, recursive, verifyHeaders)
        }
        return try decodeResponse(ptr, as: VaultScanReportDTO.self)
    }

    static func initVault(_ request: InitVaultRequestDTO) throws -> InitVaultResponseDTO {
        let encoded = try JSONEncoder().encode(request)
        guard let jsonStr = String(data: encoded, encoding: .utf8) else {
            throw BastionBridgeError.decodingError("Failed to encode init request")
        }
        let ptr = jsonStr.withCString { cJson in
            bastion_ffi_init_vault(cJson)
        }
        return try decodeResponse(ptr, as: InitVaultResponseDTO.self)
    }

    static func rekeyVault(_ request: RekeyVaultRequestDTO) throws -> RekeyVaultReportDTO {
        let encoded = try JSONEncoder().encode(request)
        guard let jsonStr = String(data: encoded, encoding: .utf8) else {
            throw BastionBridgeError.decodingError("Failed to encode rekey request")
        }
        let ptr = jsonStr.withCString { cJson in
            bastion_ffi_rekey_vault(cJson)
        }
        return try decodeResponse(ptr, as: RekeyVaultReportDTO.self)
    }

    static func encryptPath(
        path: String,
        recursive: Bool = false,
        keepPlaintext: Bool = false
    ) throws -> EncryptBatchReportDTO {
        let ptr = path.withCString { cPath in
            bastion_ffi_encrypt_path(cPath, recursive, keepPlaintext)
        }
        return try decodeResponse(ptr, as: EncryptBatchReportDTO.self)
    }

    static func startOpenSession(
        encryptedPath: String,
        appName: String? = nil,
        readOnly: Bool = false
    ) throws -> String {
        let ptr: UnsafeMutablePointer<CChar>? = encryptedPath.withCString { cPath in
            if let appName {
                return appName.withCString { cApp in
                    bastion_ffi_open_session_start(cPath, cApp, readOnly)
                }
            } else {
                return bastion_ffi_open_session_start(cPath, nil, readOnly)
            }
        }
        let response = try decodeResponse(ptr, as: StartSessionResponseDTO.self)
        return response.session_id
    }

    static func pollSession(sessionId: String) throws -> SessionSnapshotDTO {
        let ptr = sessionId.withCString { cId in
            bastion_ffi_poll_session(cId)
        }
        return try decodeResponse(ptr, as: SessionSnapshotDTO.self)
    }

    static func closeSession(sessionId: String) throws {
        let ptr = sessionId.withCString { cId in
            bastion_ffi_close_session(cId)
        }
        struct Ack: Codable, Sendable { let closing: Bool }
        _ = try decodeResponse(ptr, as: Ack.self)
    }

    static func submitSessionPin(sessionId: String, pin: String) throws {
        let ptr = sessionId.withCString { cId in
            pin.withCString { cPin in
                bastion_ffi_submit_session_pin(cId, cPin)
            }
        }
        struct Ack: Codable, Sendable { let submitted: Bool }
        _ = try decodeResponse(ptr, as: Ack.self)
    }

    static func guiGnupgStatus() throws -> GuiGnupgStatusDTO {
        try decodeResponse(bastion_ffi_pinentry_status(), as: GuiGnupgStatusDTO.self)
    }

    static func checkTokenPresence(currentDir: String) throws -> TokenPresenceSnapshotDTO {
        let ptr = currentDir.withCString { cDir in
            bastion_ffi_check_token_presence(cDir)
        }
        return try decodeResponse(ptr, as: TokenPresenceSnapshotDTO.self)
    }

    static func lockTokenSession() throws {
        struct Ack: Codable, Sendable { let locked: Bool }
        _ = try decodeResponse(bastion_ffi_lock_token_session(), as: Ack.self)
    }

    static func cleanupOrphans(force: Bool = false) throws -> [CleanupReportDTO] {
        try decodeResponse(bastion_ffi_cleanup_orphans(force), as: [CleanupReportDTO].self)
    }

    static func disasterRecoveryGuide() throws -> RecoveryGuideDTO {
        try decodeResponse(bastion_ffi_disaster_recovery_guide(), as: RecoveryGuideDTO.self)
    }

    static func shutdown() {
        if let raw = bastion_ffi_shutdown() {
            bastion_ffi_free_string(raw)
        }
    }
}
