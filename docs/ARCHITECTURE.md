# `bastion-fs` Architecture

## 1. Repository Layout

```text
bastion-fs/
├── Cargo.toml                           # Rust workspace root
├── crates/
│   ├── bastion-core/                    # Shared cryptographic, config, provider & RAM-mount core
│   │   └── src/
│   │       ├── config/                  # .bastion.toml schema, ancestor discovery, glob rules
│   │       ├── crypto/                  # LockedBytes (mlock + MADV_ZERO_WIRED_PAGES + zeroize), STREAM-AES-256-GCM
│   │       ├── format/                  # BASTION\x01 container header & streaming reader/writer
│   │       ├── provider/                # KeyProvider trait, registry, v1 YubiKey/GnuPG backend
│   │       ├── ephemeral/               # WorkspaceMount trait, APFS hdiutil RAM disk, Darwin libproc FD watcher
│   │       ├── vault/                   # High-level init, scan, encrypt, decrypt, open lifecycle
│   │       └── recovery/                # Section 8 Disaster Recovery Protocol guide & gate
│   ├── bastion-cli/                     # `bastion-fs` Zsh-friendly CLI binary
│   └── bastion-ffi/                     # C-ABI static library (`libbastion_ffi.a`) for Swift
├── macos/
│   └── BastionApp/                      # Native Swift 6 / SwiftUI Finder-like macOS GUI
└── docs/
    ├── ARCHITECTURE.md
    └── DISASTER_RECOVERY.md
```

---

## 2. Cryptographic Design & `BASTION\x01` Container Format

### Memory Hygiene (`crates/bastion-core/src/crypto/memory.rs`)

- Every 256-bit per-file Data Encryption Key (`DataEncryptionKey`) and HKDF-derived payload key is stored inside `LockedBytes<32>`:
  - Non-copyable (`!Copy`) heap allocation pinned via `libc::mlock(2)` to prevent paging to swap.
  - On macOS, page-aligned regions are additionally marked with `libc::madvise(..., MADV_ZERO_WIRED_PAGES)` so XNU zeroes wired pages upon release.
  - `Drop` unconditionally calls `zeroize::Zeroize` (volatile writes + compiler barrier) before `munlock(2)`.
  - `fmt::Debug` prints `[REDACTED LockedBytes<32>]`.

### Hybrid Key Wrapping & Multi-Recipient Headers

`bastion-core` decouples payload cryptography from hardware tokens via the `KeyProvider` trait:

1. Generate a fresh random 256-bit `DataEncryptionKey` per file.
2. Construct a 64-byte `DekEnvelope = dek[0..32] || SHA256("bastion-fs/v1/dek-bind:" || vault_id)`.
3. Wrap `DekEnvelope` via the primary `KeyProvider` (and optionally `[recovery.backup_recipient]`), producing `Vec<RecipientStanza>`.
4. Derive the symmetric payload key via `HKDF-SHA256(ikm = dek, salt = hkdf_salt, info = "bastion-fs/v1/payload-key")`.

### Container Binary Layout (`BASTION\x01`)

| Offset | Size | Field | Notes |
| :--- | :--- | :--- | :--- |
| `0` | `8 B` | `BASTION\x01` | Authoritative magic bytes checked by `bastion-fs status` |
| `8` | `4 B` | `header_len` (`u32` BE) | Bounded $\le 1\text{ MiB}$ |
| `12` | `header_len` | `HeaderV1` (UTF-8 JSON) | `vault_id`, `original_filename`, `cipher`, `chunk_size` (`65536`), `hkdf_salt_b64`, `nonce_prefix_b64`, `recipients` |
| `12 + N` | Variable | `STREAM-AES-256-GCM` chunks | Up to 64 KiB plaintext + 16-byte tag per chunk |

Each chunk `seq` uses:
- **12-byte nonce:** `nonce_prefix[0..7] || seq.to_be_bytes()[0..4] || [is_last]`
- **41-byte AAD:** `b"BASTION\x01" || SHA256(raw_header_bytes) || [is_last]`

This guarantees that tampering with *any* header field (such as `original_filename`, `vault_id`, or `recipients`), truncating the final chunk, appending trailing data, or reordering chunks causes immediate AEAD authentication failure.

---

## 3. Provider-Agnostic `KeyProvider` & v1 YubiKey Backend

The `KeyProvider` trait (`crates/bastion-core/src/provider/mod.rs`) exposes:
- `discover_keys()`
- `check_status(&ProviderConfig)`
- `wrap_dek(&ProviderConfig, &DataEncryptionKey, aad_context, &dyn InteractionObserver)`
- `unwrap_dek(&ProviderConfig, &RecipientStanza, aad_context, &dyn InteractionObserver)`

### v1: `YubiKeyOpenPgpProvider`

- Delegates private-key operations to the YubiKey OpenPGP Card through `gpg` / `gpg-agent` / `scdaemon`, avoiding macOS PC/SC (`SCARD_E_SHARING_VIOLATION`) lock contention with existing Git/SSH YubiKey workflows.
- Inspects `gpg --batch --with-colons --list-secret-keys` field 14 to enforce smartcard stub presence when `require_hardware_token = true`, rejecting on-disk software private keys.
- Uses an isolated `0700` temporary `GNUPGHOME` when `public_key_armored` is pinned in `.bastion.toml`, enabling zero-touch encryption on `Cmd+S` and unattended CLI backups even when the YubiKey is unplugged.
- Streams `[GNUPG:]` status lines asynchronously to emit `AwaitingTokenInsertion`, `AwaitingPin`, and `AwaitingTouch` notifications to both CLI and SwiftUI without freezing the interface.

Future providers (`apple-secure-enclave`, `pkcs11`, `fido2-age`) plug into `ProviderRegistry` with zero changes to container framing, vault scanning, or RAM volume management.

---

## 4. Ephemeral APFS RAM Workspace & Microsoft Word Lifecycle

### Why an APFS RAM Disk Over `macFUSE` / `FUSE-T`

- **Zero kernel extensions:** Requires no Recovery Mode security downgrade on Apple Silicon.
- **No silent `/var/folders` SSD fallback:** macOS `NSDocument` and Microsoft Word perform atomic saves via `.TemporaryItems` + `renamex_np(RENAME_SWAP)`. On NFSv4 loopback mounts (`FUSE-T`), unsupported atomic-swap/xattr semantics can silently cause macOS Foundation to stage plaintext saves inside `/var/folders/.../T/` on the internal SSD. A native APFS RAM volume keeps `.TemporaryItems` and `RENAME_SWAP` entirely inside volatile RAM.
- **Hardened Private Mount:**
  1. `hdiutil attach -nomount ram://<sectors>`
  2. `diskutil apfs createContainer` + `diskutil apfs addVolume ... -nomount`
  3. `diskutil mount nobrowse -mountOptions nobrowse,noatime,nodev,nosuid -mountPoint ~/.bastion/run/mnt/vol-<id>` (`chmod 0700`)
  4. Immediately writes `.metadata_never_index` (blocks Spotlight), `.fseventsd/no_log` (blocks FSEvents), and sets `com.apple.metadata:com_apple_backup_excludeItem` (blocks Time Machine).

### Multi-Signal Session Watcher

- Monitors the per-file session directory `<mount>/s-<uuid>/` (not a single inode, surviving Word's `RENAME_SWAP` inode replacement).
- Combines `notify` directory events, native Darwin `libproc` open-FD enumeration (`proc_listpids` + `PROC_PIDLISTFDS` + `PROC_PIDFDVNODEPATHINFO`), and lockfile detection (`~$*`, `Word Work File*`, `.~lock.*`, `.*.swp`, `.TemporaryItems/*`).
- Re-encrypts edits incrementally on `Cmd+S` using the pinned public key (zero YubiKey touches) via atomic `.bastion.tmp.<uuid>` + `F_FULLFSYNC` + `rename()`.
- Automatically performs final sync, zero-overwrite (`F_FULLFSYNC` + `unlink`), and `hdiutil detach -force` when all FDs and lockfiles clear (or upon `Ctrl+C` / GUI "Sync & Lock").

> **Application-Level Caveat:** Third-party apps such as Microsoft Word may maintain independent application-level caches (e.g., AutoRecover or OneDrive cloud AutoSave) inside their app container. For strictly local-only documents, disable Word's cloud AutoSave and review Word's AutoRecover folder preferences.
