# Development Prompt: `bastion-fs` — Encrypted File Explorer for macOS (Finder-like GUI + CLI)

Act as a senior software architect specializing in macOS, filesystems, and applied cryptography. We are designing and building `bastion-fs`, a local-first security application for macOS consisting of a Finder-inspired graphical interface and a companion CLI tool.

## 1. Language & Codebase Standards

- All documentation, source code (identifiers, types, UI strings, error messages, commit templates), and comments must be written strictly in English.
- The repository name is `bastion-fs` and the primary CLI binary is `bastion-fs`.

## 2. Core Concept & Behavior

`bastion-fs` does not encrypt the entire drive. It operates selectively per folder through automatic configuration detection:

- When opening or scanning a directory, the application looks for a specific configuration file (for example, `.bastion.toml` or `.bastion.json`).
- If that file exists, it declares that files inside the directory are encrypted, specifies the active cryptographic provider, and defines the key reference (fingerprint, key ID, or provider-specific identifier) along with inclusion/exclusion rules.
- Both the GUI and the CLI use this configuration to decrypt files on the fly exclusively in volatile memory when the user opens or processes them.

## 3. Provider-Agnostic Cryptographic Architecture

The core security layer must abstract key management and cryptographic operations behind a clean provider interface (trait/protocol) so the application is never locked into a single hardware vendor or protocol:

- **Provider Abstraction:** Define a modular `KeyProvider` / `CryptoBackend` interface supporting operations such as key discovery, provider availability checks, encryption, decryption, and user-presence prompts.
- **Version 1 Implementation (YubiKey / OpenPGP):** The initial backend must delegate all private key operations to a YubiKey via `gpg-agent` / OpenPGP Card (or PKCS#11). The private key must never be loaded into or touch host RAM.
- **Future Extensibility:** The architecture and per-folder config schema must cleanly accommodate future backends (such as FIDO2/age plugins, Apple Secure Enclave, PKCS#11 HSMs, or passkey-derived keys) without breaking existing vaults or requiring core rewrites.
- **File Encryption:** Standard hybrid encryption (for example, AES-256 symmetric cipher for payloads, with the session key protected by the configured provider).

## 4. Security & Zero Plaintext Persistence

- **No disk exposure:** Decrypted plaintext files must never be written to the internal SSD.
- **Volatile memory on macOS:** Mount an exclusive RAM-based virtual volume (for example, a RAM disk via `hdiutil` or a virtual filesystem layer using `macFUSE` / `FUSE-T`) to hold temporary decrypted files.
- **External application lifecycle (e.g., Microsoft Word):**
  1. The user opens an encrypted `.docx` file from `bastion-fs`.
  2. `bastion-fs` decrypts the file into the RAM volume via the configured provider and instructs macOS to open that temporary path with the associated application.
  3. A process/file watcher monitors modifications and detects when the external app closes the file descriptor.
  4. If changes occurred, `bastion-fs` re-encrypts the file and atomically replaces the original encrypted file on disk.
  5. `bastion-fs` immediately overwrites and deletes the copy in RAM, unmounting the ephemeral volume once no active files remain.

## 5. Command-Line Interface (CLI)

Build the `bastion-fs` CLI binary for daily terminal usage (Zsh), sharing the same core logic as the GUI:

- **Inspection:** Scan directories, detect `.bastion.*` configuration files, and report which files are encrypted, which are plaintext, the configured provider, and integrity status.
- **On-demand operations:** Explicit commands to initialize a secure folder (generate the config file for a chosen provider), encrypt or decrypt single or batch files, and open a file ephemerally from the terminal.
- **Automation:** Clean, script-friendly output compatible with shell scripts to integrate automated encrypted backups to external drives without exposing unencrypted data.

## 6. Graphical Interface (Finder-like)

- Column or list navigation with clear visual indicators showing the encryption status and active provider of each folder and file.
- Provider/token connection status indicator in the top bar.
- Direct double-click execution triggering the secure workflow defined in Section 4.

## 7. Performance & Scope

- Decryption and monitoring apply strictly to folders containing the configuration file, keeping CPU and RAM overhead minimal.
- Prevent UI freezes while waiting for physical touch confirmation or PIN entry on hardware providers by running operations asynchronously with a clear visual or CLI prompt.

## 8. Disaster Recovery Protocol (Documentation & Validation)

- Include an explicit warning and structured guide during the folder initialization flow to generate and store an offline backup of the master key or recovery passphrase (for example, physical storage in a safe) before encrypting real data, preventing permanent data loss if the primary hardware token or credential is lost or stolen.

## 9. Requested First Steps

Before writing the full codebase:

1. Propose the optimal macOS tech stack (evaluating Swift/SwiftUI paired with a Rust or C++ core for the CLI, provider abstraction, and safe memory handling).
2. Design the provider-agnostic `KeyProvider` interface and show how the v1 YubiKey/OpenPGP backend plugs into it.
3. Evaluate `macFUSE` / `FUSE-T` against a RAM disk (`hdiutil`) plus a file descriptor watcher for opening documents in third-party apps like Microsoft Word.
4. Define the per-folder `.bastion.toml` configuration schema and repository architecture.
5. Deliver a minimum viable product (MVP) of the `bastion-fs` CLI that detects the config file, authenticates via the v1 YubiKey/GPG provider, decrypts in RAM, opens the file, and wipes all traces upon closing.

