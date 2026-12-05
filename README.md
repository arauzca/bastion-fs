# `bastion-fs`

**`bastion-fs`** is a local-first, per-folder encrypted file explorer and CLI for macOS backed by hardware cryptographic tokens (v1: **YubiKey / OpenPGP Card** via `gpg-agent` / `scdaemon`), designed for **zero plaintext persistence on internal storage**.

## Highlights

- **Per-Folder Selective Encryption:** Automatically activates whenever a directory (or an enclosing ancestor) contains a `.bastion.toml` configuration file. Zero background CPU/disk overhead on non-vault folders.
- **Provider-Agnostic Cryptography:** Clean `KeyProvider` trait separating symmetric payload encryption (`STREAM-AES-256-GCM`, 64 KiB authenticated chunks) from hardware key encapsulation. Private keys never touch host RAM.
- **Volatile APFS RAM Workspace:** Opening an encrypted document decrypts it strictly into an unprivileged, `0700`-restricted APFS RAM disk (`hdiutil` + `diskutil mount nobrowse`) with `.metadata_never_index`, `.fseventsd/no_log`, and Time Machine exclusion enabled.
- **Microsoft Word & Native App Safe-Save Support:** Directory-level watching + Darwin `libproc` open-FD inspection + editor lockfile detection (`~$*`, `.TemporaryItems`, `.~lock.*`, `.swp`) automatically syncs every `Cmd+S` back to disk with **zero additional YubiKey touches**, then securely zero-wipes and detaches the RAM volume upon document close.
- **Shared Core for CLI & Native macOS GUI:** Both the `bastion-fs` CLI binary (`crates/bastion-cli`) and the Finder-inspired Swift 6 / SwiftUI app (`macos/BastionApp`) execute the same audited Rust core (`crates/bastion-core`).

---

## Requirements

- macOS 14+ (tested on macOS 27.2.1 Apple Silicon)
- Rust toolchain (`rustc` / `cargo`)
- Swift 6 / Xcode Command Line Tools (for `BastionApp`)
- GnuPG (`brew install gnupg`) with your YubiKey OpenPGP Card configured

---

## Building

### Build & Test the Rust Workspace (`bastion-core`, `bastion-fs` CLI, `bastion-ffi`)

```zsh
cargo build --release --workspace
cargo test --workspace
```

The CLI binary is produced at `target/release/bastion-fs`.

### Build & Package the Native SwiftUI App (`BastionApp.app`)

Build a standalone, double-clickable macOS `.app` bundle (launchable from Finder, Dock, Spotlight, or `/Applications` with no Terminal window):

```zsh
./scripts/bundle-macos-app.sh
```

Launch the GUI app (optionally targeting a specific folder):

```zsh
open macos/dist/BastionApp.app
open -a macos/dist/BastionApp.app /tmp/bastion-demo
```

### Install Locally (`/Applications/Bastion.app` + `~/.local/bin/bastion-fs`)

To build and install both the native app and CLI locally (and update them cleanly after changes):

```zsh
./scripts/install-local.sh
```

> **Independent GUI PIN Dialog:** `BastionApp.app` runs its own isolated GnuPG home (`~/.bastion/gnupg-gui`) and **never modifies `~/.gnupg`**. Terminal GnuPG (`bastion-fs`, `gpg`, `git`) keeps your existing configuration untouched, while `BastionApp.app` automatically uses `pinentry-mac` if installed or its bundled native macOS `bastion-pinentry` dialog as fallback.

---

## CLI Quickstart (Zsh)

### 1. Discover Available Hardware Keys

```zsh
bastion-fs providers
```

### 2. Initialize a Secure Folder (with Disaster Recovery Confirmation)

Before encrypting real data, review [docs/DISASTER_RECOVERY.md](docs/DISASTER_RECOVERY.md) and ensure you hold an offline backup of your master key.

```zsh
bastion-fs init ~/Documents/Confidential \
  --key D1A2B3C4E5F60718293A4B5C6D7E8F9012345678 \
  --name "Confidential Records"
```

Optionally wrap every file header to a second offline recovery key as well:

```zsh
bastion-fs init ~/Documents/Confidential \
  --key <PRIMARY_YUBIKEY_FPR> \
  --recovery-key <OFFLINE_RECOVERY_FPR>
```

### 3. Encrypt Files & Inspect Vault Status

```zsh
# Encrypt a document and securely zero-wipe the plaintext original
bastion-fs encrypt ~/Documents/Confidential/contract.docx

# Inspect vault status, provider connection state, and container headers
bastion-fs status ~/Documents/Confidential --verify

# Machine-readable JSON output for Zsh pipelines
bastion-fs status ~/Documents/Confidential --json
```

### 4. Open Ephemerally in RAM (Microsoft Word, Preview, Vim, etc.)

```zsh
# Opens in default macOS app (e.g., Microsoft Word), auto-re-encrypts on Cmd+S,
# and securely wipes + unmounts the APFS RAM disk on Cmd+W.
bastion-fs open ~/Documents/Confidential/contract.docx.bastion

# Explicit macOS app or terminal editor
bastion-fs open ~/Documents/Confidential/contract.docx.bastion --app "Microsoft Word"
bastion-fs open ~/Documents/Confidential/notes.md.bastion --editor nvim
```

### 5. Automated Unattended Encrypted Backups (Zsh)

Because `.bastion.toml` pins the recipient's OpenPGP public key, automated scripts can encrypt new files and mirror ciphertext to an external drive **without the YubiKey inserted** and without exposing plaintext:

```zsh
#!/bin/zsh
set -euo pipefail

VAULT="$HOME/Documents/Confidential"
BACKUP_DRIVE="/Volumes/ExternalBackup/Confidential"

# 1. Encrypt any newly added plaintext files (zero hardware touches required)
bastion-fs encrypt "$VAULT" --recursive --json >/dev/null

# 2. Verify zero unprotected plaintext remains before syncing
PLAINTEXT_COUNT=$(bastion-fs status "$VAULT" --verify --json | jq -r '.plaintext_count')
if [[ "$PLAINTEXT_COUNT" -ne 0 ]]; then
  echo "Refusing backup: $PLAINTEXT_COUNT unprotected file(s) detected." >&2
  exit 1
fi

# 3. Mirror ciphertext and .bastion.toml to external drive
rsync -av --delete "$VAULT/" "$BACKUP_DRIVE/"
```

### 6. Orphaned RAM Volume Cleanup

If a process was terminated forcefully (`SIGKILL`), run:

```zsh
bastion-fs cleanup
```

---

## Documentation

- [Architecture & Cryptographic Specification](docs/ARCHITECTURE.md)
- [Disaster Recovery Protocol](docs/DISASTER_RECOVERY.md)
- [Original Specification](SPEC.md)
