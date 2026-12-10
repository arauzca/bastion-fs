# bastion-fs Agent Rules

## Security & Hardware Token Invariants
- **Never modify `~/.gnupg`**: Terminal GnuPG (`~/.gnupg`) must remain 100% untouched. `BastionApp.app` (`bastion-ffi`) must exclusively use the isolated GUI GnuPG home at `~/.bastion/gnupg-gui` (`pinentry-mac` if installed, else `~/.bastion/bin/bastion-pinentry`) because `scdaemon` ignores `--pinentry-mode loopback` for physical YubiKey smartcards. Always terminate `~/.bastion/gnupg-gui` daemons on app shutdown (`bastion_ffi_shutdown`).
- **Protect YubiKey PIN retry counters**: Never automate PIN retries (3 wrong attempts lock the OpenPGP user PIN). Never run background smartcard/presence checks (`bastion_ffi_check_token_presence`) while an interactive unlock (`hardwarePromptSession != nil`) is active.
- **Never set `pcsc-shared` in `~/.bastion/gnupg-gui/scdaemon.conf`**: In GnuPG 2.5 `scdaemon`, `pcsc-shared` disables YubiKey `PINCACHE` (`if (opt.pcsc_shared) return;`) and triggers `SELECT APPLICATION` reselects that clear `did_chv2` and reset `PW1` on the YubiKey between operations. Keep exclusive PC/SC (`card-timeout 0`) while `GUI_TOKEN_UNLOCKED == true`, release the reader (`SCD DISCONNECT`) after presence checks while locked, and run `SCD DISCONNECT` + `RELOADAGENT` + `--kill scdaemon` on lock.
- **GnuPG 2.5 `--with-colons` smartcard detection**: In `gpg --with-colons --list-secret-keys`, field 14 (token S/N) is `"+"` for on-disk software secret keys, `"#"` for offline master stubs, and a hex serial only for hardware smartcards. Exclude `""`, `"#"`, and `"+"` when classifying hardware-backed keys.
- **Zero plaintext on persistent storage**: Decrypted workspace files may exist only on an ephemeral APFS RAM disk (`nobrowse`, `.metadata_never_index`, `.fseventsd/no_log`, Time Machine exclusion xattr). Never fall back to `/tmp` or disk-backed directories for decrypted sessions.
- **Language**: Keep all source code, comments, UI strings, CLI output, and documentation strictly in English.

## Build, Test & Sandbox Commands
- **Sandboxed Rust builds/tests**: Prefix sandboxed `cargo` commands with `DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer` and pass `--offline` (sandbox blocks `/var/db/xcode_select_link` and network):
  - `DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer cargo test --workspace --offline`
  - `DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer cargo build --release --workspace --offline`
- **Unsandboxed macOS packaging & live tests**: `./scripts/bundle-macos-app.sh`, `swift` scripts (`ModuleCache`), `open -a`, `osascript`, and live APFS RAM disk / `gpg-agent` socket tests require running outside the sandbox (`BypassSandbox: true`).
- **FFI header sync**: Whenever exported C signatures in `crates/bastion-ffi/src/lib.rs` change, update both `crates/bastion-ffi/include/bastion_ffi.h` and `macos/BastionApp/Sources/CBastionFFI/include/bastion_ffi.h`.
