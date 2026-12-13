use std::ffi::CStr;
use std::fs::File;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::io::FromRawFd;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use zeroize::{Zeroize, Zeroizing};

use crate::config::ProviderConfig;
use crate::crypto::DataEncryptionKey;
use crate::error::{BastionError, Result};
use crate::provider::pinentry::{
    inspect_pinentry_health, is_gui_token_unlocked, prepare_isolated_gui_gnupg_home,
    set_gui_token_unlocked, PinentryReadiness,
};
use crate::provider::{
    decode_dek_envelope, encode_dek_envelope, InteractionEvent, InteractionObserver, KeyDescriptor,
    KeyProvider, ProviderId, ProviderStatus, RecipientStanza, PROVIDER_YUBIKEY_OPENPGP,
};

/// Version 1 hardware-backed cryptographic provider delegating private-key operations
/// to a YubiKey OpenPGP Card via `gpg` / `gpg-agent` / `scdaemon`.
///
/// Private keys NEVER leave the YubiKey secure element or enter host RAM.
#[derive(Debug, Clone)]
pub struct YubiKeyOpenPgpProvider {
    gnupg_home: Option<PathBuf>,
    force_no_tty: bool,
    isolated_gui_mode: bool,
}

impl Default for YubiKeyOpenPgpProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl YubiKeyOpenPgpProvider {
    pub fn new() -> Self {
        Self {
            gnupg_home: None,
            force_no_tty: false,
            isolated_gui_mode: false,
        }
    }

    /// Create a provider bound to a custom `GNUPGHOME` (useful for isolated tests or custom setups).
    pub fn with_gnupg_home(gnupg_home: impl Into<PathBuf>) -> Self {
        Self {
            gnupg_home: Some(gnupg_home.into()),
            force_no_tty: false,
            isolated_gui_mode: false,
        }
    }

    /// Create a provider bound to `BastionApp.app`'s isolated `~/.bastion/gnupg-gui` home,
    /// leaving Terminal GnuPG (`~/.gnupg`) 100% untouched.
    pub fn new_isolated_gui() -> Result<Self> {
        let status = prepare_isolated_gui_gnupg_home(None, None, None)?;
        Ok(Self {
            gnupg_home: Some(status.gui_gnupg_home),
            force_no_tty: true,
            isolated_gui_mode: true,
        })
    }

    /// Simulate a GUI launch without a controlling terminal TTY (used by tests and headless callers).
    pub fn with_no_tty(mut self) -> Self {
        self.force_no_tty = true;
        self
    }

    /// Politely ask `scdaemon` to release an idle PC/SC reader handle (`SCD DISCONNECT`) so
    /// Terminal `~/.gnupg` and GUI `~/.bastion/gnupg-gui` can share the YubiKey seamlessly.
    fn release_card_handle(homedir: Option<&Path>) {
        if let Ok(agent_bin) = Self::resolve_binary("gpg-connect-agent") {
            let mut cmd = Command::new(agent_bin);
            if let Some(h) = homedir {
                cmd.arg("--homedir").arg(h).env("GNUPGHOME", h);
            }
            let _ = cmd
                .args(["SCD DISCONNECT", "/bye"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }

    fn refresh_card_stubs_in_home(&self) {
        if let Ok(mut cmd) = self.gpg_cmd(None) {
            let _ = cmd
                .args(["--batch", "--quiet", "--card-status"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }

    pub fn resolve_binary_pub(name: &str) -> Result<PathBuf> {
        Self::resolve_binary(name)
    }

    fn resolve_binary(name: &str) -> Result<PathBuf> {
        if let Ok(path_var) = std::env::var("PATH") {
            for dir in std::env::split_paths(&path_var) {
                let candidate = dir.join(name);
                if candidate.is_file() {
                    return Ok(candidate);
                }
            }
        }
        // Fallback locations for macOS LaunchServices GUI apps where Homebrew is not in PATH.
        for fallback_dir in ["/opt/homebrew/bin", "/usr/local/bin", "/usr/bin"] {
            let candidate = Path::new(fallback_dir).join(name);
            if candidate.is_file() {
                return Ok(candidate);
            }
        }
        Err(BastionError::Provider {
            provider: PROVIDER_YUBIKEY_OPENPGP.into(),
            message: format!(
                "required GnuPG binary '{name}' not found in PATH, /opt/homebrew/bin, or /usr/local/bin"
            ),
        })
    }

    fn gpg_cmd(&self, override_home: Option<&Path>) -> Result<Command> {
        let gpg = Self::resolve_binary("gpg")?;
        let mut cmd = Command::new(gpg);
        if let Some(home) = override_home.or(self.gnupg_home.as_deref()) {
            cmd.arg("--homedir").arg(home);
            cmd.env("GNUPGHOME", home);
        }
        Ok(cmd)
    }

    fn kill_ephemeral_daemons(home: &Path) {
        if let Ok(gpgconf) = Self::resolve_binary("gpgconf") {
            let _ = Command::new(gpgconf)
                .arg("--homedir")
                .arg(home)
                .args(["--kill", "all"])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }

    fn detect_tty_path() -> Option<String> {
        for fd in [libc::STDIN_FILENO, libc::STDERR_FILENO, libc::STDOUT_FILENO] {
            // SAFETY: `isatty` and `ttyname` are standard POSIX calls on standard file descriptors.
            unsafe {
                if libc::isatty(fd) == 1 {
                    let ptr = libc::ttyname(fd);
                    if !ptr.is_null() {
                        if let Ok(s) = CStr::from_ptr(ptr).to_str() {
                            return Some(s.to_string());
                        }
                    }
                }
            }
        }
        std::env::var("GPG_TTY").ok().filter(|v| !v.is_empty())
    }

    fn update_agent_startup_tty(&self, tty: &str) {
        if let Ok(agent_bin) = Self::resolve_binary("gpg-connect-agent") {
            let mut cmd = Command::new(agent_bin);
            if let Some(home) = self.gnupg_home.as_deref() {
                cmd.arg("--homedir").arg(home);
                cmd.env("GNUPGHOME", home);
            }
            cmd.env("GPG_TTY", tty);
            let _ = cmd
                .args(["updatestartuptty", "/bye"])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }

    /// Query `gpg-connect-agent "SCD SERIALNO" /bye` without prompting for PIN or touch
    /// and without resetting an active unlocked GUI smartcard session.
    pub fn connected_card_aid(&self) -> Option<String> {
        let query_serial = || -> Option<String> {
            let agent_bin = Self::resolve_binary("gpg-connect-agent").ok()?;
            let mut cmd = Command::new(agent_bin);
            if let Some(home) = self.gnupg_home.as_deref() {
                cmd.arg("--homedir").arg(home);
                cmd.env("GNUPGHOME", home);
            }
            let output = cmd
                .args(["SCD SERIALNO", "/bye"])
                .stdin(Stdio::null())
                .output()
                .ok()?;
            if !output.status.success() {
                return None;
            }
            let stdout = String::from_utf8_lossy(&output.stdout);
            for line in stdout.lines() {
                if let Some(rest) = line.strip_prefix("S SERIALNO ") {
                    let aid = rest.split_whitespace().next()?.trim();
                    if !aid.is_empty() && !aid.eq_ignore_ascii_case("none") {
                        return Some(aid.to_string());
                    }
                }
            }
            None
        };

        let mut aid = query_serial();
        // Only if GUI scdaemon could not read the card (e.g. Terminal ~/.gnupg holds an
        // exclusive lock), politely release Terminal's idle handle and retry once.
        if aid.is_none() && self.isolated_gui_mode {
            Self::release_card_handle(None);
            aid = query_serial();
        }
        // While BastionApp is in the locked state, immediately release our PC/SC reader handle
        // after presence checks so Terminal gpg / ykman can freely access the YubiKey.
        if self.isolated_gui_mode && !is_gui_token_unlocked() {
            Self::release_card_handle(self.gnupg_home.as_deref());
        }
        aid
    }

    /// Export the ASCII-armored OpenPGP public key for pinning in `.bastion.toml`.
    pub fn export_public_key_armored(&self, key_id: &str) -> Result<String> {
        let output = self
            .gpg_cmd(None)?
            .args(["--batch", "--armor", "--export", key_id])
            .stdin(Stdio::null())
            .output()?;
        if !output.status.success() {
            return Err(BastionError::Provider {
                provider: PROVIDER_YUBIKEY_OPENPGP.into(),
                message: format!(
                    "failed to export public key '{key_id}': {}",
                    String::from_utf8_lossy(&output.stderr).trim()
                ),
            });
        }
        let armored = String::from_utf8_lossy(&output.stdout).trim().to_string();
        if !armored.contains("BEGIN PGP PUBLIC KEY BLOCK") {
            return Err(BastionError::Provider {
                provider: PROVIDER_YUBIKEY_OPENPGP.into(),
                message: format!("no public key block found for '{key_id}'"),
            });
        }
        Ok(armored)
    }

    fn list_parsed_secret_keys(&self) -> Result<Vec<ParsedSecretKey>> {
        let output = self
            .gpg_cmd(None)?
            .args(["--batch", "--with-colons", "--list-secret-keys"])
            .stdin(Stdio::null())
            .output()?;
        if !output.status.success() {
            // An empty keyring exits 0 or 2 depending on GnuPG version; distinguish real failures.
            let stderr = String::from_utf8_lossy(&output.stderr);
            if stderr.contains("No secret key") || output.stdout.is_empty() {
                return Ok(Vec::new());
            }
            return Err(BastionError::Provider {
                provider: PROVIDER_YUBIKEY_OPENPGP.into(),
                message: format!("gpg --list-secret-keys failed: {}", stderr.trim()),
            });
        }
        Ok(parse_gpg_secret_colons(&String::from_utf8_lossy(
            &output.stdout,
        )))
    }

    fn find_matching_key<'a>(
        keys: &'a [ParsedSecretKey],
        key_id: &str,
    ) -> Option<&'a ParsedSecretKey> {
        let needle = normalize_key_id(key_id);
        keys.iter().find(|k| {
            normalize_key_id(&k.primary_fpr) == needle
                || normalize_key_id(&k.primary_fpr).ends_with(&needle)
                || k.encryption_subkey_fpr
                    .as_deref()
                    .is_some_and(|sf| normalize_key_id(sf) == needle || normalize_key_id(sf).ends_with(&needle))
        })
    }
}

#[derive(Debug, Clone)]
struct ParsedSecretKey {
    primary_fpr: String,
    uid_label: String,
    has_encryption_cap: bool,
    encryption_subkey_fpr: Option<String>,
    encryption_hardware_backed: bool,
    encryption_card_serial: Option<String>,
}

fn normalize_key_id(s: &str) -> String {
    s.trim()
        .trim_start_matches("0x")
        .trim_start_matches("0X")
        .replace(' ', "")
        .to_ascii_uppercase()
}

fn serial_matches(connected_aid: &str, expected: &str) -> bool {
    let a = normalize_key_id(connected_aid);
    let e = normalize_key_id(expected);
    a == e || a.contains(&e) || e.contains(&a)
}

/// Parse `gpg --batch --with-colons --list-secret-keys` output.
///
/// In GnuPG 2.x `--with-colons` output, field 14 (0-indexed) of `sec` and `ssb` records indicates
/// secret key storage:
/// - `""` or `"+"` => on-disk software secret key (in `private-keys-v1.d`)
/// - `"#"` => offline stub (secret key removed)
/// - `<serial>` (hex card serial / AID, e.g. `D27600012401...`) => hardware smartcard stub (YubiKey)
fn is_smartcard_serial_field(field: &str) -> bool {
    let s = field.trim();
    !s.is_empty() && s != "#" && s != "+"
}

fn parse_gpg_secret_colons(stdout: &str) -> Vec<ParsedSecretKey> {
    #[derive(Copy, Clone, PartialEq, Eq)]
    enum ActiveRecord {
        None,
        Primary,
        Subkey,
    }

    let mut result = Vec::new();
    let mut current: Option<ParsedSecretKey> = None;
    let mut active = ActiveRecord::None;
    let mut active_subkey_can_encrypt = false;

    for line in stdout.lines() {
        let fields: Vec<&str> = line.split(':').collect();
        if fields.is_empty() {
            continue;
        }
        match fields[0] {
            "sec" => {
                if let Some(prev) = current.take() {
                    if !prev.primary_fpr.is_empty() {
                        result.push(prev);
                    }
                }
                let caps = fields.get(11).copied().unwrap_or("");
                let serial_field = fields.get(14).copied().unwrap_or("").trim();
                let is_hw = is_smartcard_serial_field(serial_field);
                let primary_can_enc = caps.contains('e');
                current = Some(ParsedSecretKey {
                    primary_fpr: String::new(),
                    uid_label: String::new(),
                    has_encryption_cap: caps.contains('e') || caps.contains('E'),
                    encryption_subkey_fpr: None,
                    encryption_hardware_backed: primary_can_enc && is_hw,
                    encryption_card_serial: if primary_can_enc && is_hw {
                        Some(serial_field.to_string())
                    } else {
                        None
                    },
                });
                active = ActiveRecord::Primary;
            }
            "ssb" => {
                let caps = fields.get(11).copied().unwrap_or("");
                let serial_field = fields.get(14).copied().unwrap_or("").trim();
                active_subkey_can_encrypt = caps.contains('e');
                let subkey_hw = is_smartcard_serial_field(serial_field);
                let subkey_serial = if subkey_hw {
                    Some(serial_field.to_string())
                } else {
                    None
                };
                if active_subkey_can_encrypt {
                    if let Some(ref mut cur) = current {
                        cur.has_encryption_cap = true;
                        cur.encryption_hardware_backed = subkey_hw;
                        cur.encryption_card_serial = subkey_serial;
                    }
                }
                active = ActiveRecord::Subkey;
            }
            "fpr" => {
                let fpr = fields.get(9).copied().unwrap_or("").trim().to_string();
                if let Some(ref mut cur) = current {
                    match active {
                        ActiveRecord::Primary if cur.primary_fpr.is_empty() => {
                            cur.primary_fpr = fpr;
                        }
                        ActiveRecord::Subkey if active_subkey_can_encrypt => {
                            cur.encryption_subkey_fpr = Some(fpr);
                        }
                        _ => {}
                    }
                }
            }
            "uid" => {
                if let Some(ref mut cur) = current {
                    if cur.uid_label.is_empty() {
                        let uid = fields.get(9).copied().unwrap_or("").trim();
                        if !uid.is_empty() {
                            cur.uid_label = uid.to_string();
                        }
                    }
                }
            }
            _ => {}
        }
    }

    if let Some(prev) = current {
        if !prev.primary_fpr.is_empty() {
            result.push(prev);
        }
    }

    result
}

impl KeyProvider for YubiKeyOpenPgpProvider {
    fn id(&self) -> ProviderId {
        ProviderId::new(PROVIDER_YUBIKEY_OPENPGP)
    }

    fn discover_keys(&self) -> Result<Vec<KeyDescriptor>> {
        let parsed = self.list_parsed_secret_keys()?;
        let mut keys = Vec::new();
        for item in parsed {
            if !item.has_encryption_cap {
                continue;
            }
            let public_material = self.export_public_key_armored(&item.primary_fpr).ok();
            keys.push(KeyDescriptor {
                provider: self.id(),
                key_id: item.primary_fpr,
                label: if item.uid_label.is_empty() {
                    "(unnamed OpenPGP key)".to_string()
                } else {
                    item.uid_label
                },
                hardware_backed: item.encryption_hardware_backed,
                device_serial: item.encryption_card_serial,
                public_material,
            });
        }
        Ok(keys)
    }

    fn check_status(&self, config: &ProviderConfig) -> Result<ProviderStatus> {
        if let Err(e) = Self::resolve_binary("gpg") {
            return Ok(ProviderStatus::Unavailable {
                reason: e.to_string(),
            });
        }

        let keys = self.list_parsed_secret_keys().unwrap_or_default();
        let matched = Self::find_matching_key(&keys, &config.key_id);
        let connected_aid = self.connected_card_aid();

        if !config.require_hardware_token {
            if let Some(k) = matched {
                // If this key is actually a physical smartcard stub (e.g., Backup YubiKey #2),
                // verify that its specific YubiKey is currently inserted rather than blindly
                // reporting Ready when another card (or no card) is connected.
                if k.encryption_hardware_backed {
                    let expected = config
                        .card_serial
                        .as_deref()
                        .or(k.encryption_card_serial.as_deref());
                    if let Some(aid) = connected_aid {
                        if expected.is_none_or(|exp| serial_matches(&aid, exp)) {
                            return Ok(ProviderStatus::Ready {
                                token_label: "YubiKey OpenPGP Card".into(),
                                serial: Some(aid),
                                touch_required: config.require_touch_prompt,
                            });
                        }
                        return Ok(ProviderStatus::EncryptionOnly {
                            reason: format!(
                                "Connected OpenPGP card ({aid}) does not match expected hardware key"
                            ),
                            expected_serial: expected.map(str::to_string),
                        });
                    }
                    return Ok(ProviderStatus::EncryptionOnly {
                        reason: "Hardware YubiKey for this key is not currently inserted".into(),
                        expected_serial: expected.map(str::to_string),
                    });
                }
                return Ok(ProviderStatus::Ready {
                    token_label: "GnuPG OpenPGP Keyring".into(),
                    serial: connected_aid,
                    touch_required: false,
                });
            }
            if config.public_key_armored.is_some() {
                return Ok(ProviderStatus::EncryptionOnly {
                    reason: "Pinned public key available; secret key not found in local GnuPG keyring".into(),
                    expected_serial: config.card_serial.clone(),
                });
            }
            return Ok(ProviderStatus::Unavailable {
                reason: format!("OpenPGP key '{}' not found in GnuPG keyring", config.key_id),
            });
        }

        // Hardware token mode (default for v1 YubiKey).
        match (matched, connected_aid) {
            (Some(k), Some(aid)) => {
                if !k.encryption_hardware_backed {
                    return Ok(ProviderStatus::Unavailable {
                        reason: format!(
                            "Key '{}' is a software private key on disk, but require_hardware_token = true",
                            config.key_id
                        ),
                    });
                }
                let expected = config
                    .card_serial
                    .as_deref()
                    .or(k.encryption_card_serial.as_deref());
                if let Some(exp) = expected {
                    if !serial_matches(&aid, exp) {
                        return Ok(ProviderStatus::EncryptionOnly {
                            reason: format!(
                                "Connected OpenPGP card ({aid}) does not match expected serial ({exp})"
                            ),
                            expected_serial: Some(exp.to_string()),
                        });
                    }
                }
                Ok(ProviderStatus::Ready {
                    token_label: "YubiKey OpenPGP Card".into(),
                    serial: Some(aid),
                    touch_required: config.require_touch_prompt,
                })
            }
            (Some(k), None) => Ok(ProviderStatus::EncryptionOnly {
                reason: "YubiKey / OpenPGP smartcard is not currently inserted (public-key encryption remains available)".into(),
                expected_serial: config
                    .card_serial
                    .clone()
                    .or_else(|| k.encryption_card_serial.clone()),
            }),
            (None, _) if config.public_key_armored.is_some() => Ok(ProviderStatus::EncryptionOnly {
                reason: "Pinned public key available for encryption; import card stub (`gpg --card-status`) to decrypt".into(),
                expected_serial: config.card_serial.clone(),
            }),
            (None, _) => Ok(ProviderStatus::Unavailable {
                reason: format!(
                    "OpenPGP key '{}' not found in keyring and no pinned public_key_armored present",
                    config.key_id
                ),
            }),
        }
    }

    fn wrap_dek(
        &self,
        config: &ProviderConfig,
        dek: &DataEncryptionKey,
        aad_context: &[u8],
        observer: &dyn InteractionObserver,
    ) -> Result<RecipientStanza> {
        let envelope = encode_dek_envelope(dek, aad_context);

        // When public_key_armored is pinned in `.bastion.toml`, encrypt using an isolated
        // temporary GNUPGHOME so unattended/offline encryption never mutates `~/.gnupg`
        // and works even without the YubiKey inserted.
        let temp_home = if let Some(armored) = config.public_key_armored.as_deref() {
            let dir = tempfile::Builder::new()
                .prefix("bst-gpg-")
                .tempdir_in("/tmp")
                .or_else(|_| tempfile::tempdir())?;
            fs_set_mode_0700(dir.path())?;
            let mut import_child = self
                .gpg_cmd(Some(dir.path()))?
                .args(["--batch", "--quiet", "--import"])
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()?;
            if let Some(mut stdin) = import_child.stdin.take() {
                stdin.write_all(armored.as_bytes())?;
            }
            let import_out = import_child.wait_with_output()?;
            if !import_out.status.success() {
                Self::kill_ephemeral_daemons(dir.path());
                return Err(BastionError::Provider {
                    provider: PROVIDER_YUBIKEY_OPENPGP.into(),
                    message: format!(
                        "failed to import pinned public_key_armored: {}",
                        String::from_utf8_lossy(&import_out.stderr).trim()
                    ),
                });
            }
            Some(dir)
        } else {
            None
        };

        let override_home = temp_home.as_ref().map(|d| d.path());
        let mut child = self
            .gpg_cmd(override_home)?
            .args([
                "--batch",
                "--yes",
                "--quiet",
                "--trust-model",
                "always",
                "--recipient",
                &config.key_id,
                "--encrypt",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;

        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(envelope.as_slice())?;
        }
        let output = child.wait_with_output()?;

        if let Some(ref dir) = temp_home {
            Self::kill_ephemeral_daemons(dir.path());
        }

        if !output.status.success() {
            return Err(BastionError::Provider {
                provider: PROVIDER_YUBIKEY_OPENPGP.into(),
                message: format!(
                    "gpg --encrypt failed for key '{}': {}",
                    config.key_id,
                    String::from_utf8_lossy(&output.stderr).trim()
                ),
            });
        }

        observer.on_event(InteractionEvent::Completed);
        Ok(RecipientStanza {
            provider: self.id(),
            key_id: config.key_id.clone(),
            params: serde_json::json!({
                "protocol": "openpgp",
                "card_serial": config.card_serial,
            }),
            wrapped_dek: output.stdout,
        })
    }

    fn unwrap_dek(
        &self,
        config: &ProviderConfig,
        stanza: &RecipientStanza,
        aad_context: &[u8],
        observer: &dyn InteractionObserver,
    ) -> Result<DataEncryptionKey> {
        if self.isolated_gui_mode && !is_gui_token_unlocked() {
            // Release any idle PC/SC reader lock held by Terminal ~/.gnupg before GUI scdaemon accesses the YubiKey.
            Self::release_card_handle(None);
        }

        let mut keys = self.list_parsed_secret_keys()?;
        if self.isolated_gui_mode
            && Self::find_matching_key(&keys, &stanza.key_id)
                .or_else(|| Self::find_matching_key(&keys, &config.key_id))
                .is_none()
        {
            self.refresh_card_stubs_in_home();
            keys = self.list_parsed_secret_keys()?;
        }
        let matched = Self::find_matching_key(&keys, &stanza.key_id)
            .or_else(|| Self::find_matching_key(&keys, &config.key_id));

        if config.require_hardware_token {
            match matched {
                Some(k) if k.encryption_hardware_backed => {}
                Some(_) => {
                    return Err(BastionError::HardwareTokenRequired(format!(
                        "OpenPGP key '{}' is stored as a software key on disk, but vault policy sets require_hardware_token = true",
                        stanza.key_id
                    )));
                }
                None => {
                    return Err(BastionError::HardwareTokenRequired(format!(
                        "No OpenPGP smartcard stub found in GnuPG for key '{}'. Insert your YubiKey and run `gpg --card-status`.",
                        stanza.key_id
                    )));
                }
            }
        }

        let tty_opt = if self.force_no_tty {
            None
        } else {
            Self::detect_tty_path()
        };
        if let Some(ref tty) = tty_opt {
            self.update_agent_startup_tty(tty);
        }

        // Prefer out-of-process `pinentry-mac` or Terminal TTY pinentry when available.
        // Automatically engage `--pinentry-mode loopback --command-fd` fallback ONLY when
        // running headless/standalone GUI without a TTY and without a GUI pinentry configured.
        let use_loopback = tty_opt.is_none()
            && !matches!(
                inspect_pinentry_health(self.gnupg_home.as_deref()),
                PinentryReadiness::GuiReady { .. }
            );

        let mut cmd = self.gpg_cmd(None)?;
        let mut cmd_pipe_read_fd: Option<libc::c_int> = None;
        let mut cmd_pipe_writer: Option<File> = None;

        if use_loopback {
            let mut fds = [0 as libc::c_int; 2];
            // SAFETY: `pipe` initializes a valid OS pipe descriptor pair.
            if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
                return Err(BastionError::Io(std::io::Error::last_os_error()));
            }
            let (read_fd, write_fd) = (fds[0], fds[1]);
            // Set FD_CLOEXEC on both ends in parent; clear FD_CLOEXEC on read_fd only inside child pre_exec.
            unsafe {
                let _ = libc::fcntl(read_fd, libc::F_SETFD, libc::FD_CLOEXEC);
                let _ = libc::fcntl(write_fd, libc::F_SETFD, libc::FD_CLOEXEC);
            }
            cmd_pipe_read_fd = Some(read_fd);
            // SAFETY: `write_fd` is a freshly created pipe write descriptor owned exclusively here.
            cmd_pipe_writer = Some(unsafe { File::from_raw_fd(write_fd) });

            cmd.args([
                "--yes",
                "--no-tty",
                "--status-fd",
                "2",
                "--pinentry-mode",
                "loopback",
                "--command-fd",
                &read_fd.to_string(),
                "--decrypt",
            ]);
            // SAFETY: `fcntl(F_SETFD, 0)` is POSIX async-signal-safe and clears CLOEXEC for `gpg` child only.
            unsafe {
                cmd.pre_exec(move || {
                    if libc::fcntl(read_fd, libc::F_SETFD, 0) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
        } else {
            cmd.args(["--batch", "--yes", "--status-fd", "2", "--decrypt"]);
            if let Some(ref tty) = tty_opt {
                cmd.env("GPG_TTY", tty);
            }
        }

        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let spawn_res = cmd.spawn();
        if let Some(rfd) = cmd_pipe_read_fd {
            // Parent must close the read end immediately so dropping `cmd_pipe_writer` delivers EOF to `gpg`.
            unsafe {
                let _ = libc::close(rfd);
            }
        }
        let mut child = spawn_res?;
        let child_pid = child.id();
        let mut stdin = child.stdin.take().ok_or_else(|| BastionError::Provider {
            provider: PROVIDER_YUBIKEY_OPENPGP.into(),
            message: "failed to open gpg stdin pipe".into(),
        })?;
        let mut stdout = child.stdout.take().ok_or_else(|| BastionError::Provider {
            provider: PROVIDER_YUBIKEY_OPENPGP.into(),
            message: "failed to open gpg stdout pipe".into(),
        })?;
        let stderr = child.stderr.take().ok_or_else(|| BastionError::Provider {
            provider: PROVIDER_YUBIKEY_OPENPGP.into(),
            message: "failed to open gpg stderr status pipe".into(),
        })?;

        let wrapped_bytes = stanza.wrapped_dek.clone();
        let writer_handle = thread::spawn(move || -> std::io::Result<()> {
            stdin.write_all(&wrapped_bytes)?;
            stdin.flush()?;
            Ok(())
        });

        let finished = Arc::new(AtomicBool::new(false));
        let pin_active = Arc::new(AtomicBool::new(false));
        let touch_emitted = Arc::new(AtomicBool::new(false));
        let saw_bad_passphrase = Arc::new(AtomicBool::new(false));
        let cancelled = Arc::new(AtomicBool::new(false));

        let serial_hint = config
            .card_serial
            .clone()
            .or_else(|| matched.and_then(|m| m.encryption_card_serial.clone()));

        let mut stderr_lines = Vec::new();
        let mut decrypted = Zeroizing::new(Vec::with_capacity(64));

        thread::scope(|scope| -> Result<()> {
            let finished_cancel = Arc::clone(&finished);
            let cancelled_flag = Arc::clone(&cancelled);
            let _cancel_handle = scope.spawn(move || {
                while !finished_cancel.load(Ordering::SeqCst) {
                    if observer.is_cancelled() {
                        cancelled_flag.store(true, Ordering::SeqCst);
                        // SAFETY: Terminate only the spawned `gpg` child PID owned by this call.
                        unsafe {
                            let _ = libc::kill(child_pid as libc::pid_t, libc::SIGTERM);
                        }
                        break;
                    }
                    thread::sleep(Duration::from_millis(100));
                }
            });

            let finished_timer = Arc::clone(&finished);
            let pin_timer = Arc::clone(&pin_active);
            let touch_timer = Arc::clone(&touch_emitted);
            let timer_key_id = stanza.key_id.clone();
            let timer_serial = serial_hint.clone();
            let require_touch = config.require_touch_prompt && config.require_hardware_token;
            let provider_id = self.id();

            // Non-blocking touch prompt helper: when gpg-agent already caches the PIN,
            // GnuPG waits silently on the YubiKey APDU without emitting a dedicated TOUCH line.
            // If decryption is still waiting after 300ms and PIN entry is not active, surface
            // `AwaitingTouch` immediately so the user knows to tap their YubiKey.
            let _timer_handle = scope.spawn(move || {
                if !require_touch {
                    return;
                }
                thread::sleep(Duration::from_millis(300));
                if !finished_timer.load(Ordering::SeqCst)
                    && !pin_timer.load(Ordering::SeqCst)
                    && !touch_timer.swap(true, Ordering::SeqCst)
                {
                    observer.on_event(InteractionEvent::AwaitingTouch {
                        provider: provider_id,
                        key_id: timer_key_id,
                        serial: timer_serial,
                    });
                }
            });

            let status_pin = Arc::clone(&pin_active);
            let status_touch = Arc::clone(&touch_emitted);
            let status_bad = Arc::clone(&saw_bad_passphrase);
            let status_key_id = stanza.key_id.clone();
            let status_serial = serial_hint.clone();
            let status_provider_id = self.id();
            let require_touch_status = config.require_touch_prompt;

            let stderr_handle = scope.spawn(move || -> Vec<String> {
                let mut collected = Vec::new();
                let mut cmd_writer = cmd_pipe_writer;
                let mut pin_attempts = 0usize;
                let reader = BufReader::new(stderr);
                for line in reader.lines().map_while(std::result::Result::ok) {
                    if let Some(status) = line.strip_prefix("[GNUPG:] ") {
                        if status.starts_with("CARDCTRL 4") {
                            observer.on_event(InteractionEvent::AwaitingTokenInsertion {
                                provider: status_provider_id.clone(),
                                expected_serial: status_serial.clone(),
                            });
                        } else if status.starts_with("BAD_PASSPHRASE") {
                            status_bad.store(true, Ordering::SeqCst);
                            // Close command pipe immediately so GnuPG never retries automatically.
                            cmd_writer.take();
                        } else if status.starts_with("GET_HIDDEN ") {
                            status_pin.store(true, Ordering::SeqCst);
                            // SAFETY INVARIANT: Allow at most 1 interactive PIN submission per
                            // `unwrap_dek` call to protect the YubiKey's 3-try User PIN counter.
                            if pin_attempts >= 1 || status_bad.load(Ordering::SeqCst) {
                                cmd_writer.take();
                            } else if let Some(ref mut writer) = cmd_writer {
                                pin_attempts += 1;
                                let prompt = format!(
                                    "Enter OpenPGP PIN / passphrase for key {}",
                                    status_key_id
                                );
                                match observer.request_pin(
                                    &status_provider_id,
                                    &status_key_id,
                                    &prompt,
                                ) {
                                    Some(mut pin) => {
                                        let sanitized: String = pin
                                            .chars()
                                            .filter(|&c| c != '\r' && c != '\n')
                                            .collect();
                                        let mut payload = Zeroizing::new(sanitized);
                                        let _ = writer.write_all(payload.as_bytes());
                                        let _ = writer.write_all(b"\n");
                                        let _ = writer.flush();
                                        payload.zeroize();
                                        pin.zeroize();
                                    }
                                    None => {
                                        // User cancelled; close pipe without submitting any PIN.
                                        cmd_writer.take();
                                    }
                                }
                            }
                        } else if status.starts_with("NEED_PASSPHRASE_PIN")
                            || status.starts_with("INQUIRE_MAXLEN")
                            || status.starts_with("PINENTRY_LAUNCHED")
                        {
                            status_pin.store(true, Ordering::SeqCst);
                            observer.on_event(InteractionEvent::AwaitingPin {
                                provider: status_provider_id.clone(),
                                key_id: status_key_id.clone(),
                            });
                        } else if status.starts_with("GOOD_PASSPHRASE")
                            || status.starts_with("GOT_IT")
                        {
                            status_pin.store(false, Ordering::SeqCst);
                            if require_touch_status && !status_touch.swap(true, Ordering::SeqCst) {
                                observer.on_event(InteractionEvent::AwaitingTouch {
                                    provider: status_provider_id.clone(),
                                    key_id: status_key_id.clone(),
                                    serial: status_serial.clone(),
                                });
                            }
                        }
                    } else if !line.trim().is_empty() {
                        collected.push(line);
                    }
                }
                drop(cmd_writer);
                collected
            });

            stdout.read_to_end(&mut decrypted)?;
            finished.store(true, Ordering::SeqCst);
            if let Ok(lines) = stderr_handle.join() {
                stderr_lines = lines;
            }
            Ok(())
        })?;

        let _ = writer_handle.join();
        let exit_status = child.wait()?;
        if !exit_status.success() {
            if self.isolated_gui_mode && !is_gui_token_unlocked() {
                Self::release_card_handle(self.gnupg_home.as_deref());
            }
            if cancelled.load(Ordering::SeqCst) {
                return Err(BastionError::Provider {
                    provider: PROVIDER_YUBIKEY_OPENPGP.into(),
                    message: "Decryption cancelled by user".into(),
                });
            }
            if saw_bad_passphrase.load(Ordering::SeqCst) {
                return Err(BastionError::Provider {
                    provider: PROVIDER_YUBIKEY_OPENPGP.into(),
                    message: "Incorrect OpenPGP PIN or passphrase (aborted after 1 attempt to protect your YubiKey retry counter)".into(),
                });
            }
            let err_summary = stderr_lines.join(" | ");
            return Err(BastionError::Provider {
                provider: PROVIDER_YUBIKEY_OPENPGP.into(),
                message: format!("gpg --decrypt failed (exit {exit_status}): {err_summary}"),
            });
        }

        if self.isolated_gui_mode {
            set_gui_token_unlocked(true);
        }
        observer.on_event(InteractionEvent::Completed);
        decode_dek_envelope(&decrypted, aad_context)
    }
}

fn fs_set_mode_0700(path: &Path) -> Result<()> {
    let mut perms = std::fs::metadata(path)?.permissions();
    perms.set_mode(0o700);
    std::fs::set_permissions(path, perms)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::provider::NoopObserver;
    use std::collections::BTreeMap;

    #[test]
    fn parses_hardware_stub_vs_software_key_colons() {
        let sample = "\
sec:u:4096:1:1111222233334444:1700000000:::u:::scESC:::#::23::0:\n\
fpr:::::::::AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:\n\
uid:u::::1700000000::HASH::Alice Hardware <alice@example.com>::::::::::0:\n\
ssb:u:4096:1:5555666677778888:1700000000::::::e:::D2760001240103040006123456780000::23:\n\
fpr:::::::::BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB:\n\
sec:u:255:22:9999AAAABBBBCCCC:1700000000:::u:::scESC:::+::ed25519:::0:\n\
fpr:::::::::CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC:\n\
uid:u::::1700000000::HASH2::Bob Software <bob@example.com>::::::::::0:\n\
ssb:u:255:18:DDDDEEEEFFFF0000:1700000000::::::e:::+::cv25519:\n\
fpr:::::::::DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD:\n";

        let parsed = parse_gpg_secret_colons(sample);
        assert_eq!(parsed.len(), 2);

        assert_eq!(parsed[0].primary_fpr, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
        assert!(parsed[0].encryption_hardware_backed);
        assert_eq!(
            parsed[0].encryption_card_serial.as_deref(),
            Some("D2760001240103040006123456780000")
        );

        assert_eq!(parsed[1].primary_fpr, "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC");
        assert!(!parsed[1].encryption_hardware_backed);
        assert!(parsed[1].encryption_card_serial.is_none());
    }

    fn unix_socket_connect_permitted() -> bool {
        use std::os::unix::net::{UnixListener, UnixStream};
        let path = format!("/tmp/bst-core-probe-{}.sock", std::process::id());
        let _ = std::fs::remove_file(&path);
        let ok = UnixListener::bind(&path)
            .and_then(|_l| UnixStream::connect(&path))
            .is_ok();
        let _ = std::fs::remove_file(&path);
        ok
    }

    #[test]
    fn real_gnupg_isolated_roundtrip_and_hardware_policy_enforcement() {
        if !unix_socket_connect_permitted() {
            eprintln!("Skipping gpg-agent IPC test: AF_UNIX connect() blocked by sandbox");
            return;
        }
        let Ok(gpg_bin) = YubiKeyOpenPgpProvider::resolve_binary("gpg") else {
            return;
        };
        let gnupg_dir = tempfile::Builder::new()
            .prefix("bst-test-gpg-")
            .tempdir_in("/tmp")
            .unwrap();
        fs_set_mode_0700(gnupg_dir.path()).unwrap();

        if let Ok(agent_bin) = YubiKeyOpenPgpProvider::resolve_binary("gpg-agent") {
            let _ = Command::new(agent_bin)
                .arg("--homedir")
                .arg(gnupg_dir.path())
                .env("GNUPGHOME", gnupg_dir.path())
                .arg("--daemon")
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }

        // Generate an isolated unprotected Ed25519/Cv25519 keypair in temp GNUPGHOME.
        let batch_params = "\
%echo Generating test key
Key-Type: eddsa
Key-Curve: ed25519
Key-Usage: cert,sign
Subkey-Type: ecdh
Subkey-Curve: cv25519
Subkey-Usage: encrypt
Name-Real: Bastion Automated Test
Name-Email: test@bastion-fs.local
Expire-Date: 0
%no-protection
%commit
";
        let mut gen = Command::new(&gpg_bin)
            .arg("--homedir")
            .arg(gnupg_dir.path())
            .env("GNUPGHOME", gnupg_dir.path())
            .args(["--batch", "--gen-key"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        gen.stdin
            .take()
            .unwrap()
            .write_all(batch_params.as_bytes())
            .unwrap();
        let gen_out = gen.wait_with_output().unwrap();
        assert!(
            gen_out.status.success(),
            "gpg --gen-key failed: {}",
            String::from_utf8_lossy(&gen_out.stderr)
        );

        let provider = YubiKeyOpenPgpProvider::with_gnupg_home(gnupg_dir.path());
        let keys = provider.discover_keys().unwrap();
        assert_eq!(keys.len(), 1);
        assert!(!keys[0].hardware_backed);
        assert!(keys[0].public_material.is_some());

        let dek = DataEncryptionKey::generate();
        let aad = b"bastion-fs/v1/dek-bind:test-vault";

        let mut cfg = ProviderConfig {
            provider_type: PROVIDER_YUBIKEY_OPENPGP.into(),
            key_id: keys[0].key_id.clone(),
            require_hardware_token: true, // Must reject software key on unwrap!
            require_touch_prompt: false,
            card_serial: None,
            public_key_armored: keys[0].public_material.clone(),
            extra: BTreeMap::new(),
        };

        // Wrapping uses pinned public key in an isolated temp keyring.
        let stanza = provider.wrap_dek(&cfg, &dek, aad, &NoopObserver).unwrap();
        assert!(!stanza.wrapped_dek.is_empty());

        // Hardware token enforcement must reject software key on disk.
        let err = provider
            .unwrap_dek(&cfg, &stanza, aad, &NoopObserver)
            .unwrap_err();
        assert!(matches!(err, BastionError::HardwareTokenRequired(_)));

        // When require_hardware_token = false, unwrap succeeds and matches exact DEK bytes.
        cfg.require_hardware_token = false;
        let recovered = provider
            .unwrap_dek(&cfg, &stanza, aad, &NoopObserver)
            .unwrap();
        assert_eq!(recovered.as_bytes(), dek.as_bytes());

        // Wrong vault AAD context must be rejected.
        let aad_err = provider
            .unwrap_dek(&cfg, &stanza, b"wrong-vault-context", &NoopObserver)
            .unwrap_err();
        assert!(matches!(aad_err, BastionError::Integrity(_)));

        YubiKeyOpenPgpProvider::kill_ephemeral_daemons(gnupg_dir.path());
    }

    struct StaticPinObserver {
        pin: Option<String>,
        calls: std::sync::atomic::AtomicUsize,
    }

    impl InteractionObserver for StaticPinObserver {
        fn on_event(&self, _event: InteractionEvent) {}

        fn request_pin(
            &self,
            _provider: &ProviderId,
            _key_id: &str,
            _prompt: &str,
        ) -> Option<Zeroizing<String>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.pin.clone().map(Zeroizing::new)
        }
    }

    #[test]
    fn loopback_pin_fallback_unlocks_protected_key_and_never_retries_wrong_pin() {
        if !unix_socket_connect_permitted() {
            eprintln!("Skipping gpg-agent loopback PIN test: AF_UNIX connect() blocked by sandbox");
            return;
        }
        let Ok(gpg_bin) = YubiKeyOpenPgpProvider::resolve_binary("gpg") else {
            return;
        };
        let gnupg_dir = tempfile::Builder::new()
            .prefix("bst-loopback-")
            .tempdir_in("/tmp")
            .unwrap();
        fs_set_mode_0700(gnupg_dir.path()).unwrap();

        if let Ok(agent_bin) = YubiKeyOpenPgpProvider::resolve_binary("gpg-agent") {
            let _ = Command::new(agent_bin)
                .arg("--homedir")
                .arg(gnupg_dir.path())
                .env("GNUPGHOME", gnupg_dir.path())
                .arg("--daemon")
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }

        let batch_params = "\
Key-Type: eddsa
Key-Curve: ed25519
Key-Usage: cert,sign
Subkey-Type: ecdh
Subkey-Curve: cv25519
Subkey-Usage: encrypt
Name-Real: Bastion Loopback Test
Name-Email: loopback@bastion-fs.local
Expire-Date: 0
Passphrase: 246810
%commit
";
        let mut gen = Command::new(&gpg_bin)
            .arg("--homedir")
            .arg(gnupg_dir.path())
            .env("GNUPGHOME", gnupg_dir.path())
            .args(["--batch", "--pinentry-mode", "loopback", "--gen-key"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        gen.stdin
            .take()
            .unwrap()
            .write_all(batch_params.as_bytes())
            .unwrap();
        let gen_out = gen.wait_with_output().unwrap();
        assert!(
            gen_out.status.success(),
            "gpg --gen-key failed: {}",
            String::from_utf8_lossy(&gen_out.stderr)
        );

        // Flush gpg-agent cache so decryption must actually request the passphrase.
        if let Ok(agent_connect) = YubiKeyOpenPgpProvider::resolve_binary("gpg-connect-agent") {
            let _ = Command::new(agent_connect)
                .arg("--homedir")
                .arg(gnupg_dir.path())
                .env("GNUPGHOME", gnupg_dir.path())
                .args(["reloadagent", "/bye"])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }

        let provider = YubiKeyOpenPgpProvider::with_gnupg_home(gnupg_dir.path()).with_no_tty();
        let keys = provider.discover_keys().unwrap();
        assert_eq!(keys.len(), 1);

        let dek = DataEncryptionKey::generate();
        let aad = b"bastion-fs/v1/dek-bind:loopback-vault";
        let cfg = ProviderConfig {
            provider_type: PROVIDER_YUBIKEY_OPENPGP.into(),
            key_id: keys[0].key_id.clone(),
            require_hardware_token: false,
            require_touch_prompt: false,
            card_serial: None,
            public_key_armored: keys[0].public_material.clone(),
            extra: BTreeMap::new(),
        };

        let stanza = provider.wrap_dek(&cfg, &dek, aad, &NoopObserver).unwrap();

        // 1. Wrong PIN must fail after at most ONE attempt (never loop!).
        let bad_obs = StaticPinObserver {
            pin: Some("wrong-pin".into()),
            calls: std::sync::atomic::AtomicUsize::new(0),
        };
        let err = provider.unwrap_dek(&cfg, &stanza, aad, &bad_obs).unwrap_err();
        assert!(matches!(err, BastionError::Provider { .. }));
        assert_eq!(
            bad_obs.calls.load(Ordering::SeqCst),
            1,
            "must never retry PIN automatically"
        );

        // 2. Correct PIN must succeed in one attempt and recover exact DEK.
        let good_obs = StaticPinObserver {
            pin: Some("246810".into()),
            calls: std::sync::atomic::AtomicUsize::new(0),
        };
        let recovered = provider.unwrap_dek(&cfg, &stanza, aad, &good_obs).unwrap();
        assert_eq!(good_obs.calls.load(Ordering::SeqCst), 1);
        assert_eq!(recovered.as_bytes(), dek.as_bytes());

        YubiKeyOpenPgpProvider::kill_ephemeral_daemons(gnupg_dir.path());
    }
}
