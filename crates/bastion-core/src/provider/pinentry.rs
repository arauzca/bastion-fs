use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};

use serde::{Deserialize, Serialize};

use crate::error::{BastionError, Result};
use crate::provider::PROVIDER_YUBIKEY_OPENPGP;

static GUI_TOKEN_UNLOCKED: AtomicBool = AtomicBool::new(false);

pub fn is_gui_token_unlocked() -> bool {
    GUI_TOKEN_UNLOCKED.load(Ordering::SeqCst)
}

pub fn set_gui_token_unlocked(unlocked: bool) {
    GUI_TOKEN_UNLOCKED.store(unlocked, Ordering::SeqCst);
}

const PINENTRY_MAC_CANDIDATES: &[&str] = &[
    "/opt/homebrew/bin/pinentry-mac",
    "/usr/local/bin/pinentry-mac",
    "/Applications/MacGPG2/libexec/pinentry-mac.app/Contents/MacOS/pinentry-mac",
    "/usr/local/MacGPG2/libexec/pinentry-mac.app/Contents/MacOS/pinentry-mac",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuiPinentryBackend {
    PinentryMac,
    BastionBuiltin,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuiGnupgStatus {
    pub gui_gnupg_home: PathBuf,
    pub pinentry_backend: GuiPinentryBackend,
    pub pinentry_program: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum PinentryReadiness {
    GuiReady { configured_program: String },
    InstalledNotConfigured {
        candidate_path: PathBuf,
        current_program: Option<String>,
    },
    MissingGuiPinentry { current_program: Option<String> },
}

pub fn resolve_user_gnupg_home(override_home: Option<&Path>) -> Option<PathBuf> {
    if let Some(h) = override_home {
        return Some(h.to_path_buf());
    }
    if let Ok(env_home) = std::env::var("GNUPGHOME") {
        let trimmed = env_home.trim();
        if !trimmed.is_empty() {
            return Some(PathBuf::from(trimmed));
        }
    }
    dirs::home_dir().map(|h| h.join(".gnupg"))
}

pub fn default_gui_gnupg_home() -> Result<PathBuf> {
    let home = dirs::home_dir().ok_or_else(|| BastionError::Provider {
        provider: PROVIDER_YUBIKEY_OPENPGP.into(),
        message: "cannot determine user home directory for ~/.bastion/gnupg-gui".into(),
    })?;
    Ok(home.join(".bastion").join("gnupg-gui"))
}

pub fn find_installed_pinentry_mac() -> Option<PathBuf> {
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let candidate = dir.join("pinentry-mac");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    for path in PINENTRY_MAC_CANDIDATES {
        let p = Path::new(path);
        if p.is_file() {
            return Some(p.to_path_buf());
        }
    }
    None
}

pub fn find_bundled_or_installed_bastion_pinentry() -> Option<PathBuf> {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let sibling = dir.join("bastion-pinentry");
            if sibling.is_file() {
                return Some(sibling);
            }
        }
    }
    if let Some(home) = dirs::home_dir() {
        let installed = home.join(".bastion").join("bin").join("bastion-pinentry");
        if installed.is_file() {
            return Some(installed);
        }
    }
    None
}

/// Select the GUI pinentry binary: prefer `pinentry-mac` if installed, else fall back to
/// our bundled native AppKit `bastion-pinentry` helper.
pub fn select_gui_pinentry_binary(
    explicit_fallback: Option<&Path>,
) -> Result<(GuiPinentryBackend, PathBuf)> {
    if let Some(pinentry_mac) = find_installed_pinentry_mac() {
        return Ok((GuiPinentryBackend::PinentryMac, pinentry_mac));
    }
    if let Some(fb) = explicit_fallback {
        if fb.is_file() {
            return Ok((GuiPinentryBackend::BastionBuiltin, fb.to_path_buf()));
        }
    }
    if let Some(builtin) = find_bundled_or_installed_bastion_pinentry() {
        return Ok((GuiPinentryBackend::BastionBuiltin, builtin));
    }
    Err(BastionError::Provider {
        provider: PROVIDER_YUBIKEY_OPENPGP.into(),
        message: "neither `pinentry-mac` nor bundled `bastion-pinentry` was found. \
                  Run `./scripts/bundle-macos-app.sh` to build `bastion-pinentry`."
            .into(),
    })
}

fn is_gui_pinentry_path(program: &str) -> bool {
    let lower = program.to_ascii_lowercase();
    if lower.contains("curses") || lower.contains("tty") {
        return false;
    }
    lower.contains("pinentry-mac")
        || lower.contains(".app/")
        || lower.contains("pinentry-qt")
        || lower.contains("pinentry-gtk")
        || lower.contains("bastion-pinentry")
}

fn parse_configured_pinentry_program(conf_contents: &str) -> Option<String> {
    let mut configured = None;
    for raw_line in conf_contents.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        if parts.next() == Some("pinentry-program") {
            if let Some(rest) = line.strip_prefix("pinentry-program") {
                let value = rest.trim();
                if !value.is_empty() {
                    configured = Some(value.to_string());
                }
            }
        }
    }
    configured
}

/// Inspect a GnuPG home directory's pinentry configuration strictly read-only.
pub fn inspect_pinentry_health(override_home: Option<&Path>) -> PinentryReadiness {
    let current_program = resolve_user_gnupg_home(override_home)
        .map(|h| h.join("gpg-agent.conf"))
        .and_then(|p| fs::read_to_string(p).ok())
        .and_then(|content| parse_configured_pinentry_program(&content));

    if let Some(ref prog) = current_program {
        if is_gui_pinentry_path(prog) && Path::new(prog).is_file() {
            return PinentryReadiness::GuiReady {
                configured_program: prog.clone(),
            };
        }
    }

    if let Some(candidate) = find_installed_pinentry_mac() {
        return PinentryReadiness::InstalledNotConfigured {
            candidate_path: candidate,
            current_program,
        };
    }

    PinentryReadiness::MissingGuiPinentry { current_program }
}

fn write_config_if_changed(path: &Path, desired: &str) -> Result<bool> {
    if let Ok(existing) = fs::read_to_string(path) {
        if existing == desired {
            return Ok(false);
        }
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(path)?;
    let mut perms = file.metadata()?.permissions();
    perms.set_mode(0o600);
    let _ = file.set_permissions(perms);
    file.write_all(desired.as_bytes())?;
    file.flush()?;
    Ok(true)
}

fn set_dir_mode_0700(path: &Path) -> Result<()> {
    fs::create_dir_all(path)?;
    let mut perms = fs::metadata(path)?.permissions();
    perms.set_mode(0o700);
    let _ = fs::set_permissions(path, perms);
    Ok(())
}

/// Prepare `BastionApp.app`'s dedicated isolated GnuPG home (`~/.bastion/gnupg-gui`).
///
/// Guarantees:
/// - **Never modifies `~/.gnupg`** (Terminal GnuPG stays 100% untouched).
/// - Uses `pinentry-mac` automatically if installed; otherwise falls back to bundled `bastion-pinentry`.
/// - Configures `card-timeout 0` (without `pcsc-shared`) in `scdaemon.conf` so GnuPG 2.5
///   preserves YubiKey `CHV2` verification and ephemeral-key `PINCACHE` while unlocked,
///   while `BastionApp` explicitly disconnects/releases the reader when locked or idle.
/// - Syncs public keys and `shadowed-private-key` smartcard stubs read-only from `~/.gnupg`
///   (never copies on-disk software private keys).
pub fn prepare_isolated_gui_gnupg_home(
    user_gnupg_home: Option<&Path>,
    gui_gnupg_home: Option<&Path>,
    explicit_fallback_pinentry: Option<&Path>,
) -> Result<GuiGnupgStatus> {
    let gui_home = match gui_gnupg_home {
        Some(p) => p.to_path_buf(),
        None => default_gui_gnupg_home()?,
    };
    set_dir_mode_0700(&gui_home)?;
    let gui_priv_dir = gui_home.join("private-keys-v1.d");
    set_dir_mode_0700(&gui_priv_dir)?;

    let (backend, pinentry_program) = select_gui_pinentry_binary(explicit_fallback_pinentry)?;

    let agent_conf = format!(
        "# Managed automatically by BastionApp (isolated from ~/.gnupg)\n\
         pinentry-program {}\n\
         default-cache-ttl 28800\n\
         max-cache-ttl 28800\n",
        pinentry_program.display()
    );
    let agent_changed = write_config_if_changed(&gui_home.join("gpg-agent.conf"), &agent_conf)?;

    let scd_conf = "# Managed automatically by BastionApp (exclusive PC/SC while unlocked; released on lock)\n\
                    card-timeout 0\n";
    let scd_changed = write_config_if_changed(&gui_home.join("scdaemon.conf"), scd_conf)?;

    if agent_changed || scd_changed {
        set_gui_token_unlocked(false);
        if let Ok(gpgconf) =
            crate::provider::yubikey_gpg::YubiKeyOpenPgpProvider::resolve_binary_pub("gpgconf")
        {
            if agent_changed {
                let _ = Command::new(&gpgconf)
                    .arg("--homedir")
                    .arg(&gui_home)
                    .env("GNUPGHOME", &gui_home)
                    .args(["--kill", "gpg-agent"])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
            }
            if scd_changed {
                let _ = Command::new(&gpgconf)
                    .arg("--homedir")
                    .arg(&gui_home)
                    .env("GNUPGHOME", &gui_home)
                    .args(["--kill", "scdaemon"])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
            }
        }
    }

    // Read-only sync of public keys and smartcard shadow stubs from the user's `~/.gnupg`.
    let user_home = resolve_user_gnupg_home(user_gnupg_home);
    sync_public_keys_and_card_stubs_readonly(user_home.as_deref(), &gui_home, &gui_priv_dir);

    Ok(GuiGnupgStatus {
        gui_gnupg_home: gui_home,
        pinentry_backend: backend,
        pinentry_program,
    })
}

/// Immediately lock any unlocked hardware token / PIN state in `BastionApp.app`'s
/// isolated `~/.bastion/gnupg-gui` home by disconnecting PC/SC (`SCD DISCONNECT`),
/// flushing `gpg-agent` caches (`RELOADAGENT`), and stopping the isolated `scdaemon`.
/// Never touches Terminal `~/.gnupg`.
pub fn lock_isolated_gui_token_session() -> Result<()> {
    set_gui_token_unlocked(false);
    let gui_home = default_gui_gnupg_home()?;
    if !gui_home.is_dir() {
        return Ok(());
    }
    if let Ok(agent_bin) =
        crate::provider::yubikey_gpg::YubiKeyOpenPgpProvider::resolve_binary_pub(
            "gpg-connect-agent",
        )
    {
        let _ = Command::new(agent_bin)
            .arg("--homedir")
            .arg(&gui_home)
            .env("GNUPGHOME", &gui_home)
            .args(["SCD DISCONNECT", "RELOADAGENT", "/bye"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    if let Ok(gpgconf) =
        crate::provider::yubikey_gpg::YubiKeyOpenPgpProvider::resolve_binary_pub("gpgconf")
    {
        let _ = Command::new(gpgconf)
            .arg("--homedir")
            .arg(&gui_home)
            .env("GNUPGHOME", &gui_home)
            .args(["--kill", "scdaemon"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    Ok(())
}

/// Stop background `gpg-agent` / `scdaemon` processes owned by `BastionApp.app`'s isolated
/// `~/.bastion/gnupg-gui` home when the GUI exits. Never touches Terminal `~/.gnupg`.
pub fn shutdown_isolated_gui_gnupg_daemons() {
    set_gui_token_unlocked(false);
    let Ok(gui_home) = default_gui_gnupg_home() else {
        return;
    };
    if !gui_home.is_dir() {
        return;
    }
    if let Ok(gpgconf) =
        crate::provider::yubikey_gpg::YubiKeyOpenPgpProvider::resolve_binary_pub("gpgconf")
    {
        let _ = Command::new(gpgconf)
            .arg("--homedir")
            .arg(&gui_home)
            .env("GNUPGHOME", &gui_home)
            .args(["--kill", "all"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

fn sync_public_keys_and_card_stubs_readonly(
    user_home: Option<&Path>,
    gui_home: &Path,
    gui_priv_dir: &Path,
) {
    // 1. Export public keys read-only from user `~/.gnupg` and import into `gui_home`.
    if let Ok(gpg_bin) =
        crate::provider::yubikey_gpg::YubiKeyOpenPgpProvider::resolve_binary_pub("gpg")
    {
        let mut export_cmd = Command::new(&gpg_bin);
        if let Some(uh) = user_home {
            export_cmd.arg("--homedir").arg(uh).env("GNUPGHOME", uh);
        }
        if let Ok(export_out) = export_cmd
            .args(["--batch", "--export"])
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
        {
            if export_out.status.success() && !export_out.stdout.is_empty() {
                if let Ok(mut import_child) = Command::new(&gpg_bin)
                    .arg("--homedir")
                    .arg(gui_home)
                    .env("GNUPGHOME", gui_home)
                    .args(["--batch", "--quiet", "--import"])
                    .stdin(Stdio::piped())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()
                {
                    if let Some(mut stdin) = import_child.stdin.take() {
                        let _ = stdin.write_all(&export_out.stdout);
                    }
                    let _ = import_child.wait();
                }
            }
        }
    }

    // 2. Copy ONLY smartcard shadow stubs (`shadowed-private-key`) from `user_home/private-keys-v1.d`.
    //    On-disk software private keys are NEVER copied into the isolated GUI home.
    if let Some(uh) = user_home {
        let user_priv_dir = uh.join("private-keys-v1.d");
        if let Ok(entries) = fs::read_dir(&user_priv_dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().and_then(|e| e.to_str()) != Some("key") {
                    continue;
                }
                let Ok(bytes) = fs::read(&path) else {
                    continue;
                };
                if bytes
                    .windows(b"shadowed-private-key".len())
                    .any(|w| w == b"shadowed-private-key")
                {
                    if let Some(name) = path.file_name() {
                        let dest = gui_priv_dir.join(name);
                        let needs_copy = fs::read(&dest).ok().as_deref() != Some(bytes.as_slice());
                        if needs_copy && fs::write(&dest, &bytes).is_ok() {
                            if let Ok(meta) = fs::metadata(&dest) {
                                let mut perms = meta.permissions();
                                perms.set_mode(0o600);
                                let _ = fs::set_permissions(&dest, perms);
                            }
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_last_pinentry_program_and_detects_gui_vs_curses() {
        let conf = "\
# comment
pinentry-program /opt/homebrew/bin/pinentry-curses
default-cache-ttl 600
pinentry-program /opt/homebrew/bin/pinentry-mac
";
        let prog = parse_configured_pinentry_program(conf).unwrap();
        assert_eq!(prog, "/opt/homebrew/bin/pinentry-mac");
        assert!(is_gui_pinentry_path(&prog));
        assert!(!is_gui_pinentry_path("/opt/homebrew/bin/pinentry-curses"));
        assert!(!is_gui_pinentry_path("/opt/homebrew/bin/pinentry-tty"));
    }

    #[test]
    fn isolated_gui_gnupg_home_never_modifies_user_gnupg_and_selects_pinentry() {
        let root = tempfile::tempdir().unwrap();
        let user_gnupg = root.path().join("user-gnupg");
        let user_priv = user_gnupg.join("private-keys-v1.d");
        let gui_gnupg = root.path().join("gui-gnupg");
        let fake_builtin = root.path().join("bastion-pinentry");

        fs::create_dir_all(&user_priv).unwrap();
        fs::write(&fake_builtin, b"#!/bin/sh\n").unwrap();

        let original_user_conf = "# User terminal gpg-agent.conf\ndefault-cache-ttl 900\n";
        let user_conf_path = user_gnupg.join("gpg-agent.conf");
        fs::write(&user_conf_path, original_user_conf).unwrap();

        // Put one smartcard shadow stub and one software private key in user_priv.
        fs::write(
            user_priv.join("CARDSTUB.key"),
            b"(private-key (shadowed-private-key (ecc (curve Ed25519) (shadowed t1-v1 (D27600012401)))))",
        )
        .unwrap();
        fs::write(
            user_priv.join("SOFTKEY.key"),
            b"(private-key (protected-private-key (ecc (curve Ed25519))))",
        )
        .unwrap();

        let status = prepare_isolated_gui_gnupg_home(
            Some(&user_gnupg),
            Some(&gui_gnupg),
            Some(&fake_builtin),
        )
        .unwrap();

        // 1. User's ~/.gnupg/gpg-agent.conf MUST remain byte-for-byte untouched!
        assert_eq!(fs::read_to_string(&user_conf_path).unwrap(), original_user_conf);

        // 2. Isolated GUI home configures scdaemon.conf + gpg-agent.conf.
        let gui_agent_conf = fs::read_to_string(gui_gnupg.join("gpg-agent.conf")).unwrap();
        assert!(gui_agent_conf.contains("pinentry-program "));
        assert!(gui_agent_conf.contains(&status.pinentry_program.display().to_string()));

        let gui_scd_conf = fs::read_to_string(gui_gnupg.join("scdaemon.conf")).unwrap();
        assert!(!gui_scd_conf.contains("pcsc-shared"));
        assert!(gui_scd_conf.contains("card-timeout 0"));

        // 3. Only the smartcard shadow stub was copied; software private key was NEVER copied.
        assert!(gui_gnupg.join("private-keys-v1.d/CARDSTUB.key").is_file());
        assert!(!gui_gnupg.join("private-keys-v1.d/SOFTKEY.key").exists());
    }
}
