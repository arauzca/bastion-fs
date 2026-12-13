use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, BufWriter, IsTerminal, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use serde::Serialize;

use bastion_core::config::{BackupRecipientConfig, FilenameMode};
use bastion_core::ephemeral::watcher::{OpenLauncher, SessionEvent};
use bastion_core::ephemeral::ApfsRamDiskWorkspace;
use bastion_core::format::inspect_file_header;
use bastion_core::provider::pinentry::{
    inspect_pinentry_health, select_gui_pinentry_binary, GuiPinentryBackend, PinentryReadiness,
};
use bastion_core::provider::yubikey_gpg::YubiKeyOpenPgpProvider;
use bastion_core::provider::{
    InteractionEvent, InteractionObserver, KeyDescriptor, KeyProvider, ProviderStatus,
    PROVIDER_YUBIKEY_OPENPGP,
};
use bastion_core::recovery::{format_disaster_recovery_banner, RECOVERY_CONFIRMATION_PHRASE};
use bastion_core::vault::{
    FileSecurityState, InitVaultRequest, OpenOptionsConfig, RekeyVaultRequest, VaultEngine,
};

#[derive(Parser)]
#[command(
    name = "bastion-fs",
    version,
    about = "Per-folder hardware-backed encrypted filesystem CLI for macOS (zero plaintext on SSD)"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Copy, Clone, ValueEnum)]
enum CliFilenameMode {
    AppendExtension,
    PreserveName,
}

impl From<CliFilenameMode> for FilenameMode {
    fn from(v: CliFilenameMode) -> Self {
        match v {
            CliFilenameMode::AppendExtension => FilenameMode::AppendExtension,
            CliFilenameMode::PreserveName => FilenameMode::PreserveName,
        }
    }
}

#[derive(Subcommand)]
enum Commands {
    /// Discover available cryptographic providers and hardware keys (e.g., YubiKey OpenPGP).
    Providers {
        /// Output machine-readable JSON for shell scripts.
        #[arg(long)]
        json: bool,
    },

    /// Initialize a folder as an encrypted bastion vault (generates .bastion.toml).
    Init {
        /// Target folder path (defaults to current working directory).
        #[arg(default_value = ".")]
        path: PathBuf,

        /// Primary key fingerprint / key ID (e.g., 40-char OpenPGP fingerprint).
        #[arg(long)]
        key: String,

        /// Cryptographic provider ID.
        #[arg(long, default_value = PROVIDER_YUBIKEY_OPENPGP)]
        provider: String,

        /// Optional human-friendly vault label for GUI display.
        #[arg(long)]
        name: Option<String>,

        /// Optional YubiKey card serial to pin to a single hardware token.
        #[arg(long)]
        card_serial: Option<String>,

        /// Optional secondary offline recovery key fingerprint wrapped into every file header.
        #[arg(long)]
        recovery_key: Option<String>,

        /// On-disk encrypted filename mode.
        #[arg(long, value_enum, default_value_t = CliFilenameMode::AppendExtension)]
        filename_mode: CliFilenameMode,

        /// Allow on-disk software private keys (not recommended; disables smartcard enforcement).
        #[arg(long)]
        allow_software_key: bool,

        /// Acknowledge the disaster recovery protocol non-interactively (for automation scripts).
        #[arg(long)]
        acknowledge_recovery_risk: bool,

        /// Overwrite an existing .bastion.toml configuration file.
        #[arg(long)]
        force: bool,

        /// Output machine-readable JSON.
        #[arg(long)]
        json: bool,
    },

    /// Inspect a directory, detect .bastion.toml, and report encryption & provider status.
    Status {
        /// Directory to inspect (defaults to current working directory).
        #[arg(default_value = ".")]
        path: PathBuf,

        /// Only inspect immediate children instead of recursing into subdirectories.
        #[arg(long)]
        no_recursive: bool,

        /// Validate BASTION container headers on all encrypted files.
        #[arg(long)]
        verify: bool,

        /// Stream-verify every AES-256-GCM chunk tag via the configured provider (no plaintext persisted).
        #[arg(long)]
        deep: bool,

        /// Output machine-readable JSON for shell pipelines.
        #[arg(long)]
        json: bool,
    },

    /// Encrypt one or more files or directories using the enclosing .bastion.toml policy.
    Encrypt {
        /// Files or directories to encrypt.
        #[arg(required = true)]
        paths: Vec<PathBuf>,

        /// Recurse into subdirectories when directories are passed.
        #[arg(short, long)]
        recursive: bool,

        /// Keep original plaintext files after encrypting (by default, plaintext sources are wiped).
        #[arg(long)]
        keep_plaintext: bool,

        /// Output machine-readable JSON.
        #[arg(long)]
        json: bool,
    },

    /// Decrypt a single file on demand to stdout (recommended for scripts) or an explicit path.
    Decrypt {
        /// Encrypted file path.
        path: PathBuf,

        /// Stream decrypted plaintext to stdout (zero disk writes).
        #[arg(long, conflicts_with = "output")]
        stdout: bool,

        /// Write decrypted plaintext to an explicit file path (WARNING: writes to disk!).
        #[arg(short, long, conflicts_with = "stdout")]
        output: Option<PathBuf>,

        /// Overwrite existing destination file when using --output.
        #[arg(long)]
        force: bool,
    },

    /// Decrypt a file exclusively in an APFS RAM volume, open it, auto-sync edits, and wipe on close.
    Open {
        /// Encrypted file path.
        path: PathBuf,

        /// Specific macOS application name to open with (e.g., "Microsoft Word").
        #[arg(long, conflicts_with = "editor")]
        app: Option<String>,

        /// Run a terminal/CLI editor command directly (e.g., "nvim") and close when it exits.
        #[arg(long, conflicts_with = "app")]
        editor: Option<String>,

        /// Open decrypted file read-only (never re-encrypt modifications back to disk).
        #[arg(long)]
        read_only: bool,

        /// Output final session summary as JSON.
        #[arg(long)]
        json: bool,
    },

    /// Wipe and force-detach any orphaned bastion-fs APFS RAM volumes.
    Cleanup {
        /// Force-detach even mounts whose owning PID still appears active.
        #[arg(long)]
        force: bool,

        /// Output machine-readable JSON.
        #[arg(long)]
        json: bool,
    },

    /// Check macOS GnuPG, YubiKey, Terminal pinentry, and isolated GUI pinentry readiness.
    Doctor {
        /// Output machine-readable JSON.
        #[arg(long)]
        json: bool,
    },

    /// Update a vault's Primary and/or Backup recovery keys and stream-re-encrypt existing files.
    Rekey {
        /// Vault directory or any path inside the vault (defaults to current working directory).
        #[arg(default_value = ".")]
        path: PathBuf,

        /// Replace the primary key fingerprint / key ID (e.g., when rotating out a lost YubiKey).
        #[arg(long)]
        primary_key: Option<String>,

        /// Optional YubiKey card serial to pin for the primary key.
        #[arg(long)]
        card_serial: Option<String>,

        /// Attach or replace a backup recovery key fingerprint (e.g., Backup YubiKey #2).
        #[arg(long, conflicts_with = "clear_recovery_key")]
        recovery_key: Option<String>,

        /// Remove the configured backup recovery key from the vault.
        #[arg(long, conflicts_with = "recovery_key")]
        clear_recovery_key: bool,

        /// Update .bastion.toml only without re-encrypting existing .bastion files.
        #[arg(long)]
        config_only: bool,

        /// Output machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
}

struct CliInteractionObserver {
    quiet: bool,
}

impl InteractionObserver for CliInteractionObserver {
    fn on_event(&self, event: InteractionEvent) {
        if self.quiet {
            return;
        }
        match event {
            InteractionEvent::AwaitingTokenInsertion {
                provider,
                expected_serial,
            } => {
                let serial_msg = expected_serial
                    .map(|s| format!(" (serial {s})"))
                    .unwrap_or_default();
                eprintln!(
                    "[bastion-fs] Insert hardware token for provider '{provider}'{serial_msg}..."
                );
            }
            InteractionEvent::AwaitingPin { provider, key_id } => {
                // Flush cleanly before gpg-agent launches pinentry-curses / pinentry-mac.
                eprintln!(
                    "[bastion-fs] PIN entry requested by '{provider}' for key {}...",
                    short_key(&key_id)
                );
                let _ = io::stderr().flush();
            }
            InteractionEvent::AwaitingTouch {
                provider,
                key_id,
                serial,
            } => {
                let s = serial.map(|v| format!(" [{v}]")).unwrap_or_default();
                eprintln!(
                    "[bastion-fs] >>> TOUCH YOUR HARDWARE TOKEN ({provider}{s}, key {}) NOW <<<",
                    short_key(&key_id)
                );
                let _ = io::stderr().flush();
            }
            InteractionEvent::Completed => {}
        }
    }
}

fn short_key(key_id: &str) -> &str {
    if key_id.len() > 16 {
        &key_id[key_id.len() - 16..]
    } else {
        key_id
    }
}

#[derive(Serialize)]
struct ProviderInventoryEntry {
    provider: String,
    keys: Vec<KeyDescriptor>,
    error: Option<String>,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let engine = VaultEngine::new();

    match cli.command {
        Commands::Providers { json } => cmd_providers(&engine, json),
        Commands::Init {
            path,
            key,
            provider,
            name,
            card_serial,
            recovery_key,
            filename_mode,
            allow_software_key,
            acknowledge_recovery_risk,
            force,
            json,
        } => cmd_init(
            &engine,
            path,
            key,
            provider,
            name,
            card_serial,
            recovery_key,
            filename_mode.into(),
            !allow_software_key,
            acknowledge_recovery_risk,
            force,
            json,
        ),
        Commands::Status {
            path,
            no_recursive,
            verify,
            deep,
            json,
        } => cmd_status(&engine, &path, !no_recursive, verify, deep, json),
        Commands::Encrypt {
            paths,
            recursive,
            keep_plaintext,
            json,
        } => cmd_encrypt(&engine, &paths, recursive, keep_plaintext, json),
        Commands::Decrypt {
            path,
            stdout,
            output,
            force,
        } => cmd_decrypt(&engine, &path, stdout, output, force),
        Commands::Open {
            path,
            app,
            editor,
            read_only,
            json,
        } => cmd_open(&engine, &path, app, editor, read_only, json),
        Commands::Cleanup { force, json } => cmd_cleanup(force, json),
        Commands::Doctor { json } => cmd_doctor(json),
        Commands::Rekey {
            path,
            primary_key,
            card_serial,
            recovery_key,
            clear_recovery_key,
            config_only,
            json,
        } => cmd_rekey(
            &engine,
            path,
            primary_key,
            card_serial,
            recovery_key,
            clear_recovery_key,
            !config_only,
            json,
        ),
    }
}

fn cmd_providers(engine: &VaultEngine, json: bool) -> Result<()> {
    let mut inventory = Vec::new();
    for prov in engine.registry().all() {
        match prov.discover_keys() {
            Ok(keys) => inventory.push(ProviderInventoryEntry {
                provider: prov.id().to_string(),
                keys,
                error: None,
            }),
            Err(e) => inventory.push(ProviderInventoryEntry {
                provider: prov.id().to_string(),
                keys: Vec::new(),
                error: Some(e.to_string()),
            }),
        }
    }

    if json {
        println!("{}", serde_json::to_string_pretty(&inventory)?);
        return Ok(());
    }

    for entry in &inventory {
        println!("Provider: {}", entry.provider);
        if let Some(ref err) = entry.error {
            println!("  Status: unavailable ({err})");
            continue;
        }
        if entry.keys.is_empty() {
            println!("  No encryption-capable keys discovered.");
            continue;
        }
        for key in &entry.keys {
            let backing = if key.hardware_backed {
                match &key.device_serial {
                    Some(s) => format!("HARDWARE SMARTCARD ({s})"),
                    None => "HARDWARE SMARTCARD".to_string(),
                }
            } else {
                "SOFTWARE (on-disk)".to_string()
            };
            println!("  - {}  [{}]  {}", key.key_id, backing, key.label);
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn cmd_init(
    engine: &VaultEngine,
    path: PathBuf,
    key: String,
    provider: String,
    name: Option<String>,
    card_serial: Option<String>,
    recovery_key: Option<String>,
    filename_mode: FilenameMode,
    require_hardware_token: bool,
    mut acknowledged: bool,
    force: bool,
    json: bool,
) -> Result<()> {
    if !acknowledged {
        if io::stdin().is_terminal() && !json {
            eprintln!("{}", format_disaster_recovery_banner());
            eprint!(
                "Type '{}' to confirm you have created an offline key backup (or Ctrl+C to abort): ",
                RECOVERY_CONFIRMATION_PHRASE
            );
            io::stderr().flush()?;
            let mut input = String::new();
            io::stdin().lock().read_line(&mut input)?;
            if input.trim() == RECOVERY_CONFIRMATION_PHRASE {
                acknowledged = true;
            } else {
                bail!(
                    "Initialization aborted: expected '{}' to acknowledge disaster recovery protocol.",
                    RECOVERY_CONFIRMATION_PHRASE
                );
            }
        }
    }

    let backup_recipient = recovery_key.map(|rk| BackupRecipientConfig {
        provider_type: provider.clone(),
        key_id: rk,
        public_key_armored: None,
    });

    let config_path = engine.init_vault(InitVaultRequest {
        directory: path,
        name,
        provider_type: provider.clone(),
        key_id: key.clone(),
        require_hardware_token,
        require_touch_prompt: true,
        card_serial,
        public_key_armored: None,
        filename_mode,
        backup_recipient,
        acknowledged_offline_backup: acknowledged,
        force,
    })?;

    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "initialized": true,
                "config_path": config_path,
                "provider": provider,
                "key_id": key,
            }))?
        );
    } else {
        println!("Initialized bastion vault configuration at {}", config_path.display());
        println!("  Provider : {provider}");
        println!("  Key ID   : {key}");
        println!("  Next step: run `bastion-fs encrypt <file>` or `bastion-fs status`");
    }
    Ok(())
}

fn cmd_status(
    engine: &VaultEngine,
    path: &Path,
    recursive: bool,
    verify: bool,
    deep: bool,
    json: bool,
) -> Result<()> {
    let observer = CliInteractionObserver { quiet: json };
    let report = engine.scan_directory(path, recursive, verify, deep, &observer)?;

    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }

    match &report.config_path {
        Some(cfg) => {
            println!("Vault      : {} ({})", report.vault_name.as_deref().unwrap_or("-"), cfg.display());
            println!(
                "Provider   : {} (key: {})",
                report.provider_type.as_deref().unwrap_or("-"),
                report.key_id.as_deref().unwrap_or("-")
            );
            if let Some(ref backup_id) = report.backup_key_id {
                println!("Backup Key : {backup_id}");
            }
            if let Some(ref st) = report.provider_status {
                println!("Token State: {}", format_provider_status(st));
            }
        }
        None => {
            println!("No .bastion.toml configuration detected for {}", report.scanned_dir.display());
        }
    }

    println!(
        "Summary    : {} encrypted, {} plaintext, {} excluded, {} corrupted",
        report.encrypted_count, report.plaintext_count, report.excluded_count, report.corrupted_count
    );

    for entry in &report.entries {
        let badge = match &entry.security {
            FileSecurityState::Encrypted {
                original_filename,
                vault_matches,
                integrity_verified,
                ..
            } => {
                let mut tag = if *vault_matches {
                    "ENCRYPTED".to_string()
                } else {
                    "ENCRYPTED (OTHER VAULT)".to_string()
                };
                if *integrity_verified {
                    tag.push_str(" [VERIFIED]");
                }
                format!("{tag} -> {original_filename}")
            }
            FileSecurityState::PlaintextUnprotected => "PLAINTEXT (UNENCRYPTED)".to_string(),
            FileSecurityState::Excluded => "EXCLUDED".to_string(),
            FileSecurityState::Corrupted { reason } => format!("CORRUPTED ({reason})"),
        };
        println!("  {:40}  {}", entry.relative_path.display(), badge);
    }

    Ok(())
}

fn format_provider_status(status: &ProviderStatus) -> String {
    match status {
        ProviderStatus::Ready {
            token_label,
            serial,
            touch_required,
        } => {
            let s = serial.as_deref().unwrap_or("n/a");
            let touch = if *touch_required { "touch enabled" } else { "no touch prompt" };
            format!("READY ({token_label}, serial {s}, {touch})")
        }
        ProviderStatus::EncryptionOnly {
            reason,
            expected_serial,
        } => {
            let s = expected_serial
                .as_deref()
                .map(|v| format!(" [expected serial: {v}]"))
                .unwrap_or_default();
            format!("ENCRYPTION-ONLY{s} — {reason}")
        }
        ProviderStatus::Unavailable { reason } => format!("UNAVAILABLE — {reason}"),
    }
}

fn cmd_encrypt(
    engine: &VaultEngine,
    paths: &[PathBuf],
    recursive: bool,
    keep_plaintext: bool,
    json: bool,
) -> Result<()> {
    let observer = CliInteractionObserver { quiet: json };
    let report = engine.encrypt_paths(paths, recursive, keep_plaintext, &observer)?;

    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }

    for item in &report.encrypted {
        let wiped_msg = if item.plaintext_wiped {
            "plaintext wiped"
        } else {
            "plaintext retained"
        };
        println!(
            "Encrypted {} -> {} ({} bytes, {})",
            item.source_path.display(),
            item.encrypted_path.display(),
            item.bytes_encrypted,
            wiped_msg
        );
    }
    if !report.skipped.is_empty() {
        println!("Skipped {} excluded or already-encrypted file(s).", report.skipped.len());
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn cmd_rekey(
    engine: &VaultEngine,
    path: PathBuf,
    primary_key: Option<String>,
    card_serial: Option<String>,
    recovery_key: Option<String>,
    clear_recovery_key: bool,
    reencrypt_existing_files: bool,
    json: bool,
) -> Result<()> {
    if primary_key.is_none()
        && card_serial.is_none()
        && recovery_key.is_none()
        && !clear_recovery_key
    {
        bail!(
            "specify at least one of --primary-key, --recovery-key, --clear-recovery-key, or --card-serial"
        );
    }

    let canonical = fs::canonicalize(&path)?;
    let discovered = bastion_core::config::discover_vault(&canonical)?
        .with_context(|| format!("no .bastion.toml vault found at or above {}", canonical.display()))?;
    let provider_type = discovered.config.provider.provider_type.clone();

    let backup_recipient = if clear_recovery_key {
        Some(None)
    } else if let Some(rk) = recovery_key {
        Some(Some(BackupRecipientConfig {
            provider_type,
            key_id: rk,
            public_key_armored: None,
        }))
    } else {
        None
    };

    let observer = CliInteractionObserver { quiet: json };
    let report = engine.rekey_vault(
        RekeyVaultRequest {
            vault_path: canonical,
            new_primary_key_id: primary_key,
            new_primary_card_serial: card_serial.map(Some),
            backup_recipient,
            reencrypt_existing_files,
        },
        &observer,
    )?;

    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!("Re-keyed vault at {}", report.vault_root.display());
        println!("  Primary Key    : {}", report.primary_key_id);
        println!(
            "  Backup Key     : {}",
            report.backup_key_id.as_deref().unwrap_or("None")
        );
        println!(
            "  Files Re-keyed : {} ({} bytes streamed in RAM, {} skipped)",
            report.files_rekeyed, report.bytes_rekeyed, report.files_skipped
        );
    }
    Ok(())
}

fn cmd_decrypt(
    engine: &VaultEngine,
    path: &Path,
    to_stdout: bool,
    output: Option<PathBuf>,
    force: bool,
) -> Result<()> {
    let observer = CliInteractionObserver { quiet: false };

    if let Some(dest) = output {
        if dest.exists() && !force {
            bail!(
                "destination {} already exists (pass --force to overwrite)",
                dest.display()
            );
        }
        eprintln!(
            "[bastion-fs] WARNING: Writing decrypted plaintext to disk at {}. \
             Prefer `bastion-fs open` (RAM volume) or `--stdout` to avoid SSD persistence.",
            dest.display()
        );
        let file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&dest)?;
        let mut perms = file.metadata()?.permissions();
        perms.set_mode(0o600);
        let _ = file.set_permissions(perms);
        let mut writer = BufWriter::new(file);
        let (header, bytes) = engine.decrypt_file_to_writer(path, &mut writer, &observer)?;
        writer.flush()?;
        eprintln!(
            "[bastion-fs] Decrypted {} ({bytes} bytes) -> {}",
            header.original_filename,
            dest.display()
        );
        return Ok(());
    }

    if !to_stdout && io::stdout().is_terminal() {
        bail!(
            "Refusing to dump decrypted binary data to an interactive terminal. \
             Use `bastion-fs open <file>` for ephemeral RAM access, pass `--stdout` when piping, \
             or pass `--output <dest>`."
        );
    }

    let stdout = io::stdout();
    let mut handle = BufWriter::new(stdout.lock());
    engine.decrypt_file_to_writer(path, &mut handle, &observer)?;
    handle.flush()?;
    Ok(())
}

fn cmd_open(
    engine: &VaultEngine,
    path: &Path,
    app: Option<String>,
    editor: Option<String>,
    read_only: bool,
    json: bool,
) -> Result<()> {
    let observer = CliInteractionObserver { quiet: json };

    // Verify encrypted header & estimate file size for RAM disk sizing before mounting.
    let meta = fs::metadata(path)
        .with_context(|| format!("failed to inspect {}", path.display()))?;
    if inspect_file_header(path)?.is_none() {
        bail!(
            "{} is not a BASTION\\x01 encrypted file (run `bastion-fs encrypt` first)",
            path.display()
        );
    }

    let min_mib = bastion_core::config::discover_vault(path)?
        .map(|v| v.config.ephemeral.min_ramdisk_mib)
        .unwrap_or(64);

    if !json {
        eprintln!("[bastion-fs] Mounting isolated APFS RAM volume...");
    }
    let workspace = ApfsRamDiskWorkspace::mount(meta.len(), min_mib)?;

    let stop_signal = Arc::new(AtomicBool::new(false));
    let ctrlc_flag = Arc::clone(&stop_signal);
    let _ = ctrlc::set_handler(move || {
        ctrlc_flag.store(true, Ordering::SeqCst);
    });

    let launcher = if let Some(ed) = editor {
        let mut parts = ed.split_whitespace();
        let program = parts
            .next()
            .ok_or_else(|| anyhow::anyhow!("--editor command must not be empty"))?
            .to_string();
        let args = parts.map(ToString::to_string).collect();
        OpenLauncher::Command { program, args }
    } else {
        OpenLauncher::MacOsDefault { app }
    };

    let enter_flag = Arc::clone(&stop_signal);
    let enter_spawned = Arc::new(AtomicBool::new(false));
    let enter_spawned_cb = Arc::clone(&enter_spawned);

    let summary = engine.open_file_ephemeral(
        path,
        OpenOptionsConfig {
            launcher,
            read_only,
            stop_signal: Arc::clone(&stop_signal),
            stateless_grace_ms: 2500,
        },
        &workspace,
        &observer,
        |event| {
            if json {
                return;
            }
            match event {
                SessionEvent::DecryptedToRam { ram_file } => {
                    eprintln!(
                        "[bastion-fs] Decrypted in volatile RAM: {}",
                        ram_file.display()
                    );
                }
                SessionEvent::AppLaunched { description } => {
                    eprintln!(
                        "[bastion-fs] Opened with {description}. Watching for saves and document close (Ctrl+C to lock immediately)..."
                    );
                }
                SessionEvent::ExternalActivityDetected {
                    open_fds,
                    lock_files,
                } => {
                    eprintln!(
                        "[bastion-fs] Active document handle detected (fds: {open_fds}, lockfiles: {:?}). Auto-wiping RAM on close.",
                        lock_files
                    );
                }
                SessionEvent::StatelessReaderDetected { .. } => {
                    eprintln!(
                        "[bastion-fs] Application released file handle immediately (stateless/reader mode). \
                         Saves are still auto-encrypted; press Enter or Ctrl+C when finished to wipe RAM and unmount."
                    );
                    if io::stdin().is_terminal() && !enter_spawned_cb.swap(true, Ordering::SeqCst) {
                        let flag = Arc::clone(&enter_flag);
                        thread::spawn(move || {
                            let mut line = String::new();
                            if io::stdin().read_line(&mut line).is_ok() {
                                flag.store(true, Ordering::SeqCst);
                            }
                        });
                    }
                }
                SessionEvent::SyncedToDisk {
                    encrypted_path,
                    bytes_encrypted,
                } => {
                    eprintln!(
                        "[bastion-fs] Synced encrypted changes -> {} ({bytes_encrypted} bytes, 0 touches)",
                        encrypted_path.display()
                    );
                }
                SessionEvent::SyncError { message } => {
                    eprintln!("[bastion-fs] ERROR syncing edits: {message}");
                }
                SessionEvent::Closing => {
                    eprintln!("[bastion-fs] Document closed; flushing final state and wiping RAM...");
                }
                SessionEvent::WipedAndUnmounted => {
                    eprintln!("[bastion-fs] Plaintext overwritten, deleted, and APFS RAM volume unmounted.");
                }
            }
        },
    )?;

    if json {
        println!("{}", serde_json::to_string_pretty(&summary)?);
    } else {
        println!(
            "Session finished for {} (modified: {}, syncs: {})",
            summary.original_filename, summary.modified, summary.sync_count
        );
    }

    Ok(())
}

fn cmd_cleanup(force: bool, json: bool) -> Result<()> {
    let reports = ApfsRamDiskWorkspace::cleanup_orphaned_mounts(force)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&reports)?);
        return Ok(());
    }
    if reports.is_empty() {
        println!("No bastion-fs ephemeral RAM volumes found.");
        return Ok(());
    }
    for r in &reports {
        if r.detached {
            println!(
                "Detached & wiped volume {} ({}) at {}",
                r.volume_id,
                r.raw_disk,
                r.mount_point.display()
            );
        } else if let Some(pid) = r.skipped_active_pid {
            println!(
                "Skipped active volume {} owned by live PID {pid} (use --force to detach)",
                r.volume_id
            );
        }
    }
    Ok(())
}

#[derive(Serialize)]
struct DoctorReport {
    gpg_binary: Option<PathBuf>,
    terminal_pinentry: PinentryReadiness,
    gui_pinentry_backend: Option<GuiPinentryBackend>,
    gui_pinentry_program: Option<PathBuf>,
    connected_card_aid: Option<String>,
    hardware_key_count: usize,
    software_key_count: usize,
}

fn cmd_doctor(json: bool) -> Result<()> {
    let gpg_binary = YubiKeyOpenPgpProvider::resolve_binary_pub("gpg").ok();
    let terminal_pinentry = inspect_pinentry_health(None);
    let (gui_pinentry_backend, gui_pinentry_program) = match select_gui_pinentry_binary(None) {
        Ok((b, p)) => (Some(b), Some(p)),
        Err(_) => (None, None),
    };
    let gpg_provider = YubiKeyOpenPgpProvider::new();
    let connected_card_aid = gpg_provider.connected_card_aid();
    let keys = gpg_provider.discover_keys().unwrap_or_default();
    let hardware_key_count = keys.iter().filter(|k| k.hardware_backed).count();
    let software_key_count = keys.len().saturating_sub(hardware_key_count);

    let report = DoctorReport {
        gpg_binary,
        terminal_pinentry,
        gui_pinentry_backend,
        gui_pinentry_program,
        connected_card_aid,
        hardware_key_count,
        software_key_count,
    };

    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }

    println!("bastion-fs Environment Health Check");
    println!(
        "  GnuPG binary     : {}",
        report
            .gpg_binary
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "NOT FOUND".into())
    );
    println!(
        "  YubiKey card     : {}",
        report
            .connected_card_aid
            .as_deref()
            .unwrap_or("not inserted / not detected by scdaemon")
    );
    println!(
        "  OpenPGP keys     : {} hardware smartcard stub(s), {} software key(s)",
        report.hardware_key_count, report.software_key_count
    );
    println!("  Terminal GnuPG   : ~/.gnupg (untouched by BastionApp)");

    match (&report.gui_pinentry_backend, &report.gui_pinentry_program) {
        (Some(GuiPinentryBackend::PinentryMac), Some(prog)) => {
            println!(
                "  GUI Pinentry     : pinentry-mac ({}, isolated in ~/.bastion/gnupg-gui)",
                prog.display()
            );
        }
        (Some(GuiPinentryBackend::BastionBuiltin), Some(prog)) => {
            println!(
                "  GUI Pinentry     : built-in bastion-pinentry ({}, isolated in ~/.bastion/gnupg-gui)",
                prog.display()
            );
        }
        _ => {
            println!(
                "  GUI Pinentry     : NOT FOUND (run `./scripts/bundle-macos-app.sh` or `brew install pinentry-mac`)"
            );
        }
    }

    Ok(())
}
