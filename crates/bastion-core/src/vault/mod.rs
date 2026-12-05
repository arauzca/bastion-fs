use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use chrono::Utc;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use walkdir::WalkDir;

use crate::config::{
    discover_vault, BackupRecipientConfig, DiscoveredVault, EphemeralConfig, FilenameMode,
    ProviderConfig, RecoveryConfig, RulesConfig, VaultConfig, VaultSection, CONFIG_FILENAME_TOML,
    CURRENT_SCHEMA_VERSION, DEFAULT_ENCRYPTED_EXTENSION,
};
use crate::crypto::{fsync_full, secure_wipe_file, DataEncryptionKey};
use crate::ephemeral::watcher::{run_ephemeral_session, OpenLauncher, SessionEvent, SessionSummary, WatcherParams};
use crate::ephemeral::WorkspaceMount;
use crate::error::{BastionError, Result};
use crate::format::{
    decrypt_container_payload, dek_aad_context, inspect_file_header, is_bastion_file, read_header,
    write_encrypted_container, HeaderV1, CIPHER_ID,
};
use crate::provider::yubikey_gpg::YubiKeyOpenPgpProvider;
use crate::provider::{
    InteractionObserver, ProviderRegistry, ProviderStatus, RecipientStanza,
    PROVIDER_YUBIKEY_OPENPGP,
};
use crate::recovery::ensure_recovery_acknowledged;

#[derive(Debug, Clone)]
pub struct InitVaultRequest {
    pub directory: PathBuf,
    pub name: Option<String>,
    pub provider_type: String,
    pub key_id: String,
    pub require_hardware_token: bool,
    pub require_touch_prompt: bool,
    pub card_serial: Option<String>,
    pub public_key_armored: Option<String>,
    pub filename_mode: FilenameMode,
    pub backup_recipient: Option<BackupRecipientConfig>,
    pub acknowledged_offline_backup: bool,
    pub force: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum FileSecurityState {
    Encrypted {
        original_filename: String,
        vault_matches: bool,
        recipient_key_ids: Vec<String>,
        integrity_verified: bool,
    },
    PlaintextUnprotected,
    Excluded,
    Corrupted {
        reason: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScannedEntry {
    pub path: PathBuf,
    pub relative_path: PathBuf,
    pub name: String,
    pub is_dir: bool,
    pub size_bytes: u64,
    pub security: FileSecurityState,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultScanReport {
    pub scanned_dir: PathBuf,
    pub vault_root: Option<PathBuf>,
    pub config_path: Option<PathBuf>,
    pub vault_id: Option<Uuid>,
    pub vault_name: Option<String>,
    pub provider_type: Option<String>,
    pub key_id: Option<String>,
    pub provider_status: Option<ProviderStatus>,
    pub entries: Vec<ScannedEntry>,
    pub encrypted_count: usize,
    pub plaintext_count: usize,
    pub excluded_count: usize,
    pub corrupted_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedFileResult {
    pub source_path: PathBuf,
    pub encrypted_path: PathBuf,
    pub bytes_encrypted: u64,
    pub plaintext_wiped: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptBatchReport {
    pub vault_root: PathBuf,
    pub encrypted: Vec<EncryptedFileResult>,
    pub skipped: Vec<PathBuf>,
}

#[derive(Debug, Clone)]
pub struct OpenOptionsConfig {
    pub launcher: OpenLauncher,
    pub read_only: bool,
    pub stop_signal: Arc<AtomicBool>,
    pub stateless_grace_ms: u64,
}

pub struct VaultEngine {
    registry: ProviderRegistry,
}

impl Default for VaultEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl VaultEngine {
    pub fn new() -> Self {
        Self {
            registry: ProviderRegistry::with_defaults(),
        }
    }

    /// Vault engine configured for GUI apps (`BastionApp`): disables terminal TTY pinentry takeover.
    pub fn new_for_gui() -> Self {
        Self {
            registry: ProviderRegistry::with_gui_defaults(),
        }
    }

    pub fn with_registry(registry: ProviderRegistry) -> Self {
        Self { registry }
    }

    pub fn registry(&self) -> &ProviderRegistry {
        &self.registry
    }

    /// Initialize a new `.bastion.toml` encrypted folder configuration (Section 2 & 8).
    pub fn init_vault(&self, req: InitVaultRequest) -> Result<PathBuf> {
        ensure_recovery_acknowledged(req.acknowledged_offline_backup)?;
        let _provider = self.registry.get(&req.provider_type)?;

        if !req.directory.exists() {
            fs::create_dir_all(&req.directory)?;
        }
        let dir = fs::canonicalize(&req.directory)?;
        let config_path = dir.join(CONFIG_FILENAME_TOML);
        if config_path.exists() && !req.force {
            return Err(BastionError::Config(format!(
                "{} already exists (pass --force to overwrite)",
                config_path.display()
            )));
        }

        // Auto-export armored OpenPGP public key if not explicitly provided so unattended
        // zero-touch encryption works even when the YubiKey is unplugged.
        let mut public_key_armored = req.public_key_armored;
        if public_key_armored.is_none() && req.provider_type == PROVIDER_YUBIKEY_OPENPGP {
            let gpg_provider = YubiKeyOpenPgpProvider::new();
            public_key_armored = gpg_provider.export_public_key_armored(&req.key_id).ok();
        }

        let mut backup_recipient = req.backup_recipient;
        if let Some(ref mut br) = backup_recipient {
            if br.public_key_armored.is_none() && br.provider_type == PROVIDER_YUBIKEY_OPENPGP {
                let gpg_provider = YubiKeyOpenPgpProvider::new();
                br.public_key_armored = gpg_provider.export_public_key_armored(&br.key_id).ok();
            }
        }

        let default_name = dir
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| "Bastion Vault".to_string());

        let strategy = if backup_recipient.is_some() {
            "offline-master-key-and-backup-recipient".to_string()
        } else {
            "offline-master-key-backup".to_string()
        };

        let config = VaultConfig {
            schema_version: CURRENT_SCHEMA_VERSION,
            vault: VaultSection {
                id: Uuid::new_v4(),
                name: req.name.unwrap_or(default_name),
                created_at: Utc::now(),
                cipher: CIPHER_ID.to_string(),
                filename_mode: req.filename_mode,
                encrypted_extension: DEFAULT_ENCRYPTED_EXTENSION.to_string(),
            },
            provider: ProviderConfig {
                provider_type: req.provider_type,
                key_id: req.key_id,
                require_hardware_token: req.require_hardware_token,
                require_touch_prompt: req.require_touch_prompt,
                card_serial: req.card_serial,
                public_key_armored,
                extra: BTreeMap::new(),
            },
            recovery: RecoveryConfig {
                acknowledged_offline_backup: true,
                strategy,
                guide_version: 1,
                verified_at: Utc::now(),
                backup_recipient,
            },
            rules: RulesConfig::default(),
            ephemeral: EphemeralConfig::default(),
        };

        config.save_toml(&config_path)?;
        Ok(config_path)
    }

    /// Scan a directory, detect enclosing `.bastion.toml`, report live provider status,
    /// and classify encrypted vs. plaintext vs. excluded vs. corrupted entries.
    pub fn scan_directory(
        &self,
        target_dir: &Path,
        recursive: bool,
        verify_headers: bool,
        deep_verify: bool,
        observer: &dyn InteractionObserver,
    ) -> Result<VaultScanReport> {
        let canonical_dir = fs::canonicalize(target_dir)?;
        let discovered = discover_vault(&canonical_dir)?;

        let mut report = VaultScanReport {
            scanned_dir: canonical_dir.clone(),
            vault_root: discovered.as_ref().map(|d| d.root_dir.clone()),
            config_path: discovered.as_ref().map(|d| d.config_path.clone()),
            vault_id: discovered.as_ref().map(|d| d.config.vault.id),
            vault_name: discovered.as_ref().map(|d| d.config.vault.name.clone()),
            provider_type: discovered
                .as_ref()
                .map(|d| d.config.provider.provider_type.clone()),
            key_id: discovered.as_ref().map(|d| d.config.provider.key_id.clone()),
            provider_status: None,
            entries: Vec::new(),
            encrypted_count: 0,
            plaintext_count: 0,
            excluded_count: 0,
            corrupted_count: 0,
        };

        let matcher = match &discovered {
            Some(d) => {
                if let Ok(prov) = self.registry.get(&d.config.provider.provider_type) {
                    report.provider_status = prov.check_status(&d.config.provider).ok();
                }
                Some(d.config.build_rule_matcher()?)
            }
            None => None,
        };

        let max_depth = if recursive { usize::MAX } else { 1 };
        let walker = WalkDir::new(&canonical_dir)
            .min_depth(1)
            .max_depth(max_depth)
            .sort_by_file_name();

        for entry in walker.into_iter().filter_map(std::result::Result::ok) {
            let path = entry.path().to_path_buf();
            let is_dir = entry.file_type().is_dir()
                || (entry.file_type().is_symlink() && fs::metadata(&path).is_ok_and(|m| m.is_dir()));
            if is_dir && recursive {
                // In recursive CLI status mode, report files only (skip noisy dir rows);
                // in non-recursive Finder GUI listing mode, include subdirectories too!
                continue;
            }
            let name = entry.file_name().to_string_lossy().to_string();
            let rel_base = discovered
                .as_ref()
                .map(|d| d.root_dir.as_path())
                .unwrap_or(&canonical_dir);
            let relative_path = path.strip_prefix(rel_base).unwrap_or(&path).to_path_buf();
            let size_bytes = entry.metadata().map(|m| m.len()).unwrap_or(0);

            if is_dir {
                let has_child_vault = path.join(CONFIG_FILENAME_TOML).is_file();
                let security = if has_child_vault {
                    FileSecurityState::Encrypted {
                        original_filename: name.clone(),
                        vault_matches: true,
                        recipient_key_ids: Vec::new(),
                        integrity_verified: true,
                    }
                } else {
                    FileSecurityState::PlaintextUnprotected
                };
                report.entries.push(ScannedEntry {
                    path,
                    relative_path,
                    name,
                    is_dir: true,
                    size_bytes,
                    security,
                });
                continue;
            }

            if let Some(ref m) = matcher {
                if !m.should_manage(&relative_path) {
                    report.excluded_count += 1;
                    report.entries.push(ScannedEntry {
                        path,
                        relative_path,
                        name,
                        is_dir: false,
                        size_bytes,
                        security: FileSecurityState::Excluded,
                    });
                    continue;
                }
            }

            let security = match inspect_file_header(&path) {
                Ok(Some(header)) => {
                    let vault_matches = discovered
                        .as_ref()
                        .map(|d| d.config.vault.id == header.vault_id)
                        .unwrap_or(true);
                    let mut integrity_verified = verify_headers;
                    if deep_verify {
                        if let Some(ref disc) = discovered {
                            let mut sink = io::sink();
                            match self.decrypt_file_to_writer_in_vault(
                                disc, &path, &mut sink, observer,
                            ) {
                                Ok(_) => integrity_verified = true,
                                Err(e) => {
                                    report.corrupted_count += 1;
                                    report.entries.push(ScannedEntry {
                                        path,
                                        relative_path,
                                        name,
                                        is_dir: false,
                                        size_bytes,
                                        security: FileSecurityState::Corrupted {
                                            reason: e.to_string(),
                                        },
                                    });
                                    continue;
                                }
                            }
                        }
                    }
                    report.encrypted_count += 1;
                    FileSecurityState::Encrypted {
                        original_filename: header.original_filename,
                        vault_matches,
                        recipient_key_ids: header
                            .recipients
                            .iter()
                            .map(|r| r.key_id.clone())
                            .collect(),
                        integrity_verified,
                    }
                }
                Ok(None) => {
                    report.plaintext_count += 1;
                    FileSecurityState::PlaintextUnprotected
                }
                Err(e) => {
                    report.corrupted_count += 1;
                    FileSecurityState::Corrupted {
                        reason: e.to_string(),
                    }
                }
            };

            report.entries.push(ScannedEntry {
                path,
                relative_path,
                name,
                is_dir: false,
                size_bytes,
                security,
            });
        }

        Ok(report)
    }

    fn wrap_dek_for_vault(
        &self,
        config: &VaultConfig,
        dek: &DataEncryptionKey,
        observer: &dyn InteractionObserver,
    ) -> Result<Vec<RecipientStanza>> {
        let aad_context = dek_aad_context(&config.vault.id);
        let primary_provider = self.registry.get(&config.provider.provider_type)?;
        let primary_stanza =
            primary_provider.wrap_dek(&config.provider, dek, &aad_context, observer)?;

        let mut stanzas = vec![primary_stanza];
        if let Some(ref backup) = config.recovery.backup_recipient {
            let backup_provider = self.registry.get(&backup.provider_type)?;
            let backup_cfg = backup.to_provider_config();
            let backup_stanza =
                backup_provider.wrap_dek(&backup_cfg, dek, &aad_context, observer)?;
            stanzas.push(backup_stanza);
        }
        Ok(stanzas)
    }

    fn unwrap_dek_for_vault(
        &self,
        config: &VaultConfig,
        header: &HeaderV1,
        observer: &dyn InteractionObserver,
    ) -> Result<DataEncryptionKey> {
        let aad_context = dek_aad_context(&header.vault_id);

        // Try primary configured provider stanza first.
        if let Some(stanza) = header.recipients.iter().find(|r| {
            r.provider.as_str() == config.provider.provider_type
                && r.key_id.eq_ignore_ascii_case(&config.provider.key_id)
        }) {
            let provider = self.registry.get(&config.provider.provider_type)?;
            match provider.unwrap_dek(&config.provider, stanza, &aad_context, observer) {
                Ok(dek) => return Ok(dek),
                Err(primary_err) => {
                    // If a backup recovery recipient is also configured and present, try fallback
                    // only when primary is unavailable, otherwise propagate hardware/auth error.
                    if let Some(ref backup) = config.recovery.backup_recipient {
                        if let Some(backup_stanza) = header.recipients.iter().find(|r| {
                            r.provider.as_str() == backup.provider_type
                                && r.key_id.eq_ignore_ascii_case(&backup.key_id)
                        }) {
                            if let Ok(bp) = self.registry.get(&backup.provider_type) {
                                let bcfg = backup.to_provider_config();
                                if let Ok(dek) =
                                    bp.unwrap_dek(&bcfg, backup_stanza, &aad_context, observer)
                                {
                                    return Ok(dek);
                                }
                            }
                        }
                    }
                    return Err(primary_err);
                }
            }
        }

        // Otherwise check if any configured backup recipient matches.
        if let Some(ref backup) = config.recovery.backup_recipient {
            if let Some(backup_stanza) = header.recipients.iter().find(|r| {
                r.provider.as_str() == backup.provider_type
                    && r.key_id.eq_ignore_ascii_case(&backup.key_id)
            }) {
                let bp = self.registry.get(&backup.provider_type)?;
                return bp.unwrap_dek(
                    &backup.to_provider_config(),
                    backup_stanza,
                    &aad_context,
                    observer,
                );
            }
        }

        Err(BastionError::RecipientNotFound(
            config.provider.key_id.clone(),
        ))
    }

    /// Encrypt a single file or directory batch inside an initialized bastion vault.
    pub fn encrypt_paths(
        &self,
        paths: &[PathBuf],
        recursive: bool,
        keep_plaintext: bool,
        observer: &dyn InteractionObserver,
    ) -> Result<EncryptBatchReport> {
        if paths.is_empty() {
            return Err(BastionError::Config("no input paths specified".into()));
        }
        let first_vault = discover_vault(&paths[0])?
            .ok_or_else(|| BastionError::VaultNotFound(paths[0].clone()))?;
        let matcher = first_vault.config.build_rule_matcher()?;

        let mut encrypted = Vec::new();
        let mut skipped = Vec::new();

        for input in paths {
            let canonical = fs::canonicalize(input)?;
            if canonical.is_dir() {
                let max_depth = if recursive { usize::MAX } else { 1 };
                for entry in WalkDir::new(&canonical)
                    .min_depth(1)
                    .max_depth(max_depth)
                    .into_iter()
                    .filter_map(std::result::Result::ok)
                {
                    if !entry.file_type().is_file() {
                        continue;
                    }
                    let file_path = entry.path().to_path_buf();
                    self.process_single_encrypt(
                        &first_vault,
                        &matcher,
                        &file_path,
                        keep_plaintext,
                        observer,
                        &mut encrypted,
                        &mut skipped,
                    )?;
                }
            } else if canonical.is_file() {
                let vault = discover_vault(&canonical)?
                    .ok_or_else(|| BastionError::VaultNotFound(canonical.clone()))?;
                let local_matcher = vault.config.build_rule_matcher()?;
                self.process_single_encrypt(
                    &vault,
                    &local_matcher,
                    &canonical,
                    keep_plaintext,
                    observer,
                    &mut encrypted,
                    &mut skipped,
                )?;
            }
        }

        Ok(EncryptBatchReport {
            vault_root: first_vault.root_dir,
            encrypted,
            skipped,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn process_single_encrypt(
        &self,
        vault: &DiscoveredVault,
        matcher: &crate::config::RuleMatcher,
        file_path: &Path,
        keep_plaintext: bool,
        observer: &dyn InteractionObserver,
        encrypted: &mut Vec<EncryptedFileResult>,
        skipped: &mut Vec<PathBuf>,
    ) -> Result<()> {
        let rel = file_path
            .strip_prefix(&vault.root_dir)
            .unwrap_or(file_path);
        if !matcher.should_manage(rel) {
            skipped.push(file_path.to_path_buf());
            return Ok(());
        }
        if is_bastion_file(file_path)? {
            skipped.push(file_path.to_path_buf());
            return Ok(());
        }

        let target_path = vault.config.encrypted_path_for(file_path);
        let original_filename = file_path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| "file".to_string());

        let bytes = self.encrypt_source_atomically(
            &vault.config,
            file_path,
            &target_path,
            &original_filename,
            observer,
        )?;

        let mut plaintext_wiped = false;
        if !keep_plaintext && file_path != target_path {
            secure_wipe_file(file_path)?;
            plaintext_wiped = true;
        }

        encrypted.push(EncryptedFileResult {
            source_path: file_path.to_path_buf(),
            encrypted_path: target_path,
            bytes_encrypted: bytes,
            plaintext_wiped,
        });
        Ok(())
    }

    /// Encrypt `source_plaintext_path` into a staging file beside `target_encrypted_path`,
    /// `F_FULLFSYNC`, and atomically `rename()` over `target_encrypted_path`.
    pub fn encrypt_source_atomically(
        &self,
        config: &VaultConfig,
        source_plaintext_path: &Path,
        target_encrypted_path: &Path,
        original_filename: &str,
        observer: &dyn InteractionObserver,
    ) -> Result<u64> {
        let dek = DataEncryptionKey::generate();
        let recipients = self.wrap_dek_for_vault(config, &dek, observer)?;
        let (header, _, _) =
            HeaderV1::new(config.vault.id, original_filename.to_string(), recipients);

        let parent = target_encrypted_path.parent().ok_or_else(|| {
            BastionError::Config(format!(
                "invalid target path without parent: {}",
                target_encrypted_path.display()
            ))
        })?;
        let tmp_path = parent.join(format!(".bastion.tmp.{}", Uuid::new_v4().simple()));

        let write_result = (|| -> Result<u64> {
            let src_file = File::open(source_plaintext_path)?;
            let mut reader = BufReader::new(src_file);

            let tmp_file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp_path)?;
            let mut perms = tmp_file.metadata()?.permissions();
            perms.set_mode(0o600);
            let _ = tmp_file.set_permissions(perms);

            let mut writer = BufWriter::new(tmp_file);
            let bytes = write_encrypted_container(&mut reader, &mut writer, &header, &dek)?;
            let inner_file = writer.into_inner().map_err(|e| BastionError::Io(e.into_error()))?;
            fsync_full(&inner_file)?;
            Ok(bytes)
        })();

        match write_result {
            Ok(bytes) => {
                fs::rename(&tmp_path, target_encrypted_path)?;
                Ok(bytes)
            }
            Err(err) => {
                let _ = fs::remove_file(&tmp_path);
                Err(err)
            }
        }
    }

    /// Decrypt an encrypted file within its vault to any `Write` sink (e.g., stdout or RAM file).
    pub fn decrypt_file_to_writer<W: Write>(
        &self,
        encrypted_path: &Path,
        writer: &mut W,
        observer: &dyn InteractionObserver,
    ) -> Result<(HeaderV1, u64)> {
        let canonical = fs::canonicalize(encrypted_path)?;
        let vault = discover_vault(&canonical)?
            .ok_or_else(|| BastionError::VaultNotFound(canonical.clone()))?;
        self.decrypt_file_to_writer_in_vault(&vault, &canonical, writer, observer)
    }

    fn decrypt_file_to_writer_in_vault<W: Write>(
        &self,
        vault: &DiscoveredVault,
        encrypted_path: &Path,
        writer: &mut W,
        observer: &dyn InteractionObserver,
    ) -> Result<(HeaderV1, u64)> {
        let file = File::open(encrypted_path)?;
        let mut reader = BufReader::new(file);
        let (header, header_hash) = read_header(&mut reader)?;

        if header.vault_id != vault.config.vault.id {
            return Err(BastionError::VaultMismatch {
                expected: vault.config.vault.id.to_string(),
                found: header.vault_id.to_string(),
            });
        }

        let dek = self.unwrap_dek_for_vault(&vault.config, &header, observer)?;
        let bytes = decrypt_container_payload(&mut reader, writer, &header, &header_hash, &dek)?;
        Ok((header, bytes))
    }

    /// Execute the full Section 4 ephemeral open workflow:
    /// 1. Discover `.bastion.toml`
    /// 2. Authenticate via configured hardware provider (YubiKey) and stream-decrypt into RAM workspace
    /// 3. Launch associated macOS application / editor
    /// 4. Watch for edits (surviving MS Word atomic saves) and zero-touch re-encrypt atomically to disk
    /// 5. Securely zero-wipe RAM copy and unmount RAM volume upon close.
    pub fn open_file_ephemeral<E>(
        &self,
        encrypted_path: &Path,
        options: OpenOptionsConfig,
        workspace: &dyn WorkspaceMount,
        observer: &dyn InteractionObserver,
        on_event: E,
    ) -> Result<SessionSummary>
    where
        E: FnMut(SessionEvent),
    {
        let canonical_enc = fs::canonicalize(encrypted_path)?;
        let vault = discover_vault(&canonical_enc)?
            .ok_or_else(|| BastionError::VaultNotFound(canonical_enc.clone()))?;

        let session_dir = workspace.create_session_dir()?;

        // Decrypt ciphertext strictly into the volatile RAM session directory.
        let decrypt_step = (|| -> Result<(PathBuf, String)> {
            let file = File::open(&canonical_enc)?;
            let mut reader = BufReader::new(file);
            let (header, header_hash) = read_header(&mut reader)?;

            if header.vault_id != vault.config.vault.id {
                return Err(BastionError::VaultMismatch {
                    expected: vault.config.vault.id.to_string(),
                    found: header.vault_id.to_string(),
                });
            }

            // Defend against path traversal in untrusted/malformed headers.
            let safe_name = Path::new(&header.original_filename)
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .filter(|n| !n.is_empty() && n != "." && n != "..")
                .ok_or_else(|| {
                    BastionError::InvalidFormat("header contains invalid original_filename".into())
                })?;

            let dek = self.unwrap_dek_for_vault(&vault.config, &header, observer)?;

            let ram_file_path = session_dir.join(&safe_name);
            let ram_file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&ram_file_path)?;
            let mut perms = ram_file.metadata()?.permissions();
            perms.set_mode(if options.read_only { 0o400 } else { 0o600 });
            let _ = ram_file.set_permissions(perms);

            let mut writer = BufWriter::new(ram_file);
            decrypt_container_payload(&mut reader, &mut writer, &header, &header_hash, &dek)?;
            let inner = writer.into_inner().map_err(|e| BastionError::Io(e.into_error()))?;
            let _ = inner.sync_all();

            Ok((ram_file_path, safe_name))
        })();

        let (ram_file_path, original_filename) = match decrypt_step {
            Ok(pair) => pair,
            Err(err) => {
                let _ = workspace.teardown_session_dir(&session_dir);
                let _ = workspace.unmount();
                return Err(err);
            }
        };

        let vault_cfg = vault.config.clone();
        let enc_path_for_sync = canonical_enc.clone();
        let orig_for_sync = original_filename.clone();

        run_ephemeral_session(
            WatcherParams {
                workspace,
                session_dir: &session_dir,
                ram_file_path: &ram_file_path,
                encrypted_path: &canonical_enc,
                original_filename: &original_filename,
                read_only: options.read_only,
                ephemeral_config: &vault.config.ephemeral,
                launcher: options.launcher,
                stop_signal: options.stop_signal,
                stateless_grace_ms: options.stateless_grace_ms,
            },
            |ram_path| {
                self.encrypt_source_atomically(
                    &vault_cfg,
                    ram_path,
                    &enc_path_for_sync,
                    &orig_for_sync,
                    observer,
                )
            },
            on_event,
        )
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::Ordering;
    use std::thread;
    use std::time::Duration;

    use super::*;
    use crate::ephemeral::IsolatedDirWorkspace;
    use crate::provider::software_mock::SoftwareMockProvider;
    use crate::provider::{NoopObserver, PROVIDER_MOCK_MEMORY};

    fn engine_with_mock() -> (VaultEngine, String) {
        let mock = Arc::new(SoftwareMockProvider::new());
        let key_id = mock.add_key("MOCK-YUBIKEY-PRIMARY");
        let mut reg = ProviderRegistry::with_defaults();
        reg.register(mock);
        (VaultEngine::with_registry(reg), key_id)
    }

    #[test]
    fn simulates_ms_word_atomic_save_and_lockfile_auto_close() {
        let (engine, key_id) = engine_with_mock();
        let vault_dir = tempfile::tempdir().unwrap();

        engine
            .init_vault(InitVaultRequest {
                directory: vault_dir.path().to_path_buf(),
                name: Some("Word Test Vault".into()),
                provider_type: PROVIDER_MOCK_MEMORY.into(),
                key_id,
                require_hardware_token: true,
                require_touch_prompt: false,
                card_serial: None,
                public_key_armored: None,
                filename_mode: FilenameMode::AppendExtension,
                backup_recipient: None,
                acknowledged_offline_backup: true,
                force: false,
            })
            .unwrap();

        // Speed up watcher debounce/grace for deterministic fast test execution.
        let cfg_path = vault_dir.path().join(CONFIG_FILENAME_TOML);
        let mut cfg = VaultConfig::load_from_path(&cfg_path).unwrap();
        cfg.ephemeral.save_debounce_ms = 150;
        cfg.ephemeral.close_grace_ms = 300;
        cfg.save_toml(&cfg_path).unwrap();

        let doc_path = vault_dir.path().join("proposal.docx");
        fs::write(&doc_path, b"Initial Word Document v1").unwrap();

        let batch = engine
            .encrypt_paths(&[doc_path.clone()], false, false, &NoopObserver)
            .unwrap();
        assert_eq!(batch.encrypted.len(), 1);
        assert!(!doc_path.exists()); // Plaintext source wiped!
        let enc_path = batch.encrypted[0].encrypted_path.clone();
        assert!(enc_path.ends_with("proposal.docx.bastion"));

        let workspace = IsolatedDirWorkspace::new().unwrap();
        let stop_signal = Arc::new(AtomicBool::new(false));
        let (ram_tx, ram_rx) = std::sync::mpsc::channel::<PathBuf>();

        // Background thread simulates Microsoft Word:
        // 1. Creates `~$proposal.docx` lockfile
        // 2. Performs atomic safe-save via temp file + rename() (replacing the inode!)
        // 3. Deletes `~$proposal.docx` upon Cmd+W (triggering automatic close + RAM wipe!)
        let word_sim = thread::spawn(move || {
            let ram_file = ram_rx.recv().unwrap();
            let session_dir = ram_file.parent().unwrap().to_path_buf();
            let lock_file = session_dir.join("~$proposal.docx");
            fs::write(&lock_file, b"ms-word-owner-lock").unwrap();

            thread::sleep(Duration::from_millis(300));
            let staging = session_dir.join("Word Work File D_1.tmp");
            fs::write(&staging, b"Updated Word Document v2 after atomic Cmd+S").unwrap();
            fs::rename(&staging, &ram_file).unwrap();

            // Wait for incremental debounced sync to finish while Word is still open.
            thread::sleep(Duration::from_millis(500));

            // Simulate Cmd+W: remove lockfile -> watcher should auto-close and wipe RAM!
            fs::remove_file(&lock_file).unwrap();
        });

        let summary = engine
            .open_file_ephemeral(
                &enc_path,
                OpenOptionsConfig {
                    launcher: OpenLauncher::Manual,
                    read_only: false,
                    stop_signal: Arc::clone(&stop_signal),
                    stateless_grace_ms: 4000,
                },
                &workspace,
                &NoopObserver,
                |ev| {
                    if let SessionEvent::DecryptedToRam { ram_file } = ev {
                        let _ = ram_tx.send(ram_file);
                    }
                },
            )
            .unwrap();

        word_sim.join().unwrap();
        assert!(!stop_signal.load(Ordering::SeqCst)); // Closed automatically via lockfile removal!
        assert!(summary.modified);
        assert!(summary.sync_count >= 1);

        // Verify the ciphertext on disk contains the updated Word v2 document.
        let mut recovered = Vec::new();
        engine
            .decrypt_file_to_writer(&enc_path, &mut recovered, &NoopObserver)
            .unwrap();
        assert_eq!(recovered, b"Updated Word Document v2 after atomic Cmd+S");

        // Verify zero leftover files exist inside the RAM workspace.
        let leftover: Vec<_> = fs::read_dir(workspace.mount_root())
            .unwrap()
            .filter_map(|e| e.ok())
            .collect();
        assert!(leftover.is_empty(), "RAM workspace must be completely wiped");
    }

    #[test]
    fn recovery_backup_recipient_decrypts_when_primary_unavailable() {
        let mock = Arc::new(SoftwareMockProvider::new());
        let primary_key = mock.add_key("PRIMARY-KEY");
        let recovery_key = mock.add_key("OFFLINE-RECOVERY-KEY");

        let mut reg = ProviderRegistry::with_defaults();
        reg.register(mock.clone());
        let engine = VaultEngine::with_registry(reg);

        let vault_dir = tempfile::tempdir().unwrap();
        engine
            .init_vault(InitVaultRequest {
                directory: vault_dir.path().to_path_buf(),
                name: Some("Recovery Vault".into()),
                provider_type: PROVIDER_MOCK_MEMORY.into(),
                key_id: primary_key,
                require_hardware_token: false,
                require_touch_prompt: false,
                card_serial: None,
                public_key_armored: None,
                filename_mode: FilenameMode::AppendExtension,
                backup_recipient: Some(BackupRecipientConfig {
                    provider_type: PROVIDER_MOCK_MEMORY.into(),
                    key_id: recovery_key.clone(),
                    public_key_armored: None,
                }),
                acknowledged_offline_backup: true,
                force: false,
            })
            .unwrap();

        let file_path = vault_dir.path().join("taxes.pdf");
        fs::write(&file_path, b"Important tax return").unwrap();
        let batch = engine
            .encrypt_paths(&[file_path], false, false, &NoopObserver)
            .unwrap();
        let enc_path = &batch.encrypted[0].encrypted_path;

        // Simulate losing the primary key by pointing primary config to a missing key;
        // decryption must automatically fall back to the offline backup recipient stanza.
        let cfg_path = vault_dir.path().join(CONFIG_FILENAME_TOML);
        let mut cfg = VaultConfig::load_from_path(&cfg_path).unwrap();
        cfg.provider.key_id = "LOST-PRIMARY-KEY".into();
        cfg.save_toml(&cfg_path).unwrap();

        let mut recovered = Vec::new();
        engine
            .decrypt_file_to_writer(enc_path, &mut recovered, &NoopObserver)
            .unwrap();
        assert_eq!(recovered, b"Important tax return");
    }
}
