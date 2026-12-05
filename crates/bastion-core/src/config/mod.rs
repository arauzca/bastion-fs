use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use globset::{Glob, GlobSet, GlobSetBuilder};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{BastionError, Result};
use crate::format::CIPHER_ID;

pub const CONFIG_FILENAME_TOML: &str = ".bastion.toml";
pub const CONFIG_FILENAME_JSON: &str = ".bastion.json";
pub const CURRENT_SCHEMA_VERSION: u32 = 1;
pub const DEFAULT_ENCRYPTED_EXTENSION: &str = ".bastion";

const MANDATORY_EXCLUSIONS: &[&str] = &[
    ".bastion.toml",
    "**/.bastion.toml",
    ".bastion.json",
    "**/.bastion.json",
    ".bastion.tmp.*",
    "**/.bastion.tmp.*",
    ".DS_Store",
    "**/.DS_Store",
    "~$*",
    "**/~$*",
    ".~lock.*",
    "**/.~lock.*",
    ".*.swp",
    "**/.*.swp",
    ".*.swo",
    "**/.*.swo",
    ".#*",
    "**/.#*",
    ".TemporaryItems",
    ".TemporaryItems/**",
    "**/.TemporaryItems/**",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum FilenameMode {
    #[default]
    AppendExtension,
    PreserveName,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultConfig {
    pub schema_version: u32,
    pub vault: VaultSection,
    pub provider: ProviderConfig,
    pub recovery: RecoveryConfig,
    #[serde(default)]
    pub rules: RulesConfig,
    #[serde(default)]
    pub ephemeral: EphemeralConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultSection {
    pub id: Uuid,
    pub name: String,
    pub created_at: DateTime<Utc>,
    #[serde(default = "default_cipher")]
    pub cipher: String,
    #[serde(default)]
    pub filename_mode: FilenameMode,
    #[serde(default = "default_encrypted_extension")]
    pub encrypted_extension: String,
}

fn default_cipher() -> String {
    CIPHER_ID.to_string()
}

fn default_encrypted_extension() -> String {
    DEFAULT_ENCRYPTED_EXTENSION.to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProviderConfig {
    #[serde(rename = "type")]
    pub provider_type: String,
    pub key_id: String,
    #[serde(default = "default_true")]
    pub require_hardware_token: bool,
    #[serde(default = "default_true")]
    pub require_touch_prompt: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub card_serial: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key_armored: Option<String>,
    /// Extensible provider-specific settings for future backends (Secure Enclave, PKCS#11, FIDO2/age).
    #[serde(flatten)]
    pub extra: BTreeMap<String, toml::Value>,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupRecipientConfig {
    #[serde(rename = "type")]
    pub provider_type: String,
    pub key_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key_armored: Option<String>,
}

impl BackupRecipientConfig {
    pub fn to_provider_config(&self) -> ProviderConfig {
        ProviderConfig {
            provider_type: self.provider_type.clone(),
            key_id: self.key_id.clone(),
            require_hardware_token: false,
            require_touch_prompt: true,
            card_serial: None,
            public_key_armored: self.public_key_armored.clone(),
            extra: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoveryConfig {
    pub acknowledged_offline_backup: bool,
    pub strategy: String,
    #[serde(default = "default_guide_version")]
    pub guide_version: u32,
    pub verified_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup_recipient: Option<BackupRecipientConfig>,
}

fn default_guide_version() -> u32 {
    1
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RulesConfig {
    #[serde(default = "default_include_rules")]
    pub include: Vec<String>,
    #[serde(default = "default_exclude_rules")]
    pub exclude: Vec<String>,
}

fn default_include_rules() -> Vec<String> {
    vec!["**/*".to_string()]
}

fn default_exclude_rules() -> Vec<String> {
    vec![
        ".bastion.toml".to_string(),
        ".bastion.tmp.*".to_string(),
        ".DS_Store".to_string(),
        "**/.DS_Store".to_string(),
        ".git/**".to_string(),
        "~$*".to_string(),
        ".~lock.*".to_string(),
        ".*.swp".to_string(),
        ".TemporaryItems/**".to_string(),
    ]
}

impl Default for RulesConfig {
    fn default() -> Self {
        Self {
            include: default_include_rules(),
            exclude: default_exclude_rules(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EphemeralConfig {
    #[serde(default = "default_true")]
    pub auto_sync_on_save: bool,
    #[serde(default = "default_save_debounce_ms")]
    pub save_debounce_ms: u64,
    #[serde(default = "default_close_grace_ms")]
    pub close_grace_ms: u64,
    #[serde(default = "default_min_ramdisk_mib")]
    pub min_ramdisk_mib: u64,
}

fn default_save_debounce_ms() -> u64 {
    500
}

fn default_close_grace_ms() -> u64 {
    1500
}

fn default_min_ramdisk_mib() -> u64 {
    64
}

impl Default for EphemeralConfig {
    fn default() -> Self {
        Self {
            auto_sync_on_save: true,
            save_debounce_ms: default_save_debounce_ms(),
            close_grace_ms: default_close_grace_ms(),
            min_ramdisk_mib: default_min_ramdisk_mib(),
        }
    }
}

impl VaultConfig {
    pub fn validate(&self) -> Result<()> {
        if self.schema_version != CURRENT_SCHEMA_VERSION {
            return Err(BastionError::Config(format!(
                "unsupported schema_version {} (supported: {CURRENT_SCHEMA_VERSION})",
                self.schema_version
            )));
        }
        if self.provider.provider_type.trim().is_empty() {
            return Err(BastionError::Config(
                "provider.type must not be empty".into(),
            ));
        }
        if self.provider.key_id.trim().is_empty() {
            return Err(BastionError::Config(
                "provider.key_id must not be empty".into(),
            ));
        }
        if self.vault.filename_mode == FilenameMode::AppendExtension
            && !self.vault.encrypted_extension.starts_with('.')
        {
            return Err(BastionError::Config(
                "vault.encrypted_extension must begin with '.' (e.g. '.bastion')".into(),
            ));
        }
        Ok(())
    }

    pub fn load_from_path(config_path: &Path) -> Result<Self> {
        let content = fs::read_to_string(config_path)?;
        let config: Self = if config_path
            .extension()
            .and_then(|s| s.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
        {
            serde_json::from_str(&content)
                .map_err(|e| BastionError::Config(format!("invalid JSON config: {e}")))?
        } else {
            toml::from_str(&content)
                .map_err(|e| BastionError::Config(format!("invalid TOML config: {e}")))?
        };
        config.validate()?;
        Ok(config)
    }

    pub fn save_toml(&self, config_path: &Path) -> Result<()> {
        self.validate()?;
        let body = toml::to_string_pretty(self)
            .map_err(|e| BastionError::Config(format!("failed to serialize TOML: {e}")))?;
        let rendered = format!(
            "# bastion-fs folder configuration — DO NOT ENCRYPT OR DELETE THIS FILE.\n\
             # Documentation: see docs/DISASTER_RECOVERY.md for offline key backup procedures.\n\n\
             {body}"
        );
        fs::write(config_path, rendered)?;
        Ok(())
    }

    /// Compute the target encrypted path on disk for a plaintext file path.
    pub fn encrypted_path_for(&self, plaintext_path: &Path) -> PathBuf {
        match self.vault.filename_mode {
            FilenameMode::AppendExtension => {
                let ext = &self.vault.encrypted_extension;
                let file_name = plaintext_path
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_else(|| "file".to_string());
                if file_name.ends_with(ext) {
                    plaintext_path.to_path_buf()
                } else {
                    plaintext_path.with_file_name(format!("{file_name}{ext}"))
                }
            }
            FilenameMode::PreserveName => plaintext_path.to_path_buf(),
        }
    }

    pub fn build_rule_matcher(&self) -> Result<RuleMatcher> {
        RuleMatcher::new(&self.rules)
    }
}

#[derive(Debug, Clone)]
pub struct DiscoveredVault {
    pub root_dir: PathBuf,
    pub config_path: PathBuf,
    pub config: VaultConfig,
}

/// Strictly scoped nearest-ancestor lookup for `.bastion.toml` (or `.bastion.json`).
/// Stops at filesystem device (`st_dev`) boundaries.
pub fn discover_vault(start_path: &Path) -> Result<Option<DiscoveredVault>> {
    let start_dir = if start_path.exists() {
        let canonical = fs::canonicalize(start_path)?;
        if canonical.is_dir() {
            canonical
        } else {
            canonical
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or(canonical)
        }
    } else if let Some(parent) = start_path.parent() {
        if parent.exists() {
            fs::canonicalize(parent)?
        } else {
            return Ok(None);
        }
    } else {
        return Ok(None);
    };

    let initial_dev = fs::metadata(&start_dir)?.dev();
    let mut current: Option<&Path> = Some(&start_dir);

    while let Some(dir) = current {
        let dev = fs::metadata(dir)?.dev();
        if dev != initial_dev {
            break;
        }

        let toml_path = dir.join(CONFIG_FILENAME_TOML);
        if toml_path.is_file() {
            let config = VaultConfig::load_from_path(&toml_path)?;
            return Ok(Some(DiscoveredVault {
                root_dir: dir.to_path_buf(),
                config_path: toml_path,
                config,
            }));
        }

        let json_path = dir.join(CONFIG_FILENAME_JSON);
        if json_path.is_file() {
            let config = VaultConfig::load_from_path(&json_path)?;
            return Ok(Some(DiscoveredVault {
                root_dir: dir.to_path_buf(),
                config_path: json_path,
                config,
            }));
        }

        current = dir.parent();
    }

    Ok(None)
}

#[derive(Debug, Clone)]
pub struct RuleMatcher {
    include: GlobSet,
    exclude: GlobSet,
}

impl RuleMatcher {
    pub fn new(rules: &RulesConfig) -> Result<Self> {
        let mut inc_builder = GlobSetBuilder::new();
        for pat in &rules.include {
            let glob = Glob::new(pat)
                .map_err(|e| BastionError::Config(format!("invalid include glob '{pat}': {e}")))?;
            inc_builder.add(glob);
        }
        let include = inc_builder
            .build()
            .map_err(|e| BastionError::Config(format!("failed to compile include globs: {e}")))?;

        let mut exc_builder = GlobSetBuilder::new();
        for pat in MANDATORY_EXCLUSIONS {
            let glob = Glob::new(pat).expect("built-in exclusion glob must be valid");
            exc_builder.add(glob);
        }
        for pat in &rules.exclude {
            let glob = Glob::new(pat)
                .map_err(|e| BastionError::Config(format!("invalid exclude glob '{pat}': {e}")))?;
            exc_builder.add(glob);
        }
        let exclude = exc_builder
            .build()
            .map_err(|e| BastionError::Config(format!("failed to compile exclude globs: {e}")))?;

        Ok(Self { include, exclude })
    }

    /// Check whether a path relative to the vault root is governed by encryption rules.
    pub fn should_manage(&self, rel_path: &Path) -> bool {
        if self.exclude.is_match(rel_path) {
            return false;
        }
        if let Some(name) = rel_path.file_name() {
            if self.exclude.is_match(Path::new(name)) {
                return false;
            }
        }
        self.include.is_match(rel_path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_config() -> VaultConfig {
        VaultConfig {
            schema_version: CURRENT_SCHEMA_VERSION,
            vault: VaultSection {
                id: Uuid::new_v4(),
                name: "Test Vault".into(),
                created_at: Utc::now(),
                cipher: CIPHER_ID.into(),
                filename_mode: FilenameMode::AppendExtension,
                encrypted_extension: DEFAULT_ENCRYPTED_EXTENSION.into(),
            },
            provider: ProviderConfig {
                provider_type: "yubikey-openpgp".into(),
                key_id: "0123456789ABCDEF0123456789ABCDEF01234567".into(),
                require_hardware_token: true,
                require_touch_prompt: true,
                card_serial: Some("000612345678".into()),
                public_key_armored: None,
                extra: BTreeMap::new(),
            },
            recovery: RecoveryConfig {
                acknowledged_offline_backup: true,
                strategy: "offline-master-key-backup".into(),
                guide_version: 1,
                verified_at: Utc::now(),
                backup_recipient: None,
            },
            rules: RulesConfig::default(),
            ephemeral: EphemeralConfig::default(),
        }
    }

    #[test]
    fn toml_roundtrip_and_ancestor_discovery() {
        let dir = tempfile::tempdir().unwrap();
        let nested = dir.path().join("a/b/c");
        fs::create_dir_all(&nested).unwrap();

        let cfg = sample_config();
        let cfg_path = dir.path().join(CONFIG_FILENAME_TOML);
        cfg.save_toml(&cfg_path).unwrap();

        let found = discover_vault(&nested).unwrap().unwrap();
        assert_eq!(found.config.vault.id, cfg.vault.id);
        assert_eq!(found.config.provider.provider_type, "yubikey-openpgp");
        assert_eq!(found.root_dir, fs::canonicalize(dir.path()).unwrap());
    }

    #[test]
    fn mandatory_exclusions_always_protect_config_and_lockfiles() {
        let mut rules = RulesConfig::default();
        rules.exclude.clear(); // Even if user clears exclude list!
        let matcher = RuleMatcher::new(&rules).unwrap();

        assert!(!matcher.should_manage(Path::new(".bastion.toml")));
        assert!(!matcher.should_manage(Path::new("sub/.bastion.toml")));
        assert!(!matcher.should_manage(Path::new(".bastion.tmp.1234")));
        assert!(!matcher.should_manage(Path::new("~$contract.docx")));
        assert!(!matcher.should_manage(Path::new(".DS_Store")));
        assert!(matcher.should_manage(Path::new("docs/contract.docx")));
    }
}
