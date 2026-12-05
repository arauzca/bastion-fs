pub mod pinentry;
pub mod software_mock;
pub mod yubikey_gpg;

use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::config::ProviderConfig;
use crate::crypto::DataEncryptionKey;
use crate::error::{BastionError, Result};

pub const PROVIDER_YUBIKEY_OPENPGP: &str = "yubikey-openpgp";
pub const PROVIDER_MOCK_MEMORY: &str = "mock-memory";

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ProviderId(pub String);

impl ProviderId {
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ProviderId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum ProviderStatus {
    /// Hardware token is inserted, applet responsive, and key is usable for encrypt & decrypt.
    Ready {
        token_label: String,
        serial: Option<String>,
        touch_required: bool,
    },
    /// Public-key encryption is available, but the hardware token must be inserted to decrypt.
    EncryptionOnly {
        reason: String,
        expected_serial: Option<String>,
    },
    /// Provider software/daemon missing or misconfigured.
    Unavailable { reason: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyDescriptor {
    pub provider: ProviderId,
    pub key_id: String,
    pub label: String,
    pub hardware_backed: bool,
    pub device_serial: Option<String>,
    pub public_material: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecipientStanza {
    pub provider: ProviderId,
    pub key_id: String,
    #[serde(default)]
    pub params: serde_json::Value,
    #[serde(with = "base64_bytes")]
    pub wrapped_dek: Vec<u8>,
}

mod base64_bytes {
    use base64::engine::general_purpose::STANDARD as B64;
    use base64::Engine;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&B64.encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        let s = String::deserialize(deserializer)?;
        B64.decode(s).map_err(serde::de::Error::custom)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum InteractionEvent {
    AwaitingTokenInsertion {
        provider: ProviderId,
        expected_serial: Option<String>,
    },
    AwaitingPin {
        provider: ProviderId,
        key_id: String,
    },
    AwaitingTouch {
        provider: ProviderId,
        key_id: String,
        serial: Option<String>,
    },
    Completed,
}

/// Non-blocking callback interface for hardware PIN / physical touch prompts.
pub trait InteractionObserver: Send + Sync {
    fn on_event(&self, event: InteractionEvent);

    /// Request a PIN/passphrase directly from the caller when running without a TTY
    /// and without a GUI pinentry program (`--pinentry-mode loopback`).
    /// Implementations MUST prompt the user interactively and return `None` on cancel.
    fn request_pin(
        &self,
        _provider: &ProviderId,
        _key_id: &str,
        _prompt: &str,
    ) -> Option<Zeroizing<String>> {
        None
    }

    /// Returns `true` if the user cancelled the ongoing hardware authentication request.
    fn is_cancelled(&self) -> bool {
        false
    }
}

#[derive(Debug, Default)]
pub struct NoopObserver;

impl InteractionObserver for NoopObserver {
    fn on_event(&self, _event: InteractionEvent) {}
}

/// Provider-agnostic cryptographic key management interface (SPEC.md §3).
///
/// Providers only wrap/unwrap the 32-byte per-file DEK (bound to `aad_context`).
/// File payloads are encrypted/decrypted symmetrically by `bastion-core` using STREAM-AES-256-GCM.
pub trait KeyProvider: Send + Sync {
    fn id(&self) -> ProviderId;

    /// Discover eligible encryption-capable keys managed by this provider.
    fn discover_keys(&self) -> Result<Vec<KeyDescriptor>>;

    /// Check live hardware/agent availability for a configured vault provider block.
    fn check_status(&self, config: &ProviderConfig) -> Result<ProviderStatus>;

    /// Wrap a 32-byte DEK for the configured key reference.
    fn wrap_dek(
        &self,
        config: &ProviderConfig,
        dek: &DataEncryptionKey,
        aad_context: &[u8],
        observer: &dyn InteractionObserver,
    ) -> Result<RecipientStanza>;

    /// Unwrap a 32-byte DEK using the configured key reference (hardware token / agent).
    fn unwrap_dek(
        &self,
        config: &ProviderConfig,
        stanza: &RecipientStanza,
        aad_context: &[u8],
        observer: &dyn InteractionObserver,
    ) -> Result<DataEncryptionKey>;
}

/// Helper encoding `(dek[0..32] || sha256(aad_context)[0..32])` for provider wrapping.
pub fn encode_dek_envelope(dek: &DataEncryptionKey, aad_context: &[u8]) -> Zeroizing<[u8; 64]> {
    let mut envelope = Zeroizing::new([0u8; 64]);
    let aad_hash: [u8; 32] = Sha256::digest(aad_context).into();
    envelope[0..32].copy_from_slice(dek.as_bytes());
    envelope[32..64].copy_from_slice(&aad_hash);
    envelope
}

/// Verify constant-time AAD digest binding and extract `DataEncryptionKey` from a 64-byte envelope.
pub fn decode_dek_envelope(raw: &[u8], aad_context: &[u8]) -> Result<DataEncryptionKey> {
    if raw.len() != 64 {
        return Err(BastionError::Integrity(format!(
            "unwrapped DEK envelope has invalid length {} (expected 64)",
            raw.len()
        )));
    }
    let expected_hash: [u8; 32] = Sha256::digest(aad_context).into();
    let matches: bool = raw[32..64].ct_eq(&expected_hash).into();
    if !matches {
        return Err(BastionError::Integrity(
            "DEK envelope vault context binding mismatch (possible cross-vault stanza transplant)"
                .into(),
        ));
    }
    DataEncryptionKey::from_slice(&raw[0..32])
}

/// Registry mapping provider IDs (e.g. `yubikey-openpgp`) to concrete `KeyProvider` backends.
#[derive(Default)]
pub struct ProviderRegistry {
    providers: HashMap<ProviderId, Arc<dyn KeyProvider>>,
}

impl ProviderRegistry {
    pub fn with_defaults() -> Self {
        let mut reg = Self::default();
        reg.register(Arc::new(yubikey_gpg::YubiKeyOpenPgpProvider::new()));
        reg
    }

    /// Registry configured for macOS GUI applications: uses isolated `~/.bastion/gnupg-gui`
    /// (auto-selecting `pinentry-mac` or `bastion-pinentry` fallback) so Terminal `~/.gnupg`
    /// remains 100% untouched.
    pub fn with_gui_defaults() -> Self {
        let mut reg = Self::default();
        let provider = yubikey_gpg::YubiKeyOpenPgpProvider::new_isolated_gui()
            .unwrap_or_else(|_| yubikey_gpg::YubiKeyOpenPgpProvider::new().with_no_tty());
        reg.register(Arc::new(provider));
        reg
    }

    pub fn register(&mut self, provider: Arc<dyn KeyProvider>) {
        self.providers.insert(provider.id(), provider);
    }

    pub fn get(&self, id: &str) -> Result<Arc<dyn KeyProvider>> {
        self.providers
            .get(&ProviderId::new(id))
            .cloned()
            .ok_or_else(|| BastionError::UnknownProvider(id.to_string()))
    }

    pub fn all(&self) -> Vec<Arc<dyn KeyProvider>> {
        self.providers.values().cloned().collect()
    }
}
