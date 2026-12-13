use std::collections::HashMap;
use std::sync::Mutex;

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use rand::rngs::OsRng;
use rand::RngCore;
use zeroize::Zeroizing;

use crate::config::ProviderConfig;
use crate::crypto::{DataEncryptionKey, LockedBytes};
use crate::error::{BastionError, Result};
use crate::provider::{
    decode_dek_envelope, encode_dek_envelope, InteractionEvent, InteractionObserver, KeyDescriptor,
    KeyProvider, ProviderId, ProviderStatus, RecipientStanza, PROVIDER_MOCK_MEMORY,
};

/// In-memory deterministic software provider intended exclusively for unit/integration testing
/// of multi-recipient headers, recovery fallback, and ephemeral session lifecycles.
pub struct SoftwareMockProvider {
    keys: Mutex<HashMap<String, LockedBytes<32>>>,
}

impl SoftwareMockProvider {
    pub fn new() -> Self {
        Self {
            keys: Mutex::new(HashMap::new()),
        }
    }

    pub fn add_key(&self, key_id: impl Into<String>) -> String {
        let id = key_id.into();
        let secret = LockedBytes::<32>::random();
        self.keys.lock().unwrap().insert(id.clone(), secret);
        id
    }

    pub fn remove_key(&self, key_id: &str) {
        self.keys.lock().unwrap().remove(key_id);
    }
}

impl Default for SoftwareMockProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl KeyProvider for SoftwareMockProvider {
    fn id(&self) -> ProviderId {
        ProviderId::new(PROVIDER_MOCK_MEMORY)
    }

    fn discover_keys(&self) -> Result<Vec<KeyDescriptor>> {
        let guard = self.keys.lock().unwrap();
        Ok(guard
            .keys()
            .map(|id| KeyDescriptor {
                provider: self.id(),
                key_id: id.clone(),
                label: format!("Mock Test Key ({id})"),
                hardware_backed: true,
                device_serial: Some("MOCK-0001".into()),
                public_material: None,
            })
            .collect())
    }

    fn check_status(&self, config: &ProviderConfig) -> Result<ProviderStatus> {
        let guard = self.keys.lock().unwrap();
        if guard.contains_key(&config.key_id) {
            Ok(ProviderStatus::Ready {
                token_label: "Mock Memory Token".into(),
                serial: Some("MOCK-0001".into()),
                touch_required: false,
            })
        } else {
            Ok(ProviderStatus::Unavailable {
                reason: format!("mock key '{}' not registered", config.key_id),
            })
        }
    }

    fn wrap_dek(
        &self,
        config: &ProviderConfig,
        dek: &DataEncryptionKey,
        aad_context: &[u8],
        observer: &dyn InteractionObserver,
    ) -> Result<RecipientStanza> {
        let guard = self.keys.lock().unwrap();
        let kek = guard.get(&config.key_id).ok_or_else(|| BastionError::Provider {
            provider: PROVIDER_MOCK_MEMORY.into(),
            message: format!("unknown mock key '{}'", config.key_id),
        })?;

        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(kek.as_bytes()));
        let mut nonce_bytes = [0u8; 12];
        OsRng.fill_bytes(&mut nonce_bytes);

        let envelope = encode_dek_envelope(dek, aad_context);
        let ct = cipher
            .encrypt(Nonce::from_slice(&nonce_bytes), envelope.as_slice())
            .map_err(|e| BastionError::Crypto(format!("mock wrap failed: {e}")))?;

        let mut wrapped = Vec::with_capacity(12 + ct.len());
        wrapped.extend_from_slice(&nonce_bytes);
        wrapped.extend_from_slice(&ct);
        observer.on_event(InteractionEvent::Completed);

        Ok(RecipientStanza {
            provider: self.id(),
            key_id: config.key_id.clone(),
            params: serde_json::json!({ "scheme": "mock-aes-256-gcm" }),
            wrapped_dek: wrapped,
        })
    }

    fn unwrap_dek(
        &self,
        config: &ProviderConfig,
        stanza: &RecipientStanza,
        aad_context: &[u8],
        observer: &dyn InteractionObserver,
    ) -> Result<DataEncryptionKey> {
        let guard = self.keys.lock().unwrap();
        let kek = guard.get(&stanza.key_id).ok_or_else(|| BastionError::Provider {
            provider: PROVIDER_MOCK_MEMORY.into(),
            message: format!("unknown mock key '{}'", stanza.key_id),
        })?;
        if stanza.wrapped_dek.len() < 12 + 16 {
            return Err(BastionError::Integrity("truncated mock stanza".into()));
        }
        if config.require_touch_prompt {
            observer.on_event(InteractionEvent::AwaitingTouch {
                provider: self.id(),
                key_id: stanza.key_id.clone(),
                serial: Some("MOCK-0001".into()),
            });
        }
        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(kek.as_bytes()));
        let pt = Zeroizing::new(
            cipher
                .decrypt(
                    Nonce::from_slice(&stanza.wrapped_dek[..12]),
                    &stanza.wrapped_dek[12..],
                )
                .map_err(|_| BastionError::Integrity("mock DEK unwrap failed".into()))?,
        );
        observer.on_event(InteractionEvent::Completed);
        decode_dek_envelope(&pt, aad_context)
    }
}
