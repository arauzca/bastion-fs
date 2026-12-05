use std::path::PathBuf;
use thiserror::Error;

pub type Result<T> = std::result::Result<T, BastionError>;

#[derive(Debug, Error)]
pub enum BastionError {
    #[error("configuration error: {0}")]
    Config(String),

    #[error("no bastion vault configuration (.bastion.toml) found for path: {0}")]
    VaultNotFound(PathBuf),

    #[error("cryptographic error: {0}")]
    Crypto(String),

    #[error("integrity verification failed: {0}")]
    Integrity(String),

    #[error("provider '{provider}' error: {message}")]
    Provider { provider: String, message: String },

    #[error("unknown cryptographic provider: '{0}'")]
    UnknownProvider(String),

    #[error("hardware token required: {0}")]
    HardwareTokenRequired(String),

    #[error("vault mismatch: expected vault {expected}, file belongs to vault {found}")]
    VaultMismatch { expected: String, found: String },

    #[error("no matching recipient stanza found in file header for key '{0}'")]
    RecipientNotFound(String),

    #[error("ephemeral RAM workspace error: {0}")]
    EphemeralMount(String),

    #[error("disaster recovery acknowledgment required before initializing vault: {0}")]
    RecoveryNotAcknowledged(String),

    #[error("invalid container format: {0}")]
    InvalidFormat(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
