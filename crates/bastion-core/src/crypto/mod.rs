pub mod memory;
pub mod stream_aead;

pub use memory::{fsync_full, secure_wipe_file, DataEncryptionKey, LockedBytes};
pub use stream_aead::{
    decrypt_chunks, derive_payload_key, encrypt_chunks, reencrypt_chunks, DEFAULT_CHUNK_SIZE,
    HKDF_SALT_SIZE, NONCE_PREFIX_SIZE, TAG_SIZE,
};
