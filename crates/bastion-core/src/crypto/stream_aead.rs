use std::io::{Read, Write};

use aes_gcm::aead::{AeadInPlace, KeyInit};
use aes_gcm::{Aes256Gcm, Key, Nonce, Tag};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::crypto::memory::{DataEncryptionKey, LockedBytes};
use crate::error::{BastionError, Result};

pub const DEFAULT_CHUNK_SIZE: usize = 65_536;
pub const TAG_SIZE: usize = 16;
pub const NONCE_PREFIX_SIZE: usize = 7;
pub const HKDF_SALT_SIZE: usize = 32;
const PAYLOAD_KEY_INFO: &[u8] = b"bastion-fs/v1/payload-key";
const AAD_DOMAIN: &[u8; 8] = b"BASTION\x01";

/// Derive the symmetric 256-bit payload encryption key from the per-file DEK and HKDF salt.
pub fn derive_payload_key(
    dek: &DataEncryptionKey,
    hkdf_salt: &[u8; HKDF_SALT_SIZE],
) -> Result<LockedBytes<32>> {
    let hk = Hkdf::<Sha256>::new(Some(hkdf_salt), dek.as_bytes());
    let mut okm = LockedBytes::<32>::zeroed();
    hk.expand(PAYLOAD_KEY_INFO, okm.as_mut_bytes())
        .map_err(|e| BastionError::Crypto(format!("HKDF-SHA256 expansion failed: {e}")))?;
    Ok(okm)
}

fn build_chunk_nonce(nonce_prefix: &[u8; NONCE_PREFIX_SIZE], seq: u32, is_last: bool) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[0..7].copy_from_slice(nonce_prefix);
    nonce[7..11].copy_from_slice(&seq.to_be_bytes());
    nonce[11] = if is_last { 0x01 } else { 0x00 };
    nonce
}

fn build_chunk_aad(header_hash: &[u8; 32], is_last: bool) -> [u8; 41] {
    let mut aad = [0u8; 41];
    aad[0..8].copy_from_slice(AAD_DOMAIN);
    aad[8..40].copy_from_slice(header_hash);
    aad[40] = if is_last { 0x01 } else { 0x00 };
    aad
}

fn read_chunk_full<R: Read>(reader: &mut R, buf: &mut [u8]) -> Result<usize> {
    let mut filled = 0usize;
    while filled < buf.len() {
        match reader.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(BastionError::Io(e)),
        }
    }
    Ok(filled)
}

/// Stream-encrypt plaintext from `reader` into `writer` using STREAM-AES-256-GCM.
/// Returns total plaintext bytes processed.
pub fn encrypt_chunks<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    payload_key: &LockedBytes<32>,
    nonce_prefix: &[u8; NONCE_PREFIX_SIZE],
    header_hash: &[u8; 32],
    chunk_size: usize,
) -> Result<u64> {
    if chunk_size == 0 {
        return Err(BastionError::Crypto("chunk_size must be > 0".into()));
    }

    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(payload_key.as_bytes()));
    let mut cur_buf = Zeroizing::new(vec![0u8; chunk_size]);
    let mut next_buf = Zeroizing::new(vec![0u8; chunk_size]);

    let mut cur_len = read_chunk_full(reader, &mut cur_buf)?;
    let mut total_plaintext = 0u64;
    let mut seq: u32 = 0;

    // Empty file still writes one authenticated empty final chunk (16-byte tag).
    if cur_len == 0 {
        let nonce_bytes = build_chunk_nonce(nonce_prefix, 0, true);
        let aad = build_chunk_aad(header_hash, true);
        let mut empty = Vec::new();
        let tag = cipher
            .encrypt_in_place_detached(Nonce::from_slice(&nonce_bytes), &aad, &mut empty)
            .map_err(|e| BastionError::Crypto(format!("AEAD empty-chunk encryption failed: {e}")))?;
        writer.write_all(tag.as_slice())?;
        return Ok(0);
    }

    loop {
        let next_len = read_chunk_full(reader, &mut next_buf)?;
        let is_last = next_len == 0;

        let nonce_bytes = build_chunk_nonce(nonce_prefix, seq, is_last);
        let aad = build_chunk_aad(header_hash, is_last);

        let tag = cipher
            .encrypt_in_place_detached(
                Nonce::from_slice(&nonce_bytes),
                &aad,
                &mut cur_buf[..cur_len],
            )
            .map_err(|e| {
                BastionError::Crypto(format!("AEAD encryption failed at chunk {seq}: {e}"))
            })?;

        writer.write_all(&cur_buf[..cur_len])?;
        writer.write_all(tag.as_slice())?;
        total_plaintext = total_plaintext
            .checked_add(cur_len as u64)
            .ok_or_else(|| BastionError::Crypto("plaintext size overflow".into()))?;

        if is_last {
            break;
        }

        seq = seq
            .checked_add(1)
            .ok_or_else(|| BastionError::Crypto("stream exceeded maximum chunk counter".into()))?;
        std::mem::swap(&mut cur_buf, &mut next_buf);
        cur_len = next_len;
    }

    Ok(total_plaintext)
}

/// Stream-decrypt ciphertext from `reader` into `writer` using STREAM-AES-256-GCM.
/// Verifies every chunk's authentication tag and rejects truncation, extension, reordering,
/// or header tampering. Returns total plaintext bytes written.
pub fn decrypt_chunks<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    payload_key: &LockedBytes<32>,
    nonce_prefix: &[u8; NONCE_PREFIX_SIZE],
    header_hash: &[u8; 32],
    chunk_size: usize,
) -> Result<u64> {
    if chunk_size == 0 {
        return Err(BastionError::Crypto("chunk_size must be > 0".into()));
    }

    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(payload_key.as_bytes()));
    let ct_chunk_cap = chunk_size
        .checked_add(TAG_SIZE)
        .ok_or_else(|| BastionError::Crypto("chunk_size overflow".into()))?;

    let mut cur_buf = Zeroizing::new(vec![0u8; ct_chunk_cap]);
    let mut next_buf = Zeroizing::new(vec![0u8; ct_chunk_cap]);

    let mut cur_len = read_chunk_full(reader, &mut cur_buf)?;
    if cur_len < TAG_SIZE {
        return Err(BastionError::Integrity(
            "ciphertext truncated before first authentication tag".into(),
        ));
    }

    let mut total_plaintext = 0u64;
    let mut seq: u32 = 0;

    loop {
        let next_len = read_chunk_full(reader, &mut next_buf)?;
        let is_last = next_len == 0;

        if cur_len < TAG_SIZE {
            return Err(BastionError::Integrity(format!(
                "ciphertext chunk {seq} shorter than authentication tag"
            )));
        }

        // Non-final chunks must be full-sized (`chunk_size + TAG_SIZE`).
        if !is_last && cur_len != ct_chunk_cap {
            return Err(BastionError::Integrity(format!(
                "unexpected short non-final chunk {seq} ({cur_len} bytes)"
            )));
        }

        let pt_len = cur_len - TAG_SIZE;
        let nonce_bytes = build_chunk_nonce(nonce_prefix, seq, is_last);
        let aad = build_chunk_aad(header_hash, is_last);

        let tag = *Tag::from_slice(&cur_buf[pt_len..cur_len]);
        cipher
            .decrypt_in_place_detached(
                Nonce::from_slice(&nonce_bytes),
                &aad,
                &mut cur_buf[..pt_len],
                &tag,
            )
            .map_err(|_| {
                BastionError::Integrity(format!(
                    "AEAD authentication failed at chunk {seq} (corrupted ciphertext, tampered header, or wrong key)"
                ))
            })?;

        if pt_len > 0 {
            writer.write_all(&cur_buf[..pt_len])?;
            total_plaintext = total_plaintext
                .checked_add(pt_len as u64)
                .ok_or_else(|| BastionError::Crypto("decrypted size overflow".into()))?;
        }

        if is_last {
            break;
        }

        seq = seq
            .checked_add(1)
            .ok_or_else(|| BastionError::Integrity("chunk counter overflow".into()))?;
        std::mem::swap(&mut cur_buf, &mut next_buf);
        cur_len = next_len;
    }

    Ok(total_plaintext)
}

/// Stream-re-encrypt ciphertext directly from `reader` into `writer` in 64 KiB `Zeroizing` RAM
/// buffers without writing plaintext to disk. Preserves exact chunk framing while rotating the
/// payload key, nonce prefix, and header hash AAD binding.
#[allow(clippy::too_many_arguments)]
pub fn reencrypt_chunks<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    old_payload_key: &LockedBytes<32>,
    old_nonce_prefix: &[u8; NONCE_PREFIX_SIZE],
    old_header_hash: &[u8; 32],
    new_payload_key: &LockedBytes<32>,
    new_nonce_prefix: &[u8; NONCE_PREFIX_SIZE],
    new_header_hash: &[u8; 32],
    chunk_size: usize,
) -> Result<u64> {
    if chunk_size == 0 {
        return Err(BastionError::Crypto("chunk_size must be > 0".into()));
    }

    let old_cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(old_payload_key.as_bytes()));
    let new_cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(new_payload_key.as_bytes()));
    let ct_chunk_cap = chunk_size
        .checked_add(TAG_SIZE)
        .ok_or_else(|| BastionError::Crypto("chunk_size overflow".into()))?;

    let mut cur_buf = Zeroizing::new(vec![0u8; ct_chunk_cap]);
    let mut next_buf = Zeroizing::new(vec![0u8; ct_chunk_cap]);

    let mut cur_len = read_chunk_full(reader, &mut cur_buf)?;
    if cur_len < TAG_SIZE {
        return Err(BastionError::Integrity(
            "ciphertext truncated before first authentication tag".into(),
        ));
    }

    let mut total_plaintext = 0u64;
    let mut seq: u32 = 0;

    loop {
        let next_len = read_chunk_full(reader, &mut next_buf)?;
        let is_last = next_len == 0;

        if cur_len < TAG_SIZE {
            return Err(BastionError::Integrity(format!(
                "ciphertext chunk {seq} shorter than authentication tag"
            )));
        }
        if !is_last && cur_len != ct_chunk_cap {
            return Err(BastionError::Integrity(format!(
                "unexpected short non-final chunk {seq} ({cur_len} bytes)"
            )));
        }

        let pt_len = cur_len - TAG_SIZE;
        let old_nonce = build_chunk_nonce(old_nonce_prefix, seq, is_last);
        let old_aad = build_chunk_aad(old_header_hash, is_last);
        let old_tag = *Tag::from_slice(&cur_buf[pt_len..cur_len]);

        old_cipher
            .decrypt_in_place_detached(
                Nonce::from_slice(&old_nonce),
                &old_aad,
                &mut cur_buf[..pt_len],
                &old_tag,
            )
            .map_err(|_| {
                BastionError::Integrity(format!(
                    "AEAD authentication failed at chunk {seq} during re-key"
                ))
            })?;

        let new_nonce = build_chunk_nonce(new_nonce_prefix, seq, is_last);
        let new_aad = build_chunk_aad(new_header_hash, is_last);
        let new_tag = new_cipher
            .encrypt_in_place_detached(
                Nonce::from_slice(&new_nonce),
                &new_aad,
                &mut cur_buf[..pt_len],
            )
            .map_err(|e| {
                BastionError::Crypto(format!("AEAD re-encryption failed at chunk {seq}: {e}"))
            })?;

        if pt_len > 0 {
            writer.write_all(&cur_buf[..pt_len])?;
            total_plaintext = total_plaintext
                .checked_add(pt_len as u64)
                .ok_or_else(|| BastionError::Crypto("re-encrypted size overflow".into()))?;
        }
        writer.write_all(new_tag.as_slice())?;

        if is_last {
            break;
        }

        seq = seq
            .checked_add(1)
            .ok_or_else(|| BastionError::Integrity("chunk counter overflow".into()))?;
        std::mem::swap(&mut cur_buf, &mut next_buf);
        cur_len = next_len;
    }

    Ok(total_plaintext)
}
