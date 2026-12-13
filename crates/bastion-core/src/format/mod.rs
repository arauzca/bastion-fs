use std::fs::File;
use std::io::{BufReader, Read, Write};
use std::path::Path;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::crypto::{
    decrypt_chunks, derive_payload_key, encrypt_chunks, reencrypt_chunks, DataEncryptionKey,
    DEFAULT_CHUNK_SIZE, HKDF_SALT_SIZE, NONCE_PREFIX_SIZE,
};
use crate::error::{BastionError, Result};
use crate::provider::RecipientStanza;

pub const MAGIC: &[u8; 8] = b"BASTION\x01";
pub const FORMAT_VERSION: u32 = 1;
pub const CIPHER_ID: &str = "aes-256-gcm-stream-64k";
pub const MAX_HEADER_LEN: usize = 1_048_576; // 1 MiB safety cap

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeaderV1 {
    pub format_version: u32,
    pub vault_id: Uuid,
    pub original_filename: String,
    pub cipher: String,
    pub chunk_size: u32,
    pub hkdf_salt_b64: String,
    pub nonce_prefix_b64: String,
    pub recipients: Vec<RecipientStanza>,
}

impl HeaderV1 {
    pub fn new(
        vault_id: Uuid,
        original_filename: String,
        recipients: Vec<RecipientStanza>,
    ) -> (Self, [u8; HKDF_SALT_SIZE], [u8; NONCE_PREFIX_SIZE]) {
        let mut hkdf_salt = [0u8; HKDF_SALT_SIZE];
        let mut nonce_prefix = [0u8; NONCE_PREFIX_SIZE];
        OsRng.fill_bytes(&mut hkdf_salt);
        OsRng.fill_bytes(&mut nonce_prefix);

        let header = Self {
            format_version: FORMAT_VERSION,
            vault_id,
            original_filename,
            cipher: CIPHER_ID.to_string(),
            chunk_size: DEFAULT_CHUNK_SIZE as u32,
            hkdf_salt_b64: B64.encode(hkdf_salt),
            nonce_prefix_b64: B64.encode(nonce_prefix),
            recipients,
        };
        (header, hkdf_salt, nonce_prefix)
    }

    pub fn decode_crypto_params(&self) -> Result<([u8; HKDF_SALT_SIZE], [u8; NONCE_PREFIX_SIZE])> {
        if self.format_version != FORMAT_VERSION {
            return Err(BastionError::InvalidFormat(format!(
                "unsupported container format_version: {}",
                self.format_version
            )));
        }
        if self.cipher != CIPHER_ID {
            return Err(BastionError::InvalidFormat(format!(
                "unsupported cipher suite: {}",
                self.cipher
            )));
        }
        if self.chunk_size == 0 || self.chunk_size > 16 * 1024 * 1024 {
            return Err(BastionError::InvalidFormat(format!(
                "invalid chunk_size: {}",
                self.chunk_size
            )));
        }

        let salt_vec = B64
            .decode(&self.hkdf_salt_b64)
            .map_err(|e| BastionError::InvalidFormat(format!("invalid hkdf_salt_b64: {e}")))?;
        let nonce_vec = B64
            .decode(&self.nonce_prefix_b64)
            .map_err(|e| BastionError::InvalidFormat(format!("invalid nonce_prefix_b64: {e}")))?;

        let salt: [u8; HKDF_SALT_SIZE] = salt_vec.try_into().map_err(|_| {
            BastionError::InvalidFormat(format!("hkdf_salt must be {HKDF_SALT_SIZE} bytes"))
        })?;
        let nonce: [u8; NONCE_PREFIX_SIZE] = nonce_vec.try_into().map_err(|_| {
            BastionError::InvalidFormat(format!("nonce_prefix must be {NONCE_PREFIX_SIZE} bytes"))
        })?;

        Ok((salt, nonce))
    }
}

/// Canonical AAD context bound to the wrapped DEK inside every `RecipientStanza`.
pub fn dek_aad_context(vault_id: &Uuid) -> Vec<u8> {
    format!("bastion-fs/v1/dek-bind:{vault_id}").into_bytes()
}

/// Authoritatively detect whether `path` begins with the 8-byte `BASTION\x01` magic header.
pub fn is_bastion_file(path: &Path) -> Result<bool> {
    let mut file = File::open(path)?;
    let mut magic = [0u8; 8];
    match file.read_exact(&mut magic) {
        Ok(()) => Ok(&magic == MAGIC),
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => Ok(false),
        Err(e) => Err(BastionError::Io(e)),
    }
}

/// Read and parse a `BASTION\x01` container header from a stream, returning `(HeaderV1, sha256(raw_header))`.
pub fn read_header<R: Read>(reader: &mut R) -> Result<(HeaderV1, [u8; 32])> {
    let mut magic = [0u8; 8];
    reader.read_exact(&mut magic).map_err(|e| {
        if e.kind() == std::io::ErrorKind::UnexpectedEof {
            BastionError::InvalidFormat("file too short to contain BASTION magic header".into())
        } else {
            BastionError::Io(e)
        }
    })?;
    if &magic != MAGIC {
        return Err(BastionError::InvalidFormat(
            "file does not start with BASTION\\x01 magic bytes".into(),
        ));
    }

    let mut len_bytes = [0u8; 4];
    reader.read_exact(&mut len_bytes)?;
    let header_len = u32::from_be_bytes(len_bytes) as usize;
    if header_len == 0 || header_len > MAX_HEADER_LEN {
        return Err(BastionError::InvalidFormat(format!(
            "header length {header_len} out of bounds (1..={MAX_HEADER_LEN})"
        )));
    }

    let mut raw_header = vec![0u8; header_len];
    reader.read_exact(&mut raw_header)?;

    let header_hash: [u8; 32] = Sha256::digest(&raw_header).into();
    let header: HeaderV1 = serde_json::from_slice(&raw_header)
        .map_err(|e| BastionError::InvalidFormat(format!("malformed JSON header: {e}")))?;
    header.decode_crypto_params()?;

    Ok((header, header_hash))
}

/// Inspect a file on disk: returns `Ok(None)` if it is not a `BASTION\x01` file,
/// `Ok(Some(header))` if it has a valid header, or `Err` if magic matches but header is corrupted.
pub fn inspect_file_header(path: &Path) -> Result<Option<HeaderV1>> {
    if !is_bastion_file(path)? {
        return Ok(None);
    }
    let file = File::open(path)?;
    let mut reader = BufReader::new(file);
    let (header, _) = read_header(&mut reader)?;
    Ok(Some(header))
}

/// Write a complete `BASTION\x01` encrypted container from `plaintext_reader` to `ciphertext_writer`.
pub fn write_encrypted_container<R: Read, W: Write>(
    plaintext_reader: &mut R,
    ciphertext_writer: &mut W,
    header: &HeaderV1,
    dek: &DataEncryptionKey,
) -> Result<u64> {
    let (hkdf_salt, nonce_prefix) = header.decode_crypto_params()?;
    let raw_header = serde_json::to_vec(header)
        .map_err(|e| BastionError::InvalidFormat(format!("header serialization failed: {e}")))?;
    if raw_header.len() > MAX_HEADER_LEN {
        return Err(BastionError::InvalidFormat(format!(
            "serialized header exceeds maximum length ({} > {MAX_HEADER_LEN})",
            raw_header.len()
        )));
    }

    let header_hash: [u8; 32] = Sha256::digest(&raw_header).into();
    let payload_key = derive_payload_key(dek, &hkdf_salt)?;

    ciphertext_writer.write_all(MAGIC)?;
    ciphertext_writer.write_all(&(raw_header.len() as u32).to_be_bytes())?;
    ciphertext_writer.write_all(&raw_header)?;

    let total = encrypt_chunks(
        plaintext_reader,
        ciphertext_writer,
        &payload_key,
        &nonce_prefix,
        &header_hash,
        header.chunk_size as usize,
    )?;
    ciphertext_writer.flush()?;
    Ok(total)
}

/// Decrypt the payload portion of a `BASTION\x01` container after its header has already been read
/// and its DEK unwrapped.
pub fn decrypt_container_payload<R: Read, W: Write>(
    ciphertext_reader: &mut R,
    plaintext_writer: &mut W,
    header: &HeaderV1,
    header_hash: &[u8; 32],
    dek: &DataEncryptionKey,
) -> Result<u64> {
    let (hkdf_salt, nonce_prefix) = header.decode_crypto_params()?;
    let payload_key = derive_payload_key(dek, &hkdf_salt)?;
    let total = decrypt_chunks(
        ciphertext_reader,
        plaintext_writer,
        &payload_key,
        &nonce_prefix,
        header_hash,
        header.chunk_size as usize,
    )?;
    plaintext_writer.flush()?;
    Ok(total)
}

/// Stream-re-encrypt a `BASTION\x01` container after `old_header` has already been read and
/// `old_dek` unwrapped, writing `new_header` and freshly authenticated chunks to `ciphertext_writer`
/// with zero plaintext written to disk.
#[allow(clippy::too_many_arguments)]
pub fn reencrypt_container_streaming<R: Read, W: Write>(
    old_ciphertext_reader: &mut R,
    new_ciphertext_writer: &mut W,
    old_header: &HeaderV1,
    old_header_hash: &[u8; 32],
    old_dek: &DataEncryptionKey,
    new_header: &HeaderV1,
    new_dek: &DataEncryptionKey,
) -> Result<u64> {
    if old_header.chunk_size != new_header.chunk_size {
        return Err(BastionError::InvalidFormat(format!(
            "re-encryption requires matching chunk_size (old={} vs new={})",
            old_header.chunk_size, new_header.chunk_size
        )));
    }
    let (old_salt, old_nonce_prefix) = old_header.decode_crypto_params()?;
    let (new_salt, new_nonce_prefix) = new_header.decode_crypto_params()?;

    let raw_new_header = serde_json::to_vec(new_header)
        .map_err(|e| BastionError::InvalidFormat(format!("header serialization failed: {e}")))?;
    if raw_new_header.len() > MAX_HEADER_LEN {
        return Err(BastionError::InvalidFormat(format!(
            "serialized header exceeds maximum length ({} > {MAX_HEADER_LEN})",
            raw_new_header.len()
        )));
    }
    let new_header_hash: [u8; 32] = Sha256::digest(&raw_new_header).into();

    let old_payload_key = derive_payload_key(old_dek, &old_salt)?;
    let new_payload_key = derive_payload_key(new_dek, &new_salt)?;

    new_ciphertext_writer.write_all(MAGIC)?;
    new_ciphertext_writer.write_all(&(raw_new_header.len() as u32).to_be_bytes())?;
    new_ciphertext_writer.write_all(&raw_new_header)?;

    let total = reencrypt_chunks(
        old_ciphertext_reader,
        new_ciphertext_writer,
        &old_payload_key,
        &old_nonce_prefix,
        old_header_hash,
        &new_payload_key,
        &new_nonce_prefix,
        &new_header_hash,
        old_header.chunk_size as usize,
    )?;
    new_ciphertext_writer.flush()?;
    Ok(total)
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;
    use crate::provider::ProviderId;

    fn sample_header(vault_id: Uuid) -> HeaderV1 {
        let stanza = RecipientStanza {
            provider: ProviderId::new("mock-memory"),
            key_id: "TEST-KEY".into(),
            params: serde_json::json!({}),
            wrapped_dek: vec![1, 2, 3, 4],
        };
        let (header, _, _) = HeaderV1::new(vault_id, "contract.docx".into(), vec![stanza]);
        header
    }

    #[test]
    fn roundtrip_empty_single_exact_and_multi_chunk() {
        let sizes = [0usize, 1, 17, 65_535, 65_536, 65_537, 200_000];
        let vault_id = Uuid::new_v4();

        for size in sizes {
            let plaintext: Vec<u8> = (0..size).map(|i| ((i * 31) & 0xFF) as u8).collect();
            let dek = DataEncryptionKey::generate();
            let header = sample_header(vault_id);

            let mut ciphertext = Vec::new();
            let written = write_encrypted_container(
                &mut Cursor::new(&plaintext),
                &mut ciphertext,
                &header,
                &dek,
            )
            .unwrap();
            assert_eq!(written, size as u64);

            let mut ct_cursor = Cursor::new(&ciphertext);
            let (parsed_header, header_hash) = read_header(&mut ct_cursor).unwrap();
            assert_eq!(parsed_header.vault_id, vault_id);
            assert_eq!(parsed_header.original_filename, "contract.docx");

            let mut recovered = Vec::new();
            let decrypted = decrypt_container_payload(
                &mut ct_cursor,
                &mut recovered,
                &parsed_header,
                &header_hash,
                &dek,
            )
            .unwrap();
            assert_eq!(decrypted, size as u64);
            assert_eq!(recovered, plaintext);

            // Verify zero-plaintext streaming re-encryption with a fresh DEK and header.
            let new_dek = DataEncryptionKey::generate();
            let mut new_header = sample_header(vault_id);
            new_header.chunk_size = parsed_header.chunk_size;

            let mut ct_cursor2 = Cursor::new(&ciphertext);
            let (parsed_header2, header_hash2) = read_header(&mut ct_cursor2).unwrap();
            let mut reencrypted = Vec::new();
            let reencrypted_bytes = reencrypt_container_streaming(
                &mut ct_cursor2,
                &mut reencrypted,
                &parsed_header2,
                &header_hash2,
                &dek,
                &new_header,
                &new_dek,
            )
            .unwrap();
            assert_eq!(reencrypted_bytes, size as u64);

            let mut re_cursor = Cursor::new(&reencrypted);
            let (re_header, re_hash) = read_header(&mut re_cursor).unwrap();
            let mut recovered_after_rekey = Vec::new();
            let decrypted_after_rekey = decrypt_container_payload(
                &mut re_cursor,
                &mut recovered_after_rekey,
                &re_header,
                &re_hash,
                &new_dek,
            )
            .unwrap();
            assert_eq!(decrypted_after_rekey, size as u64);
            assert_eq!(recovered_after_rekey, plaintext);
        }
    }

    #[test]
    fn rejects_header_tampering() {
        let vault_id = Uuid::new_v4();
        let dek = DataEncryptionKey::generate();
        let header = sample_header(vault_id);

        let mut ciphertext = Vec::new();
        write_encrypted_container(
            &mut Cursor::new(b"secret content"),
            &mut ciphertext,
            &header,
            &dek,
        )
        .unwrap();

        // Replace "contract.docx" with "tampered.docx" (same length!) inside JSON header.
        let needle = b"contract.docx";
        let pos = ciphertext
            .windows(needle.len())
            .position(|w| w == needle)
            .unwrap();
        ciphertext[pos..pos + needle.len()].copy_from_slice(b"tampered.docx");

        let mut ct_cursor = Cursor::new(&ciphertext);
        let (parsed_header, header_hash) = read_header(&mut ct_cursor).unwrap();
        assert_eq!(parsed_header.original_filename, "tampered.docx");

        let mut out = Vec::new();
        let err = decrypt_container_payload(
            &mut ct_cursor,
            &mut out,
            &parsed_header,
            &header_hash,
            &dek,
        )
        .unwrap_err();
        assert!(matches!(err, BastionError::Integrity(_)));
    }

    #[test]
    fn rejects_chunk_truncation_and_reordering() {
        let vault_id = Uuid::new_v4();
        let dek = DataEncryptionKey::generate();
        let header = sample_header(vault_id);
        let plaintext = vec![0x42u8; 150_000]; // 3 chunks

        let mut ciphertext = Vec::new();
        write_encrypted_container(
            &mut Cursor::new(&plaintext),
            &mut ciphertext,
            &header,
            &dek,
        )
        .unwrap();

        // 1. Truncate final chunk completely (chunk 0 + chunk 1 remain, but chunk 1 had is_last = 0).
        let header_len = u32::from_be_bytes(ciphertext[8..12].try_into().unwrap()) as usize;
        let payload_offset = 12 + header_len;
        let full_ct_chunk = DEFAULT_CHUNK_SIZE + 16;
        let truncated = ciphertext[..payload_offset + 2 * full_ct_chunk].to_vec();

        let mut cur = Cursor::new(&truncated);
        let (h, hh) = read_header(&mut cur).unwrap();
        let mut out = Vec::new();
        let err = decrypt_container_payload(&mut cur, &mut out, &h, &hh, &dek).unwrap_err();
        assert!(matches!(err, BastionError::Integrity(_)));

        // 2. Swap chunk 0 and chunk 1.
        let mut reordered = ciphertext.clone();
        let (c0_start, c1_start) = (payload_offset, payload_offset + full_ct_chunk);
        let c0 = reordered[c0_start..c1_start].to_vec();
        let c1 = reordered[c1_start..c1_start + full_ct_chunk].to_vec();
        reordered[c0_start..c1_start].copy_from_slice(&c1);
        reordered[c1_start..c1_start + full_ct_chunk].copy_from_slice(&c0);

        let mut cur = Cursor::new(&reordered);
        let (h, hh) = read_header(&mut cur).unwrap();
        let mut out = Vec::new();
        let err = decrypt_container_payload(&mut cur, &mut out, &h, &hh, &dek).unwrap_err();
        assert!(matches!(err, BastionError::Integrity(_)));
    }
}
