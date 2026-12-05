use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Seek, SeekFrom, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::io::AsRawFd;
use std::path::Path;

use rand::rngs::OsRng;
use rand::RngCore;
use zeroize::Zeroize;

use crate::error::{BastionError, Result};

/// Heap-allocated fixed-size secret buffer pinned in physical RAM via `mlock(2)`
/// (and marked with `MADV_ZERO_WIRED_PAGES` on macOS) and unconditionally zeroized on `Drop`.
pub struct LockedBytes<const N: usize> {
    data: Box<[u8; N]>,
    mlocked: bool,
}

impl<const N: usize> LockedBytes<N> {
    /// Allocate a zero-initialized locked buffer.
    pub fn zeroed() -> Self {
        let data = Box::new([0u8; N]);
        let mlocked = lock_memory(data.as_ptr(), N);
        Self { data, mlocked }
    }

    /// Construct a locked buffer from an existing array, immediately zeroizing the source array.
    pub fn from_array(mut src: [u8; N]) -> Self {
        let mut locked = Self::zeroed();
        locked.data.copy_from_slice(&src);
        src.zeroize();
        locked
    }

    /// Construct a locked buffer from a byte slice of exact length `N`.
    pub fn from_slice(src: &[u8]) -> Result<Self> {
        if src.len() != N {
            return Err(BastionError::Crypto(format!(
                "expected {N} secret bytes, got {}",
                src.len()
            )));
        }
        let mut locked = Self::zeroed();
        locked.data.copy_from_slice(src);
        Ok(locked)
    }

    /// Fill a new locked buffer with cryptographically secure random bytes.
    pub fn random() -> Self {
        let mut locked = Self::zeroed();
        OsRng.fill_bytes(locked.data.as_mut_slice());
        locked
    }

    pub fn as_bytes(&self) -> &[u8; N] {
        &self.data
    }

    pub fn as_mut_bytes(&mut self) -> &mut [u8; N] {
        &mut self.data
    }

    /// Returns whether `mlock(2)` succeeded on this buffer.
    pub fn is_mlocked(&self) -> bool {
        self.mlocked
    }
}

impl<const N: usize> Drop for LockedBytes<N> {
    fn drop(&mut self) {
        self.data.zeroize();
        if self.mlocked {
            unlock_memory(self.data.as_ptr(), N);
        }
    }
}

impl<const N: usize> fmt::Debug for LockedBytes<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[REDACTED LockedBytes<{N}>]")
    }
}

/// Ephemeral 256-bit per-file Data Encryption Key (DEK).
pub struct DataEncryptionKey(LockedBytes<32>);

impl DataEncryptionKey {
    pub fn generate() -> Self {
        Self(LockedBytes::random())
    }

    pub fn from_slice(bytes: &[u8]) -> Result<Self> {
        Ok(Self(LockedBytes::from_slice(bytes)?))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        self.0.as_bytes()
    }

    pub fn is_mlocked(&self) -> bool {
        self.0.is_mlocked()
    }
}

impl fmt::Debug for DataEncryptionKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[REDACTED DataEncryptionKey]")
    }
}

fn lock_memory(ptr: *const u8, len: usize) -> bool {
    if len == 0 {
        return false;
    }
    // SAFETY: `ptr` points to a valid heap allocation of `len` bytes owned by `Box<[u8; N]>`.
    let rc = unsafe { libc::mlock(ptr as *const libc::c_void, len) };
    if rc != 0 {
        return false;
    }

    #[cfg(target_os = "macos")]
    {
        // SAFETY: `sysconf(_SC_PAGESIZE)` returns the OS page size. We align the range
        // down to the page boundary to request XNU to zero wired pages on unmap.
        let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        if page_size > 0 {
            let ps = page_size as usize;
            let addr = ptr as usize;
            let aligned_addr = addr & !(ps - 1);
            let end = addr.saturating_add(len);
            let aligned_len = ((end - aligned_addr) + ps - 1) & !(ps - 1);
            unsafe {
                let _ = libc::madvise(
                    aligned_addr as *mut libc::c_void,
                    aligned_len,
                    libc::MADV_ZERO_WIRED_PAGES,
                );
            }
        }
    }

    true
}

fn unlock_memory(ptr: *const u8, len: usize) {
    if len == 0 {
        return;
    }
    // SAFETY: `ptr` was previously locked with `mlock(ptr, len)`.
    unsafe {
        let _ = libc::munlock(ptr as *const libc::c_void, len);
    }
}

/// Flush file data to storage, using macOS `F_FULLFSYNC` where available.
pub fn fsync_full(file: &File) -> io::Result<()> {
    #[cfg(target_os = "macos")]
    {
        // SAFETY: `as_raw_fd()` returns a valid open file descriptor.
        let rc = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_FULLFSYNC) };
        if rc == 0 {
            return Ok(());
        }
    }
    file.sync_all()
}

/// Overwrite the entire length of `path` with zero bytes, flush, and unlink it.
pub fn secure_wipe_file(path: &Path) -> Result<()> {
    if !path.exists() {
        return Ok(());
    }

    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() {
        fs::remove_file(path)?;
        return Ok(());
    }

    // Ensure owner write permission is enabled before wiping read-only files.
    let mode = metadata.permissions().mode();
    if mode & 0o200 == 0 {
        let mut perms = metadata.permissions();
        perms.set_mode(mode | 0o200);
        let _ = fs::set_permissions(path, perms);
    }

    let file_len = metadata.len();
    if file_len > 0 {
        let mut file = OpenOptions::new().write(true).open(path)?;
        file.seek(SeekFrom::Start(0))?;

        let zero_chunk = [0u8; 65_536];
        let mut remaining = file_len;
        while remaining > 0 {
            let to_write = (remaining as usize).min(zero_chunk.len());
            file.write_all(&zero_chunk[..to_write])?;
            remaining -= to_write as u64;
        }
        file.flush()?;
        let _ = fsync_full(&file);
    }

    fs::remove_file(path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locked_bytes_debug_is_redacted() {
        let secret = LockedBytes::from_array([0xAA; 32]);
        let debug_str = format!("{secret:?}");
        assert!(!debug_str.contains("aa"));
        assert!(!debug_str.contains("170"));
        assert!(debug_str.contains("REDACTED"));
    }

    #[test]
    fn dek_generation_produces_unique_keys() {
        let k1 = DataEncryptionKey::generate();
        let k2 = DataEncryptionKey::generate();
        assert_ne!(k1.as_bytes(), k2.as_bytes());
    }

    #[test]
    fn secure_wipe_removes_readonly_file() {
        let dir = tempfile::tempdir().unwrap();
        let file_path = dir.path().join("secret.txt");
        fs::write(&file_path, b"sensitive plaintext data").unwrap();
        let mut perms = fs::metadata(&file_path).unwrap().permissions();
        perms.set_mode(0o400);
        fs::set_permissions(&file_path, perms).unwrap();

        secure_wipe_file(&file_path).unwrap();
        assert!(!file_path.exists());
    }
}
