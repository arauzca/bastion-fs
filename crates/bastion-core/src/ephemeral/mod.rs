pub mod macos_fds;
pub mod watcher;

use std::ffi::CString;
use std::fs;
use std::io::Cursor;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use walkdir::WalkDir;

use crate::crypto::secure_wipe_file;
use crate::error::{BastionError, Result};

/// Abstraction over volatile ephemeral storage for decrypted files.
///
/// Production macOS uses `ApfsRamDiskWorkspace` (`hdiutil` + APFS `nobrowse` private mount).
/// Sandboxed tests use `IsolatedDirWorkspace` so watcher & MS Word lifecycles can be tested
/// without requiring Mach IPC to `diskarbitrationd`.
pub trait WorkspaceMount: Send + Sync {
    /// Canonical root directory of the mounted workspace.
    fn mount_root(&self) -> &Path;

    /// Allocate an isolated per-file session subdirectory (`0700`) inside the workspace.
    fn create_session_dir(&self) -> Result<PathBuf>;

    /// Securely zero-overwrite and delete all files inside `session_dir`, then remove it.
    fn teardown_session_dir(&self, session_dir: &Path) -> Result<()>;

    /// Unmount and destroy the backing workspace when no active sessions remain.
    fn unmount(&self) -> Result<()>;
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MountRecord {
    pub volume_id: Uuid,
    pub raw_disk: String,
    pub container_disk: String,
    pub volume_disk: String,
    pub mount_point: PathBuf,
    pub owner_pid: u32,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CleanupReport {
    pub volume_id: Uuid,
    pub raw_disk: String,
    pub mount_point: PathBuf,
    pub detached: bool,
    pub skipped_active_pid: Option<u32>,
}

fn bastion_runtime_root() -> Result<PathBuf> {
    let base = dirs::home_dir()
        .ok_or_else(|| BastionError::EphemeralMount("cannot determine home directory".into()))?
        .join(".bastion")
        .join("run");
    fs::create_dir_all(&base)?;
    set_mode(&base, 0o700)?;
    Ok(base)
}

fn set_mode(path: &Path, mode: u32) -> Result<()> {
    let mut perms = fs::metadata(path)?.permissions();
    perms.set_mode(mode);
    fs::set_permissions(path, perms)?;
    Ok(())
}

/// Securely zero-overwrite and delete all regular files in a directory tree, then remove the tree.
pub fn secure_wipe_directory(dir: &Path) -> Result<()> {
    if !dir.exists() {
        return Ok(());
    }
    let mut files = Vec::new();
    for entry in WalkDir::new(dir).contents_first(true).into_iter().flatten() {
        let path = entry.path();
        if entry.file_type().is_file() || entry.file_type().is_symlink() {
            files.push(path.to_path_buf());
        }
    }
    for file in files {
        let _ = secure_wipe_file(&file);
    }
    let _ = fs::remove_dir_all(dir);
    Ok(())
}

/// Production macOS ephemeral workspace backed by an unprivileged APFS RAM disk (`hdiutil` + `diskutil`).
///
/// Isolation guarantees:
/// - Mounted at `~/.bastion/run/mnt/<uuid>` (`0700`) with `nobrowse,noatime,nodev,nosuid` (hidden from Finder).
/// - Contains `.metadata_never_index` (blocks Spotlight `mds`), `.fseventsd/no_log` (blocks FSEvents),
///   and Time Machine exclusion xattr (`com.apple.metadata:com_apple_backup_excludeItem`).
/// - Native APFS supports Microsoft Word `.TemporaryItems` & `RENAME_SWAP` entirely in volatile RAM,
///   preventing macOS Foundation from falling back to `/var/folders` on the internal SSD.
pub struct ApfsRamDiskWorkspace {
    record: MountRecord,
    record_path: PathBuf,
    canonical_mount_root: PathBuf,
    unmounted: Mutex<bool>,
}

impl ApfsRamDiskWorkspace {
    /// Mount a new APFS RAM disk sized for `plaintext_size_bytes` with `min_mib` floor (at least 64 MiB).
    pub fn mount(plaintext_size_bytes: u64, min_mib: u64) -> Result<Self> {
        let run_root = bastion_runtime_root()?;
        let mnt_base = run_root.join("mnt");
        let meta_base = run_root.join("mounts");
        fs::create_dir_all(&mnt_base)?;
        fs::create_dir_all(&meta_base)?;
        set_mode(&mnt_base, 0o700)?;
        set_mode(&meta_base, 0o700)?;

        let volume_id = Uuid::new_v4();
        let short_id = &volume_id.simple().to_string()[..8];
        let mount_dir = mnt_base.join(format!("vol-{short_id}"));
        fs::create_dir_all(&mount_dir)?;
        set_mode(&mount_dir, 0o700)?;

        // Size RAM disk: at least 64 MiB (APFS minimum container comfort floor) or 3x file size + 32 MiB
        // to accommodate Microsoft Word's `.TemporaryItems` atomic-save staging copies in RAM.
        let required_mib = (plaintext_size_bytes.saturating_mul(3) / (1024 * 1024)).saturating_add(32);
        let size_mib = min_mib.max(64).max(required_mib);
        let sectors = size_mib.saturating_mul(2048); // 512-byte sectors

        // 1. Attach raw RAM block device (`-nomount` so Finder never sees it).
        let hdi_out = Command::new("/usr/bin/hdiutil")
            .args(["attach", "-nomount", &format!("ram://{sectors}")])
            .stdin(Stdio::null())
            .output()?;
        if !hdi_out.status.success() {
            let _ = fs::remove_dir_all(&mount_dir);
            return Err(BastionError::EphemeralMount(format!(
                "hdiutil attach ram://{sectors} failed: {}",
                String::from_utf8_lossy(&hdi_out.stderr).trim()
            )));
        }
        let raw_disk = String::from_utf8_lossy(&hdi_out.stdout)
            .split_whitespace()
            .next()
            .unwrap_or("")
            .trim()
            .to_string();
        if !raw_disk.starts_with("/dev/disk") {
            let _ = fs::remove_dir_all(&mount_dir);
            return Err(BastionError::EphemeralMount(format!(
                "unexpected hdiutil output: '{}'",
                String::from_utf8_lossy(&hdi_out.stdout).trim()
            )));
        }

        let setup_res = Self::format_and_mount_apfs(&raw_disk, short_id, &mount_dir);
        let (container_disk, volume_disk) = match setup_res {
            Ok(pair) => pair,
            Err(err) => {
                let _ = Command::new("/usr/bin/hdiutil")
                    .args(["detach", "-force", &raw_disk])
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
                let _ = fs::remove_dir_all(&mount_dir);
                return Err(err);
            }
        };

        // Harden mounted RAM volume BEFORE any plaintext is written.
        Self::harden_mount_point(&mount_dir)?;
        let canonical_mount_root = fs::canonicalize(&mount_dir)?;

        let record = MountRecord {
            volume_id,
            raw_disk,
            container_disk,
            volume_disk,
            mount_point: canonical_mount_root.clone(),
            owner_pid: std::process::id(),
            created_at: Utc::now(),
        };
        let record_path = meta_base.join(format!("{volume_id}.json"));
        let json = serde_json::to_string_pretty(&record)
            .map_err(|e| BastionError::EphemeralMount(e.to_string()))?;
        fs::write(&record_path, json)?;
        let _ = set_mode(&record_path, 0o600);

        Ok(Self {
            record,
            record_path,
            canonical_mount_root,
            unmounted: Mutex::new(false),
        })
    }

    fn format_and_mount_apfs(
        raw_disk: &str,
        short_id: &str,
        mount_dir: &Path,
    ) -> Result<(String, String)> {
        let raw_dev_name = raw_disk.trim_start_matches("/dev/");

        // Try creating an APFS container directly on the RAM disk. If macOS requires a GPT slice
        // first, partition with an unformatted Apple_APFS slice (never auto-mounted to /Volumes!).
        let create_out = Command::new("/usr/sbin/diskutil")
            .args(["apfs", "createContainer", raw_disk])
            .stdin(Stdio::null())
            .output()?;

        let physical_store_prefix = if create_out.status.success() {
            raw_dev_name.to_string()
        } else {
            let part_out = Command::new("/usr/sbin/diskutil")
                .args([
                    "partitionDisk",
                    raw_disk,
                    "1",
                    "GPT",
                    "Apple_APFS",
                    "%noformat%",
                    "100%",
                ])
                .stdin(Stdio::null())
                .output()?;
            if !part_out.status.success() {
                return Err(BastionError::EphemeralMount(format!(
                    "failed to prepare APFS store on {raw_disk}: {} | {}",
                    String::from_utf8_lossy(&create_out.stderr).trim(),
                    String::from_utf8_lossy(&part_out.stderr).trim()
                )));
            }
            let slice = find_apfs_slice_for_disk(raw_disk)?;
            let create2 = Command::new("/usr/sbin/diskutil")
                .args(["apfs", "createContainer", &slice])
                .stdin(Stdio::null())
                .output()?;
            if !create2.status.success() {
                return Err(BastionError::EphemeralMount(format!(
                    "diskutil apfs createContainer {slice} failed: {}",
                    String::from_utf8_lossy(&create2.stderr).trim()
                )));
            }
            slice.trim_start_matches("/dev/").to_string()
        };

        // Locale-independent lookup of synthesized APFS container via `diskutil apfs list -plist`.
        let container_disk = find_apfs_container_for_store(&physical_store_prefix)?;

        let vol_name = format!("bastion-{short_id}");
        let add_out = Command::new("/usr/sbin/diskutil")
            .args(["apfs", "addVolume", &container_disk, "APFS", &vol_name, "-nomount"])
            .stdin(Stdio::null())
            .output()?;
        if !add_out.status.success() {
            return Err(BastionError::EphemeralMount(format!(
                "diskutil apfs addVolume failed: {}",
                String::from_utf8_lossy(&add_out.stderr).trim()
            )));
        }

        let volume_disk = find_apfs_volume_in_container(&container_disk, &vol_name)?;

        let mount_out = Command::new("/usr/sbin/diskutil")
            .args([
                "mount",
                "nobrowse",
                "-mountOptions",
                "nobrowse,noatime,nodev,nosuid",
                "-mountPoint",
                &mount_dir.to_string_lossy(),
                &volume_disk,
            ])
            .stdin(Stdio::null())
            .output()?;
        if !mount_out.status.success() {
            return Err(BastionError::EphemeralMount(format!(
                "diskutil mount {volume_disk} at {} failed: {}",
                mount_dir.display(),
                String::from_utf8_lossy(&mount_out.stderr).trim()
            )));
        }

        Ok((container_disk, volume_disk))
    }

    fn harden_mount_point(mount_dir: &Path) -> Result<()> {
        let _ = set_mode(mount_dir, 0o700);

        // Block Spotlight indexing (`mds` / `mdworker`).
        fs::write(mount_dir.join(".metadata_never_index"), b"")?;

        // Block macOS FSEvents logging.
        let fsevents_dir = mount_dir.join(".fseventsd");
        fs::create_dir_all(&fsevents_dir)?;
        fs::write(fsevents_dir.join("no_log"), b"")?;

        // Exclude from Time Machine via Darwin xattr.
        #[cfg(target_os = "macos")]
        {
            if let (Ok(c_path), Ok(c_name)) = (
                CString::new(mount_dir.to_string_lossy().as_bytes()),
                CString::new("com.apple.metadata:com_apple_backup_excludeItem"),
            ) {
                let val = b"com.apple.backupd";
                // SAFETY: Valid NUL-terminated path and xattr name with valid byte slice.
                unsafe {
                    let _ = libc::setxattr(
                        c_path.as_ptr(),
                        c_name.as_ptr(),
                        val.as_ptr() as *const libc::c_void,
                        val.len(),
                        0,
                        0,
                    );
                }
            }
        }

        Ok(())
    }

    pub fn record(&self) -> &MountRecord {
        &self.record
    }

    /// Inspect `~/.bastion/run/mounts/*.json` and securely wipe + detach orphaned RAM disks.
    pub fn cleanup_orphaned_mounts(force: bool) -> Result<Vec<CleanupReport>> {
        let run_root = bastion_runtime_root()?;
        let meta_base = run_root.join("mounts");
        if !meta_base.exists() {
            return Ok(Vec::new());
        }

        let mut reports = Vec::new();
        for entry in fs::read_dir(&meta_base)? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            let raw = match fs::read_to_string(&path) {
                Ok(s) => s,
                Err(_) => continue,
            };
            let rec: MountRecord = match serde_json::from_str(&raw) {
                Ok(r) => r,
                Err(_) => {
                    let _ = fs::remove_file(&path);
                    continue;
                }
            };

            let owner_alive = is_pid_alive(rec.owner_pid);
            if owner_alive && !force {
                reports.push(CleanupReport {
                    volume_id: rec.volume_id,
                    raw_disk: rec.raw_disk,
                    mount_point: rec.mount_point,
                    detached: false,
                    skipped_active_pid: Some(rec.owner_pid),
                });
                continue;
            }

            let _ = detach_record(&rec);
            let _ = fs::remove_file(&path);
            reports.push(CleanupReport {
                volume_id: rec.volume_id,
                raw_disk: rec.raw_disk,
                mount_point: rec.mount_point,
                detached: true,
                skipped_active_pid: None,
            });
        }

        Ok(reports)
    }
}

fn is_pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    // SAFETY: `kill(pid, 0)` checks process existence without delivering a signal.
    let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
    if rc == 0 {
        return true;
    }
    let err = std::io::Error::last_os_error();
    err.raw_os_error() == Some(libc::EPERM)
}

fn detach_record(rec: &MountRecord) -> Result<()> {
    // Wipe any user session directories inside the mount point before detaching.
    if rec.mount_point.exists() {
        if let Ok(entries) = fs::read_dir(&rec.mount_point) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if name.starts_with("s-") || name == ".TemporaryItems" {
                    let _ = secure_wipe_directory(&entry.path());
                }
            }
        }
    }

    let _ = Command::new("/usr/sbin/diskutil")
        .args(["unmountDisk", "force", &rec.container_disk])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();

    let detach = Command::new("/usr/bin/hdiutil")
        .args(["detach", "-force", &rec.raw_disk])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()?;

    let _ = fs::remove_dir_all(&rec.mount_point);

    if !detach.status.success() {
        let stderr = String::from_utf8_lossy(&detach.stderr);
        // Ignore "No such file or directory" if already detached.
        if !stderr.contains("No such file") && !stderr.contains("not attached") {
            return Err(BastionError::EphemeralMount(format!(
                "hdiutil detach -force {} failed: {}",
                rec.raw_disk,
                stderr.trim()
            )));
        }
    }
    Ok(())
}

fn find_apfs_slice_for_disk(raw_disk: &str) -> Result<String> {
    let out = Command::new("/usr/sbin/diskutil")
        .args(["list", "-plist", raw_disk])
        .stdin(Stdio::null())
        .output()?;
    if !out.status.success() {
        return Err(BastionError::EphemeralMount(format!(
            "diskutil list -plist {raw_disk} failed"
        )));
    }
    let val = plist::Value::from_reader_xml(Cursor::new(&out.stdout))
        .map_err(|e| BastionError::EphemeralMount(format!("plist parse failed: {e}")))?;
    if let Some(disks) = val.as_dictionary().and_then(|d| d.get("AllDisksAndPartitions")).and_then(|v| v.as_array()) {
        for disk in disks {
            if let Some(parts) = disk.as_dictionary().and_then(|d| d.get("Partitions")).and_then(|v| v.as_array()) {
                for p in parts {
                    let dict = match p.as_dictionary() {
                        Some(d) => d,
                        None => continue,
                    };
                    let content = dict.get("Content").and_then(|v| v.as_string()).unwrap_or("");
                    if content == "Apple_APFS" {
                        if let Some(id) = dict.get("DeviceIdentifier").and_then(|v| v.as_string()) {
                            return Ok(format!("/dev/{id}"));
                        }
                    }
                }
            }
        }
    }
    Err(BastionError::EphemeralMount(format!(
        "could not locate Apple_APFS partition slice on {raw_disk}"
    )))
}

fn find_apfs_container_for_store(store_dev_id: &str) -> Result<String> {
    let out = Command::new("/usr/sbin/diskutil")
        .args(["apfs", "list", "-plist"])
        .stdin(Stdio::null())
        .output()?;
    if !out.status.success() {
        return Err(BastionError::EphemeralMount(format!(
            "diskutil apfs list -plist failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    let val = plist::Value::from_reader_xml(Cursor::new(&out.stdout))
        .map_err(|e| BastionError::EphemeralMount(format!("APFS plist parse failed: {e}")))?;

    let containers = val
        .as_dictionary()
        .and_then(|d| d.get("Containers"))
        .and_then(|v| v.as_array())
        .ok_or_else(|| BastionError::EphemeralMount("no APFS Containers in plist".into()))?;

    for container in containers {
        let dict = match container.as_dictionary() {
            Some(d) => d,
            None => continue,
        };
        let stores = dict
            .get("PhysicalStores")
            .and_then(|v| v.as_array())
            .into_iter()
            .flatten();
        for store in stores {
            let dev_id = store
                .as_dictionary()
                .and_then(|d| d.get("DeviceIdentifier"))
                .and_then(|v| v.as_string())
                .unwrap_or("");
            if dev_id == store_dev_id || dev_id.starts_with(&format!("{store_dev_id}s")) {
                if let Some(cref) = dict.get("ContainerReference").and_then(|v| v.as_string()) {
                    return Ok(cref.to_string());
                }
            }
        }
    }

    Err(BastionError::EphemeralMount(format!(
        "could not locate synthesized APFS container for physical store '{store_dev_id}'"
    )))
}

fn find_apfs_volume_in_container(container_disk: &str, expected_name: &str) -> Result<String> {
    let out = Command::new("/usr/sbin/diskutil")
        .args(["apfs", "list", "-plist", container_disk])
        .stdin(Stdio::null())
        .output()?;
    if !out.status.success() {
        return Err(BastionError::EphemeralMount(format!(
            "diskutil apfs list -plist {container_disk} failed"
        )));
    }
    let val = plist::Value::from_reader_xml(Cursor::new(&out.stdout))
        .map_err(|e| BastionError::EphemeralMount(format!("APFS volume plist parse failed: {e}")))?;

    let containers = val
        .as_dictionary()
        .and_then(|d| d.get("Containers"))
        .and_then(|v| v.as_array())
        .ok_or_else(|| BastionError::EphemeralMount("missing Containers array".into()))?;

    for container in containers {
        let volumes = container
            .as_dictionary()
            .and_then(|d| d.get("Volumes"))
            .and_then(|v| v.as_array())
            .into_iter()
            .flatten();
        for vol in volumes {
            let dict = match vol.as_dictionary() {
                Some(d) => d,
                None => continue,
            };
            let name = dict.get("Name").and_then(|v| v.as_string()).unwrap_or("");
            if name == expected_name {
                if let Some(dev) = dict.get("DeviceIdentifier").and_then(|v| v.as_string()) {
                    return Ok(dev.to_string());
                }
            }
        }
    }

    Err(BastionError::EphemeralMount(format!(
        "could not locate APFS volume '{expected_name}' in container '{container_disk}'"
    )))
}

impl WorkspaceMount for ApfsRamDiskWorkspace {
    fn mount_root(&self) -> &Path {
        &self.canonical_mount_root
    }

    fn create_session_dir(&self) -> Result<PathBuf> {
        let session_dir = self
            .canonical_mount_root
            .join(format!("s-{}", Uuid::new_v4().simple()));
        fs::create_dir_all(&session_dir)?;
        set_mode(&session_dir, 0o700)?;
        Ok(session_dir)
    }

    fn teardown_session_dir(&self, session_dir: &Path) -> Result<()> {
        secure_wipe_directory(session_dir)
    }

    fn unmount(&self) -> Result<()> {
        let mut guard = self.unmounted.lock().unwrap();
        if *guard {
            return Ok(());
        }
        *guard = true;
        let res = detach_record(&self.record);
        let _ = fs::remove_file(&self.record_path);
        res
    }
}

impl Drop for ApfsRamDiskWorkspace {
    fn drop(&mut self) {
        let _ = self.unmount();
    }
}

/// Isolated `0700` temporary-directory workspace backend for sandboxed tests where macOS
/// `DiskArbitration` is unavailable.
pub struct IsolatedDirWorkspace {
    _tempdir: tempfile::TempDir,
    canonical_root: PathBuf,
}

impl IsolatedDirWorkspace {
    pub fn new() -> Result<Self> {
        let tempdir = tempfile::tempdir()?;
        set_mode(tempdir.path(), 0o700)?;
        let canonical_root = fs::canonicalize(tempdir.path())?;
        Ok(Self {
            _tempdir: tempdir,
            canonical_root,
        })
    }
}

impl WorkspaceMount for IsolatedDirWorkspace {
    fn mount_root(&self) -> &Path {
        &self.canonical_root
    }

    fn create_session_dir(&self) -> Result<PathBuf> {
        let session_dir = self
            .canonical_root
            .join(format!("s-{}", Uuid::new_v4().simple()));
        fs::create_dir_all(&session_dir)?;
        set_mode(&session_dir, 0o700)?;
        Ok(session_dir)
    }

    fn teardown_session_dir(&self, session_dir: &Path) -> Result<()> {
        secure_wipe_directory(session_dir)
    }

    fn unmount(&self) -> Result<()> {
        // Wipe any remaining session subdirectories before TempDir drops.
        if let Ok(entries) = fs::read_dir(&self.canonical_root) {
            for entry in entries.flatten() {
                let _ = secure_wipe_directory(&entry.path());
            }
        }
        Ok(())
    }
}
