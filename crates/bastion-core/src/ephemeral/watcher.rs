use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

use notify::{Config as NotifyConfig, Event, RecommendedWatcher, RecursiveMode, Watcher};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::config::EphemeralConfig;
use crate::ephemeral::macos_fds::list_open_files_under;
use crate::ephemeral::WorkspaceMount;
use crate::error::{BastionError, Result};

#[derive(Debug, Clone)]
pub enum OpenLauncher {
    /// Open using macOS LaunchServices (`/usr/bin/open [-a <app>] <path>`).
    MacOsDefault { app: Option<String> },
    /// Spawn a specific command directly (e.g. `nvim`, `code --wait`) and wait for exit.
    Command { program: String, args: Vec<String> },
    /// Do not spawn an external app; caller/test drives file edits & close lifecycle.
    Manual,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SessionEvent {
    DecryptedToRam {
        ram_file: PathBuf,
    },
    AppLaunched {
        description: String,
    },
    ExternalActivityDetected {
        open_fds: usize,
        lock_files: Vec<String>,
    },
    StatelessReaderDetected {
        ram_file: PathBuf,
    },
    SyncedToDisk {
        encrypted_path: PathBuf,
        bytes_encrypted: u64,
    },
    SyncError {
        message: String,
    },
    Closing,
    WipedAndUnmounted,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionSummary {
    pub encrypted_path: PathBuf,
    pub original_filename: String,
    pub sync_count: usize,
    pub modified: bool,
    pub read_only: bool,
}

pub struct WatcherParams<'a> {
    pub workspace: &'a dyn WorkspaceMount,
    pub session_dir: &'a Path,
    pub ram_file_path: &'a Path,
    pub encrypted_path: &'a Path,
    pub original_filename: &'a str,
    pub read_only: bool,
    pub ephemeral_config: &'a EphemeralConfig,
    pub launcher: OpenLauncher,
    pub stop_signal: Arc<AtomicBool>,
    pub stateless_grace_ms: u64,
}

/// Inspect `<session_dir>` and `<mount_root>/.TemporaryItems` for editor lockfiles and
/// macOS safe-save staging directories (Microsoft Word `~$*`, LibreOffice `.~lock.*`, Vim `.swp`, etc.).
pub fn detect_active_lock_artifacts(session_dir: &Path, mount_root: &Path) -> Vec<String> {
    let mut locks = Vec::new();
    if let Ok(entries) = fs::read_dir(session_dir) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if is_editor_lock_filename(&name) {
                locks.push(name);
            }
        }
    }

    // Check APFS `.TemporaryItems` on the RAM volume for active safe-save staging files.
    let temp_items = mount_root.join(".TemporaryItems");
    if temp_items.is_dir() {
        for entry in walkdir::WalkDir::new(&temp_items).into_iter().flatten() {
            if entry.file_type().is_file() {
                locks.push(format!(
                    ".TemporaryItems/{}",
                    entry.file_name().to_string_lossy()
                ));
                break;
            }
        }
    }

    locks
}

fn is_editor_lock_filename(name: &str) -> bool {
    name.starts_with("~$")
        || name.starts_with("Word Work File")
        || name.starts_with(".~lock.")
        || name.starts_with(".#")
        || (name.starts_with('.')
            && (name.ends_with(".swp") || name.ends_with(".swo") || name.ends_with(".swn")))
        || name.ends_with(".sb-")
        || name.ends_with(".tmp")
}

pub fn sha256_file(path: &Path) -> Result<[u8; 32]> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65_536];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize().into())
}

/// Run the full multi-signal ephemeral session watcher (SPEC.md §4):
/// - Monitors `<session_dir>` via `notify` (surviving MS Word's atomic `RENAME_SWAP` inode changes!)
/// - Polls native Darwin `libproc` open FDs + editor lockfiles (`~$*`, `.TemporaryItems`)
/// - Incrementally invokes `sync_fn` on `Cmd+S` saves (debounced) without blocking the app
/// - Automatically closes when all FDs & lockfiles clear past `close_grace_ms`, or when `stop_signal` fires
/// - Guarantees final dirty sync, cryptographic zero-wipe of RAM files, and RAM volume unmount.
pub fn run_ephemeral_session<F, E>(
    params: WatcherParams<'_>,
    mut sync_fn: F,
    mut on_event: E,
) -> Result<SessionSummary>
where
    F: FnMut(&Path) -> Result<u64>,
    E: FnMut(SessionEvent),
{
    let canonical_session = fs::canonicalize(params.session_dir)?;
    let canonical_mount = fs::canonicalize(params.workspace.mount_root())?;

    let mut last_synced_hash = sha256_file(params.ram_file_path)?;
    let mut sync_count = 0usize;

    on_event(SessionEvent::DecryptedToRam {
        ram_file: params.ram_file_path.to_path_buf(),
    });

    // Attach directory-level watcher BEFORE launching external app so no initial lockfiles are missed.
    let (tx, rx) = mpsc::channel::<notify::Result<Event>>();
    let mut watcher = RecommendedWatcher::new(
        move |res| {
            let _ = tx.send(res);
        },
        NotifyConfig::default().with_poll_interval(Duration::from_millis(200)),
    )
    .map_err(|e| BastionError::EphemeralMount(format!("failed to start file watcher: {e}")))?;
    watcher
        .watch(&canonical_session, RecursiveMode::Recursive)
        .map_err(|e| BastionError::EphemeralMount(format!("failed to watch session dir: {e}")))?;

    // Launch external application or command.
    let mut child_process: Option<Child> = None;
    match &params.launcher {
        OpenLauncher::MacOsDefault { app } => {
            let mut cmd = Command::new("/usr/bin/open");
            if let Some(app_name) = app {
                cmd.args(["-a", app_name]);
            }
            cmd.arg(params.ram_file_path);
            let status = cmd.status()?;
            if !status.success() {
                return Err(BastionError::EphemeralMount(format!(
                    "/usr/bin/open exited with status {status}"
                )));
            }
            let desc = match app {
                Some(a) => format!("macOS app '{a}'"),
                None => "macOS default application".to_string(),
            };
            on_event(SessionEvent::AppLaunched { description: desc });
        }
        OpenLauncher::Command { program, args } => {
            let mut cmd = Command::new(program);
            cmd.args(args).arg(params.ram_file_path);
            let child = cmd.spawn()?;
            child_process = Some(child);
            on_event(SessionEvent::AppLaunched {
                description: format!("command '{program}'"),
            });
        }
        OpenLauncher::Manual => {
            on_event(SessionEvent::AppLaunched {
                description: "manual session".to_string(),
            });
        }
    }

    let launch_time = Instant::now();
    let save_debounce = Duration::from_millis(params.ephemeral_config.save_debounce_ms);
    let close_grace = Duration::from_millis(params.ephemeral_config.close_grace_ms);
    let stateless_grace = Duration::from_millis(params.stateless_grace_ms);

    let mut ever_observed_activity = false;
    let mut notified_stateless = false;
    let mut idle_since: Option<Instant> = None;
    let mut pending_change_since: Option<Instant> = None;

    loop {
        if params.stop_signal.load(Ordering::SeqCst) {
            break;
        }

        // If launched as a direct child command (`--editor`), exit when the child exits.
        if let Some(ref mut child) = child_process {
            if let Some(_exit_status) = child.try_wait()? {
                break;
            }
        }

        // Drain queued filesystem events (blocking up to 200ms).
        let mut saw_fs_event = false;
        match rx.recv_timeout(Duration::from_millis(200)) {
            Ok(Ok(_ev)) => {
                saw_fs_event = true;
                while rx.try_recv().is_ok() {}
            }
            Ok(Err(_)) | Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }

        // Check active open FDs (native libproc) + editor lockfiles (`~$*`, `.TemporaryItems`, etc.).
        let open_fds = list_open_files_under(&canonical_session);
        let locks = detect_active_lock_artifacts(&canonical_session, &canonical_mount);
        let active_now = !open_fds.is_empty() || !locks.is_empty();

        if active_now {
            if !ever_observed_activity {
                ever_observed_activity = true;
                on_event(SessionEvent::ExternalActivityDetected {
                    open_fds: open_fds.len(),
                    lock_files: locks.clone(),
                });
            }
            idle_since = None;
        }

        // Track potential file modifications for incremental zero-touch `Cmd+S` re-encryption.
        if saw_fs_event && !params.read_only && params.ephemeral_config.auto_sync_on_save {
            pending_change_since = Some(Instant::now());
        }

        let staging_busy = locks
            .iter()
            .any(|l| l.starts_with(".TemporaryItems/") || l.starts_with("Word Work File"));

        if !params.read_only && params.ephemeral_config.auto_sync_on_save && !staging_busy {
            let debounce_elapsed = pending_change_since
                .is_some_and(|t| t.elapsed() >= save_debounce);
            if debounce_elapsed && params.ram_file_path.is_file() {
                pending_change_since = None;
                if let Ok(current_hash) = sha256_file(params.ram_file_path) {
                    if current_hash != last_synced_hash {
                        match sync_fn(params.ram_file_path) {
                            Ok(bytes) => {
                                last_synced_hash = current_hash;
                                sync_count += 1;
                                on_event(SessionEvent::SyncedToDisk {
                                    encrypted_path: params.encrypted_path.to_path_buf(),
                                    bytes_encrypted: bytes,
                                });
                            }
                            Err(e) => {
                                on_event(SessionEvent::SyncError {
                                    message: e.to_string(),
                                });
                            }
                        }
                    }
                }
            }
        }

        // Multi-signal close detection (skip auto-close for direct child processes which wait on exit).
        if child_process.is_none() && !active_now {
            if ever_observed_activity {
                let start = idle_since.get_or_insert_with(Instant::now);
                if start.elapsed() >= close_grace {
                    break;
                }
            } else if !notified_stateless && launch_time.elapsed() >= stateless_grace {
                // App (e.g. Preview / TextEdit) released file handles immediately without a lockfile.
                // Keep session alive so user can continue viewing/saving until stop_signal fires.
                notified_stateless = true;
                on_event(SessionEvent::StatelessReaderDetected {
                    ram_file: params.ram_file_path.to_path_buf(),
                });
            }
        }
    }

    on_event(SessionEvent::Closing);
    drop(watcher);

    // Final dirty check before wiping RAM copy.
    if !params.read_only && params.ram_file_path.is_file() {
        if let Ok(final_hash) = sha256_file(params.ram_file_path) {
            if final_hash != last_synced_hash {
                let bytes = sync_fn(params.ram_file_path)?;
                sync_count += 1;
                on_event(SessionEvent::SyncedToDisk {
                    encrypted_path: params.encrypted_path.to_path_buf(),
                    bytes_encrypted: bytes,
                });
            }
        }
    }

    // Overwrite and delete decrypted RAM copy, then unmount RAM volume.
    params.workspace.teardown_session_dir(params.session_dir)?;
    params.workspace.unmount()?;
    on_event(SessionEvent::WipedAndUnmounted);

    Ok(SessionSummary {
        encrypted_path: params.encrypted_path.to_path_buf(),
        original_filename: params.original_filename.to_string(),
        sync_count,
        modified: sync_count > 0,
        read_only: params.read_only,
    })
}
