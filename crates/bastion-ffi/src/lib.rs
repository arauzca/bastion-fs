use std::collections::HashMap;
use std::ffi::{c_char, CStr, CString};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex, OnceLock};
use std::thread;

use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

use bastion_core::config::{BackupRecipientConfig, FilenameMode};
use bastion_core::ephemeral::watcher::{OpenLauncher, SessionEvent};
use bastion_core::ephemeral::ApfsRamDiskWorkspace;
use bastion_core::provider::pinentry::{
    lock_isolated_gui_token_session, prepare_isolated_gui_gnupg_home,
    shutdown_isolated_gui_gnupg_daemons,
};
use bastion_core::provider::yubikey_gpg::YubiKeyOpenPgpProvider;
use bastion_core::provider::{
    InteractionEvent, InteractionObserver, KeyDescriptor, NoopObserver, ProviderId, ProviderStatus,
    PROVIDER_YUBIKEY_OPENPGP,
};
use bastion_core::recovery::{disaster_recovery_checklist, RECOVERY_CONFIRMATION_PHRASE};
use bastion_core::vault::{InitVaultRequest, OpenOptionsConfig, RekeyVaultRequest, VaultEngine};

#[derive(Serialize)]
struct FfiEnvelope<T: Serialize> {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    data: Option<T>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

fn to_c_json<T: Serialize>(result: Result<T, String>) -> *mut c_char {
    let payload = match result {
        Ok(data) => serde_json::to_string(&FfiEnvelope {
            ok: true,
            data: Some(data),
            error: None,
        }),
        Err(err) => serde_json::to_string(&FfiEnvelope::<serde_json::Value> {
            ok: false,
            data: None,
            error: Some(err),
        }),
    }
    .unwrap_or_else(|_| r#"{"ok":false,"error":"JSON serialization failure"}"#.to_string());

    CString::new(payload)
        .unwrap_or_else(|_| CString::new(r#"{"ok":false,"error":"NUL byte in response"}"#).unwrap())
        .into_raw()
}

unsafe fn read_c_str(ptr: *const c_char) -> Result<String, String> {
    if ptr.is_null() {
        return Err("null string pointer passed across FFI".to_string());
    }
    CStr::from_ptr(ptr)
        .to_str()
        .map(|s| s.to_string())
        .map_err(|e| format!("invalid UTF-8 string across FFI: {e}"))
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "phase", rename_all = "snake_case")]
enum SessionPhase {
    MountingRamDisk,
    AwaitingToken {
        provider: String,
        expected_serial: Option<String>,
    },
    AwaitingPin {
        provider: String,
        key_id: String,
    },
    AwaitingInlinePin {
        provider: String,
        key_id: String,
        prompt: String,
    },
    AwaitingTouch {
        provider: String,
        key_id: String,
        serial: Option<String>,
    },
    Active {
        ram_file: String,
        sync_count: usize,
        stateless_reader: bool,
    },
    Closing,
    Completed {
        sync_count: usize,
        modified: bool,
    },
    Failed {
        message: String,
    },
}

#[derive(Debug, Clone, Serialize)]
struct SessionSnapshot {
    session_id: String,
    encrypted_path: String,
    phase: SessionPhase,
}

struct ManagedSession {
    snapshot: Mutex<SessionSnapshot>,
    stop_signal: Arc<AtomicBool>,
    pin_waiter: Mutex<Option<mpsc::SyncSender<Option<Zeroizing<String>>>>>,
    worker_handle: Mutex<Option<thread::JoinHandle<()>>>,
}

fn session_store() -> &'static Mutex<HashMap<String, Arc<ManagedSession>>> {
    static STORE: OnceLock<Mutex<HashMap<String, Arc<ManagedSession>>>> = OnceLock::new();
    STORE.get_or_init(|| Mutex::new(HashMap::new()))
}

struct SessionInteractionObserver {
    session: Arc<ManagedSession>,
}

impl InteractionObserver for SessionInteractionObserver {
    fn on_event(&self, event: InteractionEvent) {
        let mut snap = self.session.snapshot.lock().unwrap();
        match event {
            InteractionEvent::AwaitingTokenInsertion {
                provider,
                expected_serial,
            } => {
                snap.phase = SessionPhase::AwaitingToken {
                    provider: provider.to_string(),
                    expected_serial,
                };
            }
            InteractionEvent::AwaitingPin { provider, key_id } => {
                snap.phase = SessionPhase::AwaitingPin {
                    provider: provider.to_string(),
                    key_id,
                };
            }
            InteractionEvent::AwaitingTouch {
                provider,
                key_id,
                serial,
            } => {
                snap.phase = SessionPhase::AwaitingTouch {
                    provider: provider.to_string(),
                    key_id,
                    serial,
                };
            }
            InteractionEvent::Completed => {}
        }
    }

    fn request_pin(
        &self,
        provider: &ProviderId,
        key_id: &str,
        prompt: &str,
    ) -> Option<Zeroizing<String>> {
        if self.session.stop_signal.load(Ordering::SeqCst) {
            return None;
        }
        let (tx, rx) = mpsc::sync_channel::<Option<Zeroizing<String>>>(1);
        {
            let mut waiter = self.session.pin_waiter.lock().unwrap();
            *waiter = Some(tx);
        }
        {
            let mut snap = self.session.snapshot.lock().unwrap();
            snap.phase = SessionPhase::AwaitingInlinePin {
                provider: provider.to_string(),
                key_id: key_id.to_string(),
                prompt: prompt.to_string(),
            };
        }
        let result = rx.recv().ok().flatten();
        {
            let mut waiter = self.session.pin_waiter.lock().unwrap();
            *waiter = None;
        }
        result
    }

    fn is_cancelled(&self) -> bool {
        self.session.stop_signal.load(Ordering::SeqCst)
    }
}

#[derive(Serialize)]
struct ProviderInventoryItem {
    provider: String,
    keys: Vec<KeyDescriptor>,
    error: Option<String>,
}

#[derive(Deserialize)]
struct FfiInitVaultPayload {
    directory: String,
    name: Option<String>,
    provider_type: Option<String>,
    key_id: String,
    require_hardware_token: Option<bool>,
    card_serial: Option<String>,
    recovery_key_id: Option<String>,
    acknowledged_offline_backup: bool,
    force: Option<bool>,
}

fn default_reencrypt_true() -> bool {
    true
}

#[derive(Deserialize)]
struct FfiRekeyVaultPayload {
    vault_path: String,
    new_primary_key_id: Option<String>,
    new_primary_card_serial: Option<String>,
    #[serde(default)]
    clear_primary_card_serial: bool,
    #[serde(default)]
    update_backup_recipient: bool,
    backup_key_id: Option<String>,
    #[serde(default = "default_reencrypt_true")]
    reencrypt_existing_files: bool,
}

#[derive(Serialize)]
struct FfiRecoveryStep {
    title: String,
    detail: String,
}

#[derive(Serialize)]
struct FfiRecoveryGuide {
    confirmation_phrase: String,
    steps: Vec<FfiRecoveryStep>,
}

/// Free a C string returned by any `bastion_ffi_*` function.
///
/// # Safety
/// `ptr` must have been allocated by a `bastion_ffi_*` function and must not be freed twice.
#[no_mangle]
pub unsafe extern "C" fn bastion_ffi_free_string(ptr: *mut c_char) {
    if !ptr.is_null() {
        drop(CString::from_raw(ptr));
    }
}

#[no_mangle]
pub extern "C" fn bastion_ffi_list_providers() -> *mut c_char {
    let engine = VaultEngine::new_for_gui();
    let mut items = Vec::new();
    for prov in engine.registry().all() {
        match prov.discover_keys() {
            Ok(keys) => items.push(ProviderInventoryItem {
                provider: prov.id().to_string(),
                keys,
                error: None,
            }),
            Err(e) => items.push(ProviderInventoryItem {
                provider: prov.id().to_string(),
                keys: Vec::new(),
                error: Some(e.to_string()),
            }),
        }
    }
    to_c_json(Ok(items))
}

/// Inspect a directory and return JSON-encoded `VaultScanReport`.
///
/// # Safety
/// `path` must be a valid NUL-terminated UTF-8 C string.
#[no_mangle]
pub unsafe extern "C" fn bastion_ffi_inspect_directory(
    path: *const c_char,
    recursive: bool,
    verify_headers: bool,
) -> *mut c_char {
    let res = (|| {
        let dir_str = read_c_str(path)?;
        let engine = VaultEngine::new_for_gui();
        engine
            .scan_directory(
                PathBuf::from(dir_str).as_path(),
                recursive,
                verify_headers,
                false,
                &NoopObserver,
            )
            .map_err(|e| e.to_string())
    })();
    to_c_json(res)
}

/// Initialize a new `.bastion.toml` folder vault from a JSON request payload.
///
/// # Safety
/// `request_json` must be a valid NUL-terminated UTF-8 C string.
#[no_mangle]
pub unsafe extern "C" fn bastion_ffi_init_vault(request_json: *const c_char) -> *mut c_char {
    let res = (|| {
        let raw = read_c_str(request_json)?;
        let req: FfiInitVaultPayload =
            serde_json::from_str(&raw).map_err(|e| format!("invalid init request JSON: {e}"))?;
        let provider_type = req
            .provider_type
            .unwrap_or_else(|| PROVIDER_YUBIKEY_OPENPGP.to_string());
        let backup_recipient = req.recovery_key_id.and_then(|rk| {
            let trimmed = rk.trim().to_string();
            if trimmed.is_empty() {
                None
            } else {
                Some(BackupRecipientConfig {
                    provider_type: provider_type.clone(),
                    key_id: trimmed,
                    public_key_armored: None,
                })
            }
        });

        let engine = VaultEngine::new_for_gui();
        let cfg_path = engine
            .init_vault(InitVaultRequest {
                directory: PathBuf::from(req.directory),
                name: req.name,
                provider_type,
                key_id: req.key_id,
                require_hardware_token: req.require_hardware_token.unwrap_or(true),
                require_touch_prompt: true,
                card_serial: req.card_serial,
                public_key_armored: None,
                filename_mode: FilenameMode::AppendExtension,
                backup_recipient,
                acknowledged_offline_backup: req.acknowledged_offline_backup,
                force: req.force.unwrap_or(false),
            })
            .map_err(|e| e.to_string())?;

        Ok(serde_json::json!({ "config_path": cfg_path }))
    })();
    to_c_json(res)
}

/// Update a vault's Primary and/or Backup recipient keys and optionally stream-re-encrypt
/// all existing `.bastion` files in-place with zero plaintext touching SSD.
///
/// # Safety
/// `request_json` must be a valid NUL-terminated UTF-8 C string.
#[no_mangle]
pub unsafe extern "C" fn bastion_ffi_rekey_vault(request_json: *const c_char) -> *mut c_char {
    let res = (|| {
        let raw = read_c_str(request_json)?;
        let req: FfiRekeyVaultPayload =
            serde_json::from_str(&raw).map_err(|e| format!("invalid rekey request JSON: {e}"))?;

        let vault_path = PathBuf::from(&req.vault_path);
        let discovered = bastion_core::config::discover_vault(&vault_path)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("no .bastion.toml vault found at {}", vault_path.display()))?;
        let provider_type = discovered.config.provider.provider_type.clone();

        let new_primary_card_serial = if req.clear_primary_card_serial {
            Some(None)
        } else {
            req.new_primary_card_serial.map(Some)
        };

        let backup_recipient = if req.update_backup_recipient {
            match req.backup_key_id.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) {
                Some(bk) => Some(Some(BackupRecipientConfig {
                    provider_type,
                    key_id: bk,
                    public_key_armored: None,
                })),
                None => Some(None),
            }
        } else {
            None
        };

        let engine = VaultEngine::new_for_gui();
        engine
            .rekey_vault(
                RekeyVaultRequest {
                    vault_path,
                    new_primary_key_id: req.new_primary_key_id,
                    new_primary_card_serial,
                    backup_recipient,
                    reencrypt_existing_files: req.reencrypt_existing_files,
                },
                &NoopObserver,
            )
            .map_err(|e| e.to_string())
    })();
    to_c_json(res)
}

/// Encrypt a file or folder inside a bastion vault.
///
/// # Safety
/// `path` must be a valid NUL-terminated UTF-8 C string.
#[no_mangle]
pub unsafe extern "C" fn bastion_ffi_encrypt_path(
    path: *const c_char,
    recursive: bool,
    keep_plaintext: bool,
) -> *mut c_char {
    let res = (|| {
        let target = PathBuf::from(read_c_str(path)?);
        let engine = VaultEngine::new_for_gui();
        engine
            .encrypt_paths(&[target], recursive, keep_plaintext, &NoopObserver)
            .map_err(|e| e.to_string())
    })();
    to_c_json(res)
}

/// Start an asynchronous ephemeral open session in a dedicated APFS RAM disk.
/// Returns `{ session_id }` immediately; poll state with `bastion_ffi_poll_session`.
///
/// # Safety
/// `encrypted_path` must be a valid UTF-8 C string. `app_name` may be NULL.
#[no_mangle]
pub unsafe extern "C" fn bastion_ffi_open_session_start(
    encrypted_path: *const c_char,
    app_name: *const c_char,
    read_only: bool,
) -> *mut c_char {
    let res = (|| {
        let enc_path_str = read_c_str(encrypted_path)?;
        let app_opt = if app_name.is_null() {
            None
        } else {
            let s = read_c_str(app_name)?;
            if s.trim().is_empty() {
                None
            } else {
                Some(s)
            }
        };

        let session_id = Uuid::new_v4().to_string();
        let stop_signal = Arc::new(AtomicBool::new(false));
        let managed = Arc::new(ManagedSession {
            snapshot: Mutex::new(SessionSnapshot {
                session_id: session_id.clone(),
                encrypted_path: enc_path_str.clone(),
                phase: SessionPhase::MountingRamDisk,
            }),
            stop_signal: Arc::clone(&stop_signal),
            pin_waiter: Mutex::new(None),
            worker_handle: Mutex::new(None),
        });

        session_store()
            .lock()
            .unwrap()
            .insert(session_id.clone(), Arc::clone(&managed));

        let worker_session = Arc::clone(&managed);
        let handle = thread::spawn(move || {
            let path = PathBuf::from(&enc_path_str);
            let run = (|| -> Result<bastion_core::ephemeral::watcher::SessionSummary, String> {
                let meta = fs::metadata(&path).map_err(|e| e.to_string())?;
                let min_mib = bastion_core::config::discover_vault(&path)
                    .map_err(|e| e.to_string())?
                    .map(|v| v.config.ephemeral.min_ramdisk_mib)
                    .unwrap_or(64);
                let workspace =
                    ApfsRamDiskWorkspace::mount(meta.len(), min_mib).map_err(|e| e.to_string())?;

                let engine = VaultEngine::new_for_gui();
                let observer = SessionInteractionObserver {
                    session: Arc::clone(&worker_session),
                };

                let mut ram_file_str = String::new();
                let mut sync_count = 0usize;
                let mut stateless = false;

                engine
                    .open_file_ephemeral(
                        &path,
                        OpenOptionsConfig {
                            launcher: OpenLauncher::MacOsDefault { app: app_opt },
                            read_only,
                            stop_signal,
                            stateless_grace_ms: 2500,
                        },
                        &workspace,
                        &observer,
                        |ev| {
                            let mut snap = worker_session.snapshot.lock().unwrap();
                            match ev {
                                SessionEvent::DecryptedToRam { ram_file } => {
                                    ram_file_str = ram_file.to_string_lossy().to_string();
                                    snap.phase = SessionPhase::Active {
                                        ram_file: ram_file_str.clone(),
                                        sync_count,
                                        stateless_reader: stateless,
                                    };
                                }
                                SessionEvent::SyncedToDisk { .. } => {
                                    sync_count += 1;
                                    snap.phase = SessionPhase::Active {
                                        ram_file: ram_file_str.clone(),
                                        sync_count,
                                        stateless_reader: stateless,
                                    };
                                }
                                SessionEvent::StatelessReaderDetected { .. } => {
                                    stateless = true;
                                    snap.phase = SessionPhase::Active {
                                        ram_file: ram_file_str.clone(),
                                        sync_count,
                                        stateless_reader: true,
                                    };
                                }
                                SessionEvent::Closing => {
                                    snap.phase = SessionPhase::Closing;
                                }
                                _ => {}
                            }
                        },
                    )
                    .map_err(|e| e.to_string())
            })();

            let mut snap = worker_session.snapshot.lock().unwrap();
            match run {
                Ok(summary) => {
                    snap.phase = SessionPhase::Completed {
                        sync_count: summary.sync_count,
                        modified: summary.modified,
                    };
                }
                Err(message) => {
                    snap.phase = SessionPhase::Failed { message };
                }
            }
        });
        *managed.worker_handle.lock().unwrap() = Some(handle);

        Ok(serde_json::json!({ "session_id": session_id }))
    })();
    to_c_json(res)
}

/// Poll current status of an active/completed ephemeral session.
///
/// # Safety
/// `session_id` must be a valid NUL-terminated UTF-8 C string.
#[no_mangle]
pub unsafe extern "C" fn bastion_ffi_poll_session(session_id: *const c_char) -> *mut c_char {
    let res = (|| {
        let id = read_c_str(session_id)?;
        let store = session_store().lock().unwrap();
        let sess = store
            .get(&id)
            .ok_or_else(|| format!("unknown session_id '{id}'"))?;
        let snap = sess.snapshot.lock().unwrap().clone();
        Ok(snap)
    })();
    to_c_json(res)
}

/// Submit a user-entered OpenPGP PIN to an active session awaiting inline loopback PIN entry.
///
/// # Safety
/// `session_id` and `pin_utf8` must be valid NUL-terminated UTF-8 C strings.
#[no_mangle]
pub unsafe extern "C" fn bastion_ffi_submit_session_pin(
    session_id: *const c_char,
    pin_utf8: *const c_char,
) -> *mut c_char {
    let res = (|| {
        let id = read_c_str(session_id)?;
        let pin = Zeroizing::new(read_c_str(pin_utf8)?);
        let store = session_store().lock().unwrap();
        let sess = store
            .get(&id)
            .ok_or_else(|| format!("unknown session_id '{id}'"))?;
        let tx = sess.pin_waiter.lock().unwrap().take().ok_or_else(|| {
            "session is not currently awaiting an inline PIN".to_string()
        })?;
        // Transition UI immediately from PIN input to hardware touch/unlock state.
        {
            let mut snap = sess.snapshot.lock().unwrap();
            if let SessionPhase::AwaitingInlinePin {
                provider, key_id, ..
            } = &snap.phase
            {
                snap.phase = SessionPhase::AwaitingTouch {
                    provider: provider.clone(),
                    key_id: key_id.clone(),
                    serial: None,
                };
            }
        }
        let _ = tx.send(Some(pin));
        Ok(serde_json::json!({ "submitted": true }))
    })();
    to_c_json(res)
}

/// Signal an active ephemeral session to flush edits, securely wipe RAM, and unmount.
///
/// # Safety
/// `session_id` must be a valid NUL-terminated UTF-8 C string.
#[no_mangle]
pub unsafe extern "C" fn bastion_ffi_close_session(session_id: *const c_char) -> *mut c_char {
    let res = (|| {
        let id = read_c_str(session_id)?;
        let store = session_store().lock().unwrap();
        let sess = store
            .get(&id)
            .ok_or_else(|| format!("unknown session_id '{id}'"))?;
        sess.stop_signal.store(true, Ordering::SeqCst);
        if let Some(tx) = sess.pin_waiter.lock().unwrap().take() {
            let _ = tx.send(None);
        }
        Ok(serde_json::json!({ "closing": true, "session_id": id }))
    })();
    to_c_json(res)
}

#[no_mangle]
pub extern "C" fn bastion_ffi_cleanup_orphans(force: bool) -> *mut c_char {
    let res = ApfsRamDiskWorkspace::cleanup_orphaned_mounts(force).map_err(|e| e.to_string());
    to_c_json(res)
}

#[no_mangle]
pub extern "C" fn bastion_ffi_disaster_recovery_guide() -> *mut c_char {
    let guide = FfiRecoveryGuide {
        confirmation_phrase: RECOVERY_CONFIRMATION_PHRASE.to_string(),
        steps: disaster_recovery_checklist()
            .into_iter()
            .map(|s| FfiRecoveryStep {
                title: s.title.to_string(),
                detail: s.detail.to_string(),
            })
            .collect(),
    };
    to_c_json(Ok(guide))
}

#[derive(Serialize)]
struct TokenPresenceSnapshot {
    connected_card_aid: Option<String>,
    vault_provider_status: Option<ProviderStatus>,
}

#[no_mangle]
pub extern "C" fn bastion_ffi_pinentry_status() -> *mut c_char {
    let res = prepare_isolated_gui_gnupg_home(None, None, None).map_err(|e| e.to_string());
    to_c_json(res)
}

/// Lightweight live hardware token presence check (no directory file rescan).
///
/// # Safety
/// `current_dir` may be NULL or a valid NUL-terminated UTF-8 C string.
#[no_mangle]
pub unsafe extern "C" fn bastion_ffi_check_token_presence(
    current_dir: *const c_char,
) -> *mut c_char {
    let res = (|| {
        let gpg_provider = YubiKeyOpenPgpProvider::new_isolated_gui()
            .unwrap_or_else(|_| YubiKeyOpenPgpProvider::new().with_no_tty());
        let connected_card_aid = gpg_provider.connected_card_aid();

        let vault_provider_status = if !current_dir.is_null() {
            let dir_str = read_c_str(current_dir)?;
            let path = PathBuf::from(dir_str);
            if let Ok(Some(discovered)) = bastion_core::config::discover_vault(&path) {
                let engine = VaultEngine::new_for_gui();
                engine.check_vault_provider_status(&discovered.config)
            } else {
                None
            }
        } else {
            None
        };

        Ok(TokenPresenceSnapshot {
            connected_card_aid,
            vault_provider_status,
        })
    })();
    to_c_json(res)
}

/// Explicitly lock `BastionApp.app`'s isolated hardware token session (`SCD DISCONNECT`,
/// `RELOADAGENT`, and `--kill scdaemon` in `~/.bastion/gnupg-gui`) without touching `~/.gnupg`.
#[no_mangle]
pub extern "C" fn bastion_ffi_lock_token_session() -> *mut c_char {
    let res = lock_isolated_gui_token_session()
        .map(|()| serde_json::json!({ "locked": true }))
        .map_err(|e| e.to_string());
    to_c_json(res)
}

/// Gracefully flush, securely wipe, and unmount all active GUI ephemeral RAM sessions,
/// sweep any orphaned mounts, and stop `~/.bastion/gnupg-gui` daemons before GUI exit.
#[no_mangle]
pub extern "C" fn bastion_ffi_shutdown() -> *mut c_char {
    let sessions: Vec<Arc<ManagedSession>> = {
        let mut store = session_store().lock().unwrap();
        store.drain().map(|(_, s)| s).collect()
    };

    for sess in &sessions {
        sess.stop_signal.store(true, Ordering::SeqCst);
        if let Some(tx) = sess.pin_waiter.lock().unwrap().take() {
            let _ = tx.send(None);
        }
    }

    for sess in sessions {
        let handle_opt = sess.worker_handle.lock().unwrap().take();
        if let Some(handle) = handle_opt {
            let _ = handle.join();
        }
    }

    let _ = ApfsRamDiskWorkspace::cleanup_orphaned_mounts(false);
    shutdown_isolated_gui_gnupg_daemons();

    to_c_json(Ok(serde_json::json!({ "shutdown": true })))
}
