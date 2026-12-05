use std::ffi::CStr;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct OpenFileHandle {
    pub pid: i32,
    pub path: PathBuf,
}

#[cfg(target_os = "macos")]
const PROC_ALL_PIDS: u32 = 1;
#[cfg(target_os = "macos")]
const PROC_PIDFDVNODEPATHINFO: libc::c_int = 2;

#[cfg(target_os = "macos")]
#[repr(C)]
struct ProcFileInfo {
    fi_openflags: u32,
    fi_status: u32,
    fi_offset: libc::off_t,
    fi_type: i32,
    fi_guardflags: u32,
}

#[cfg(target_os = "macos")]
#[repr(C)]
struct VnodeFdInfoWithPath {
    pfi: ProcFileInfo,
    pvip: libc::vnode_info_path,
}

/// Inspect all processes on macOS via native Darwin `libproc` (`proc_listpids` +
/// `PROC_PIDLISTFDS` + `PROC_PIDFDVNODEPATHINFO`) and return every open vnode file descriptor
/// whose canonical path lies under `canonical_prefix`, excluding the current process.
#[cfg(target_os = "macos")]
pub fn list_open_files_under(canonical_prefix: &Path) -> Vec<OpenFileHandle> {
    use std::ffi::c_void;
    use std::mem::size_of;

    let my_pid = std::process::id() as i32;
    let mut results = Vec::new();

    // SAFETY: `proc_listpids` returns the number of bytes required for all PIDs.
    let bytes_needed = unsafe { libc::proc_listpids(PROC_ALL_PIDS, 0, std::ptr::null_mut(), 0) };
    if bytes_needed <= 0 {
        return results;
    }

    let capacity = (bytes_needed as usize / size_of::<libc::pid_t>()) + 64;
    let mut pids = vec![0 as libc::pid_t; capacity];
    let bytes_filled = unsafe {
        libc::proc_listpids(
            PROC_ALL_PIDS,
            0,
            pids.as_mut_ptr() as *mut c_void,
            (pids.len() * size_of::<libc::pid_t>()) as libc::c_int,
        )
    };
    if bytes_filled <= 0 {
        return results;
    }

    // IMPORTANT: `proc_listpids` returns BYTE count, not PID count!
    let pid_count = (bytes_filled as usize) / size_of::<libc::pid_t>();
    let fd_info_size = size_of::<libc::proc_fdinfo>();
    let vnode_info_size = size_of::<VnodeFdInfoWithPath>() as libc::c_int;
    let vnode_fdtype = libc::PROX_FDTYPE_VNODE as u32;

    for &pid in &pids[..pid_count] {
        if pid <= 0 || pid == my_pid {
            continue;
        }

        let fd_bytes = unsafe {
            libc::proc_pidinfo(pid, libc::PROC_PIDLISTFDS, 0, std::ptr::null_mut(), 0)
        };
        if fd_bytes <= 0 {
            continue;
        }

        let fd_cap = (fd_bytes as usize / fd_info_size) + 16;
        let mut fds: Vec<libc::proc_fdinfo> = vec![
            libc::proc_fdinfo {
                proc_fd: 0,
                proc_fdtype: 0,
            };
            fd_cap
        ];

        let fd_filled = unsafe {
            libc::proc_pidinfo(
                pid,
                libc::PROC_PIDLISTFDS,
                0,
                fds.as_mut_ptr() as *mut c_void,
                (fds.len() * fd_info_size) as libc::c_int,
            )
        };
        if fd_filled <= 0 {
            continue;
        }

        let fd_count = (fd_filled as usize) / fd_info_size;
        for fd in &fds[..fd_count] {
            if fd.proc_fdtype != vnode_fdtype {
                continue;
            }
            // SAFETY: `VnodeFdInfoWithPath` matches Darwin `struct vnode_fdinfowithpath` (`#[repr(C)]`).
            let mut vnode_info: VnodeFdInfoWithPath = unsafe { std::mem::zeroed() };
            let ret = unsafe {
                libc::proc_pidfdinfo(
                    pid,
                    fd.proc_fd,
                    PROC_PIDFDVNODEPATHINFO,
                    (&mut vnode_info as *mut VnodeFdInfoWithPath) as *mut c_void,
                    vnode_info_size,
                )
            };
            if ret <= 0 {
                continue;
            }
            // SAFETY: `vip_path` is a NUL-terminated `[c_char; MAXPATHLEN]` stored as `[[c_char; 32]; 32]`.
            let c_path = unsafe { CStr::from_ptr(vnode_info.pvip.vip_path.as_ptr() as *const libc::c_char) };
            if let Ok(path_str) = c_path.to_str() {
                if !path_str.is_empty() {
                    let p = Path::new(path_str);
                    if p.starts_with(canonical_prefix) {
                        results.push(OpenFileHandle {
                            pid,
                            path: p.to_path_buf(),
                        });
                    }
                }
            }
        }
    }

    results
}

#[cfg(not(target_os = "macos"))]
pub fn list_open_files_under(_canonical_prefix: &Path) -> Vec<OpenFileHandle> {
    Vec::new()
}
