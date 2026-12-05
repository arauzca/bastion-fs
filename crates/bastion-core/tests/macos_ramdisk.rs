use std::fs;
use std::process::Command;

use bastion_core::ephemeral::{ApfsRamDiskWorkspace, WorkspaceMount};

/// Real macOS APFS RAM disk lifecycle integration test (`hdiutil` + `diskutil`).
///
/// Marked `#[ignore]` for default sandboxed `cargo test` runs because `diskarbitrationd`
/// Mach IPC is blocked inside `sandbox-exec`. Run on macOS host with:
/// `cargo test -p bastion-core --test macos_ramdisk -- --ignored --nocapture`
#[test]
#[ignore = "requires macOS DiskArbitration outside sandbox"]
fn real_macos_apfs_ramdisk_mount_harden_write_and_detach() {
    let ws = ApfsRamDiskWorkspace::mount(4096, 64).expect("mount APFS RAM disk");
    let root = ws.mount_root().to_path_buf();
    let raw_disk = ws.record().raw_disk.clone();

    assert!(root.is_dir(), "mount root should exist: {}", root.display());
    assert!(
        root.join(".metadata_never_index").is_file(),
        "Spotlight block marker must exist"
    );
    assert!(
        root.join(".fseventsd").join("no_log").is_file(),
        "FSEvents no_log marker must exist"
    );

    let session_dir = ws.create_session_dir().expect("create session dir");
    let doc_path = session_dir.join("contract.docx");
    fs::write(&doc_path, b"ephemeral plaintext in volatile RAM").expect("write RAM file");
    assert_eq!(
        fs::read(&doc_path).unwrap(),
        b"ephemeral plaintext in volatile RAM"
    );

    ws.teardown_session_dir(&session_dir)
        .expect("secure wipe session dir");
    assert!(!session_dir.exists());

    ws.unmount().expect("detach RAM disk");
    assert!(!root.exists(), "mount dir should be removed after unmount");

    // Verify `mount` no longer lists the detached mount point.
    let mount_out = Command::new("/sbin/mount").output().unwrap();
    let mount_str = String::from_utf8_lossy(&mount_out.stdout);
    assert!(
        !mount_str.contains(&root.to_string_lossy().to_string()),
        "RAM disk mount point still present in /sbin/mount output"
    );
    eprintln!(
        "Verified real APFS RAM disk lifecycle on {raw_disk} ({})",
        root.display()
    );
}
