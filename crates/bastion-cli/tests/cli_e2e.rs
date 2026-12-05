use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};

fn resolve_gpg() -> Option<PathBuf> {
    for candidate in ["/opt/homebrew/bin/gpg", "/usr/local/bin/gpg", "/usr/bin/gpg"] {
        let p = PathBuf::from(candidate);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

fn kill_gpg_daemons(home: &std::path::Path) {
    for candidate in [
        "/opt/homebrew/bin/gpgconf",
        "/usr/local/bin/gpgconf",
        "/usr/bin/gpgconf",
    ] {
        let p = PathBuf::from(candidate);
        if p.is_file() {
            let _ = Command::new(p)
                .arg("--homedir")
                .arg(home)
                .args(["--kill", "all"])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
            break;
        }
    }
}

fn unix_socket_connect_permitted() -> bool {
    use std::os::unix::net::{UnixListener, UnixStream};
    let path = format!("/tmp/bst-cli-probe-{}.sock", std::process::id());
    let _ = fs::remove_file(&path);
    let ok = UnixListener::bind(&path)
        .and_then(|_l| UnixStream::connect(&path))
        .is_ok();
    let _ = fs::remove_file(&path);
    ok
}

#[test]
fn cli_rejects_unacknowledged_init_and_scans_unconfigured_folder() {
    let cli_bin = env!("CARGO_BIN_EXE_bastion-fs");
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("readme.txt"), b"plain").unwrap();

    let status_out = Command::new(cli_bin)
        .args(["status", dir.path().to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(status_out.status.success());
    let json: serde_json::Value = serde_json::from_slice(&status_out.stdout).unwrap();
    assert!(json["config_path"].is_null());
    assert_eq!(json["plaintext_count"].as_u64(), Some(1));

    let init_fail = Command::new(cli_bin)
        .args([
            "init",
            dir.path().to_str().unwrap(),
            "--key",
            "0123456789ABCDEF0123456789ABCDEF01234567",
        ])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(!init_fail.status.success());
}

#[test]
fn cli_end_to_end_init_status_encrypt_verify_decrypt() {
    if !unix_socket_connect_permitted() {
        eprintln!("Skipping gpg-agent IPC test: AF_UNIX connect() blocked by sandbox");
        return;
    }
    let Some(gpg) = resolve_gpg() else {
        return;
    };
    let cli_bin = env!("CARGO_BIN_EXE_bastion-fs");

    let gnupg_home = tempfile::Builder::new()
        .prefix("bst-cli-gpg-")
        .tempdir_in("/tmp")
        .unwrap();
    let mut perms = fs::metadata(gnupg_home.path()).unwrap().permissions();
    perms.set_mode(0o700);
    fs::set_permissions(gnupg_home.path(), perms).unwrap();

    for agent_candidate in [
        "/opt/homebrew/bin/gpg-agent",
        "/usr/local/bin/gpg-agent",
        "/usr/bin/gpg-agent",
    ] {
        if std::path::Path::new(agent_candidate).is_file() {
            let _ = Command::new(agent_candidate)
                .arg("--homedir")
                .arg(gnupg_home.path())
                .env("GNUPGHOME", gnupg_home.path())
                .arg("--daemon")
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
            break;
        }
    }

    // Generate an isolated test OpenPGP key inside temp GNUPGHOME.
    let batch = "\
Key-Type: eddsa
Key-Curve: ed25519
Key-Usage: cert,sign
Subkey-Type: ecdh
Subkey-Curve: cv25519
Subkey-Usage: encrypt
Name-Real: Bastion CLI E2E
Name-Email: cli-e2e@bastion-fs.local
Expire-Date: 0
%no-protection
%commit
";
    let mut gen = Command::new(&gpg)
        .env("GNUPGHOME", gnupg_home.path())
        .args(["--batch", "--gen-key"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    gen.stdin.take().unwrap().write_all(batch.as_bytes()).unwrap();
    let gen_out = gen.wait_with_output().unwrap();
    assert!(
        gen_out.status.success(),
        "gpg --gen-key failed: {}",
        String::from_utf8_lossy(&gen_out.stderr)
    );

    // 1. Discover provider keys via `bastion-fs providers --json`.
    let prov_out = Command::new(cli_bin)
        .env("GNUPGHOME", gnupg_home.path())
        .args(["providers", "--json"])
        .output()
        .unwrap();
    assert!(prov_out.status.success());
    let prov_json: serde_json::Value = serde_json::from_slice(&prov_out.stdout).unwrap();
    let fpr = prov_json[0]["keys"][0]["key_id"]
        .as_str()
        .expect("discovered OpenPGP fingerprint")
        .to_string();

    let vault_dir = tempfile::tempdir().unwrap();

    // 2. Verify `init` refuses to run non-interactively without disaster-recovery acknowledgment.
    let init_fail = Command::new(cli_bin)
        .env("GNUPGHOME", gnupg_home.path())
        .args(["init", vault_dir.path().to_str().unwrap(), "--key", &fpr])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(!init_fail.status.success());

    // 3. Initialize vault with --acknowledge-recovery-risk & --allow-software-key (CI test key).
    let init_ok = Command::new(cli_bin)
        .env("GNUPGHOME", gnupg_home.path())
        .args([
            "init",
            vault_dir.path().to_str().unwrap(),
            "--key",
            &fpr,
            "--name",
            "CLI E2E Vault",
            "--allow-software-key",
            "--acknowledge-recovery-risk",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        init_ok.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&init_ok.stderr)
    );
    assert!(vault_dir.path().join(".bastion.toml").is_file());

    // 4. Add a plaintext file and verify `status --json` flags it as unprotected plaintext.
    let secret_file = vault_dir.path().join("notes.txt");
    let secret_content = b"Top secret quarterly board notes";
    fs::write(&secret_file, secret_content).unwrap();

    let st1 = Command::new(cli_bin)
        .env("GNUPGHOME", gnupg_home.path())
        .args(["status", vault_dir.path().to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(st1.status.success());
    let st1_json: serde_json::Value = serde_json::from_slice(&st1.stdout).unwrap();
    assert_eq!(st1_json["plaintext_count"].as_u64(), Some(1));
    assert_eq!(st1_json["encrypted_count"].as_u64(), Some(0));

    // 5. Encrypt the file via `bastion-fs encrypt` and confirm plaintext is wiped.
    let enc = Command::new(cli_bin)
        .env("GNUPGHOME", gnupg_home.path())
        .args(["encrypt", secret_file.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(
        enc.status.success(),
        "encrypt failed: {}",
        String::from_utf8_lossy(&enc.stderr)
    );
    assert!(!secret_file.exists(), "original plaintext must be wiped");
    let enc_file = vault_dir.path().join("notes.txt.bastion");
    assert!(enc_file.is_file());

    // 6. Deep verify via `bastion-fs status --verify --deep --json`.
    let st2 = Command::new(cli_bin)
        .env("GNUPGHOME", gnupg_home.path())
        .args([
            "status",
            vault_dir.path().to_str().unwrap(),
            "--verify",
            "--deep",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        st2.status.success(),
        "status --deep failed: {}",
        String::from_utf8_lossy(&st2.stderr)
    );
    let st2_json: serde_json::Value = serde_json::from_slice(&st2.stdout).unwrap();
    assert_eq!(st2_json["encrypted_count"].as_u64(), Some(1));
    assert_eq!(st2_json["plaintext_count"].as_u64(), Some(0));
    assert_eq!(st2_json["corrupted_count"].as_u64(), Some(0));

    // 7. Decrypt to stdout (zero disk writes) and verify exact payload match.
    let dec = Command::new(cli_bin)
        .env("GNUPGHOME", gnupg_home.path())
        .args(["decrypt", enc_file.to_str().unwrap(), "--stdout"])
        .output()
        .unwrap();
    assert!(
        dec.status.success(),
        "decrypt --stdout failed: {}",
        String::from_utf8_lossy(&dec.stderr)
    );
    assert_eq!(dec.stdout, secret_content);

    kill_gpg_daemons(gnupg_home.path());
}
