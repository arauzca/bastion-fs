# Disaster Recovery Protocol (`bastion-fs`)

> **CRITICAL WARNING:** Hardware-backed keys stored inside a YubiKey OpenPGP Card **cannot be exported or extracted**. If your primary YubiKey is lost, stolen, reset, or physically damaged without an offline backup, **all files encrypted in your `bastion-fs` vaults are permanently unrecoverable**.

Follow this protocol **before** storing irreplaceable data in a `bastion-fs` folder.

---

## 1. Offline Master Key Generation & Backup (Recommended Best Practice)

1. **Generate your OpenPGP Certify (`C`) master key offline** (ideally on an air-gapped machine or temporary live Linux/macOS session without network access), protected by a strong high-entropy passphrase.
2. **Create dedicated subkeys:**
   - Encryption subkey (`E`, Curve25519/Cv25519 or RSA-4096) — used by `bastion-fs` to unwrap DEKs.
   - Signing (`S`) and Authentication (`A`) subkeys as desired.
3. **Export your offline recovery kit BEFORE running `keytocard`:**
   ```zsh
   # Export encrypted master secret key
   gpg --armor --export-secret-keys <MASTER_FPR> > bastion-master-secret.asc

   # Export encrypted subkeys
   gpg --armor --export-secret-subkeys <MASTER_FPR> > bastion-subkeys.asc

   # Export public key
   gpg --armor --export <MASTER_FPR> > bastion-public.asc

   # Generate a revocation certificate
   gpg --output bastion-revoke.asc --gen-revoke <MASTER_FPR>
   ```
4. **Store the backup offline in physical security:**
   - Copy the backup files onto two encrypted offline USB drives (or print via `paperkey`) and store them in separate physically secure locations (e.g., a home fireproof safe and a bank safety deposit box).
   - Store the master passphrase separately in a physical safe or printed emergency sheet.
   - **Never** leave `bastion-master-secret.asc` on your daily laptop, in iCloud Drive, Dropbox, or unencrypted backups.

---

## 2. Provision a Backup YubiKey (Fastest Recovery)

The simplest operational recovery is loading the **exact same encryption subkey** onto a second YubiKey while still in your offline environment:

1. Insert Primary YubiKey $\rightarrow$ `gpg --edit-key <MASTER_FPR>` $\rightarrow$ `key 1` $\rightarrow$ `keytocard` $\rightarrow$ save.
2. Reload your offline backup copy of `bastion-master-secret.asc` into a temporary offline `GNUPGHOME`.
3. Insert Backup YubiKey $\rightarrow$ `keytocard` $\rightarrow$ save, then store the Backup YubiKey in your safe.
4. In `.bastion.toml`, omit `card_serial` (or remove it when switching to your backup YubiKey) so either hardware token carrying that subkey can unlock the vault.

---

## 3. Optional Secondary Recovery Recipient in `.bastion.toml`

`bastion-fs` supports multi-recipient `BASTION\x01` file headers. You can pass `--recovery-key <OFFLINE_RECOVERY_FPR>` during initialization:

```zsh
bastion-fs init ~/Documents/Vault \
  --key <PRIMARY_YUBIKEY_FPR> \
  --recovery-key <OFFLINE_RECOVERY_FPR>
```

Every encrypted file's header will wrap its 32-byte DEK to **both** your primary YubiKey and your offline recovery key simultaneously.

---

## 4. Emergency Recovery Procedure (If Primary YubiKey Is Lost)

### Option A: Using Your Backup YubiKey
1. Plug in your Backup YubiKey.
2. Refresh GnuPG's card stub:
   ```zsh
   gpg --card-status
   ```
3. If `.bastion.toml` pinned the old `card_serial`, update or remove the `card_serial` line in `.bastion.toml`.
4. Verify recovery immediately:
   ```zsh
   bastion-fs status ~/Documents/Vault --verify --deep
   ```

### Option B: Using Your Offline Master Backup / Recovery Key
1. On a trusted machine (ideally offline), create an isolated `GNUPGHOME` (`chmod 700`) and import `bastion-master-secret.asc` (or your secondary recovery key).
2. Provision a replacement YubiKey with `keytocard`, OR temporarily set `require_hardware_token = false` in a copy of `.bastion.toml` strictly inside the offline recovery environment to decrypt via `bastion-fs decrypt <file> --stdout` or re-encrypt to a new YubiKey.
3. Securely wipe the temporary recovery `GNUPGHOME` once your replacement YubiKey is verified.

---

## 5. Verification Checklist Before Storing Real Data

- [ ] Offline master key and revocation certificate exported and verified readable.
- [ ] Physical backup stored away from your primary Mac.
- [ ] Test file encrypted with `bastion-fs encrypt`, verified with `bastion-fs status --verify --deep`, and decrypted with `bastion-fs open`.
- [ ] Tested recovery path (backup YubiKey or offline key) on a sample `.bastion` file.
