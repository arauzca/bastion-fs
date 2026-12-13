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

### 2A. Dual On-Chip YubiKeys (No Offline Master Key Required)

If your primary YubiKey's OpenPGP keys were generated **directly on-chip** (so the private key never existed off the hardware token), you can achieve full hardware-only redundancy by generating a **second independent on-chip OpenPGP keypair on Backup YubiKey #2** and wrapping every `.bastion` file's DEK to **both YubiKeys**:

1. **Generate an independent Curve25519 keypair on Backup YubiKey #2** (unplug Primary YubiKey #1 first — this adds a separate key stub in `~/.gnupg` without modifying YubiKey #1's stubs):
   ```zsh
   gpg --card-edit
   # Inside gpg/card>:
   #   admin
   #   passwd        # change default User PIN (123456) and Admin PIN (12345678)
   #   key-attr      # choose Curve 25519 (Ed25519 / Cv25519) for all 3 slots
   #   generate      # answer 'n' to off-card backup if keeping strictly hardware-only
   #   quit
   ```
   *(Tip: use a distinct User ID label such as `Your Name (YubiKey Backup)` so both tokens are easy to tell apart in `Bastion.app`.)*
2. **Confirm both hardware keys are visible to `bastion-fs`:**
   ```zsh
   bastion-fs providers
   ```
   Note the 40-character fingerprint of Backup YubiKey #2 (`<BACKUP_YUBIKEY_FPR>`).
3. **Attach Backup YubiKey #2 to your existing vault(s)** (zero plaintext on SSD — streams 64 KiB zeroized RAM chunks with fresh per-file DEKs):
   - **In `Bastion.app`**: Open the vault folder, click **Manage Keys…** (or press `⇧⌘K`), choose Backup YubiKey #2 under **Backup / Recovery Key**, leave **Re-encrypt all existing `.bastion` files in RAM** checked, and click **Save & Re-key Vault** (requires one unlock with Primary YubiKey #1).
   - **In Terminal**:
     ```zsh
     bastion-fs rekey /path/to/vault --recovery-key <BACKUP_YUBIKEY_FPR>
     ```
4. **Verify independent unlock with Backup YubiKey #2 alone:**
   - Unplug Primary YubiKey #1 and plug in Backup YubiKey #2.
   - `Bastion.app` will display **`Backup YubiKey Connected`** in blue and decrypt files directly via YubiKey #2 without asking for YubiKey #1.
   - You can also verify via CLI: `bastion-fs status /path/to/vault --verify --deep`.
5. **Store Backup YubiKey #2 in physical security** (e.g., a home safe separate from your daily keychain). If Primary YubiKey #1 is ever lost or stolen, plug in Backup YubiKey #2 and a replacement YubiKey #3, then run **Manage Keys…** or `bastion-fs rekey /path/to/vault --primary-key <NEW_YUBIKEY_FPR>` to rotate all vault files and immediately revoke lost YubiKey #1.

### 2B. Cloned Encryption Subkey (With Offline Master Key Backup)

If you generated your master key offline (Section 1), you can alternatively load the **exact same encryption subkey** onto a second YubiKey while still in your offline environment:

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
2. **If using Dual On-Chip YubiKeys (Section 2A):** `bastion-fs` and `Bastion.app` automatically detect your Backup YubiKey (`Backup YubiKey Connected`) and decrypt directly via its recipient stanza. Once you have a replacement YubiKey #3, rotate out the lost primary key with:
   ```zsh
   bastion-fs rekey ~/Documents/Vault --primary-key <NEW_YUBIKEY_FPR>
   ```
   (or click **Manage Keys…** / `⇧⌘K` in `Bastion.app`).
3. **If using a Cloned Subkey (Section 2B):** refresh GnuPG's card stub (`gpg --card-status`) and remove any pinned `card_serial` in `.bastion.toml`.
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
