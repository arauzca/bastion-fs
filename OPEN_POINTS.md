# Open Points & Planned Follow-Ups (`bastion-fs`)

This file tracks architectural follow-ups and enhancements deferred for later iterations.

---

## 1. OpenPGP Key Expiration Handling & In-Place `.bastion.toml` Key Refresh

- **Status:** Open (deferred by user on 2026-12-03)
- **Context:**
  - When an OpenPGP key or encryption subkey expires, existing `.bastion` files remain 100% decryptable via the YubiKey, because OpenPGP expiration is a public-key policy timestamp rather than a hardware lock.
  - However, GnuPG blocks encrypting *new* files (and `⌘S` re-encryption syncs) until the key's expiration date is extended (`gpg --edit-key`) **and** the pinned `public_key_armored` block inside `.bastion.toml` is refreshed.
  - Regenerating `.bastion.toml` with `bastion-fs init --force` must **not** be used on an existing vault, because it creates a new `vault.id` UUID that mismatches existing file headers.
- **Planned Enhancements:**
  1. Add a `bastion-fs refresh-key [<vault_dir>]` CLI subcommand (and a matching GUI action in `BastionApp.app`) that re-exports the renewed `public_key_armored` (and optional `backup_recipient.public_key_armored`) into `.bastion.toml` **in-place while strictly preserving `vault.id` and all existing rules**.
  2. Parse field 7 (`expiration_date`) from `gpg --with-colons` output to surface proactive warnings in `bastion-fs status`, `bastion-fs doctor`, and `BastionApp.app`'s vault header banner when a configured vault key is expired or expiring within 30 days.
