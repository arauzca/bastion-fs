use crate::error::{BastionError, Result};

pub const RECOVERY_CONFIRMATION_PHRASE: &str = "BACKUP VERIFIED";

#[derive(Debug, Clone)]
pub struct RecoveryStep {
    pub title: &'static str,
    pub detail: &'static str,
}

/// Structured Disaster Recovery Protocol displayed during vault initialization (SPEC.md §8).
pub fn disaster_recovery_checklist() -> Vec<RecoveryStep> {
    vec![
        RecoveryStep {
            title: "1. Generate Master Key Offline",
            detail: "Generate your primary OpenPGP master key on a trusted offline or air-gapped environment before moving only encryption/signing subkeys onto your YubiKey.",
        },
        RecoveryStep {
            title: "2. Store Encrypted Offline Backup in Physical Security",
            detail: "Export the master key and revocation certificate onto encrypted offline media (or a paperkey printout) stored inside a physical safe or safety deposit box—never on the same laptop or cloud sync folder.",
        },
        RecoveryStep {
            title: "3. Provision a Backup YubiKey or Secondary Recovery Recipient",
            detail: "Either load identical OpenPGP subkeys onto a spare hardware token kept offline, or pass --recovery-key <FPR> during `bastion-fs init` so every encrypted file header wraps its DEK to both your primary YubiKey and an offline recovery key.",
        },
        RecoveryStep {
            title: "4. Verify Decryption Recovery Before Storing Critical Data",
            detail: "Encrypt a test file and confirm you can recover access if your primary hardware token is lost, damaged, or stolen. Permanent data loss occurs if all keys are lost.",
        },
    ]
}

pub fn format_disaster_recovery_banner() -> String {
    let mut out = String::new();
    out.push_str("========================================================================\n");
    out.push_str("  WARNING — DISASTER RECOVERY PROTOCOL (READ BEFORE ENCRYPTING DATA)\n");
    out.push_str("========================================================================\n");
    out.push_str(
        "bastion-fs encrypts files using keys protected by hardware tokens.\n\
         Private keys NEVER touch host RAM and CANNOT be extracted from a YubiKey.\n\
         If your YubiKey is lost, stolen, or destroyed without an offline backup,\n\
         all encrypted files in this vault are PERMANENTLY UNRECOVERABLE.\n\n",
    );
    for step in disaster_recovery_checklist() {
        out.push_str(step.title);
        out.push('\n');
        out.push_str("   ");
        out.push_str(step.detail);
        out.push_str("\n\n");
    }
    out.push_str("Full guide: docs/DISASTER_RECOVERY.md\n");
    out.push_str("========================================================================\n");
    out
}

pub fn ensure_recovery_acknowledged(acknowledged: bool) -> Result<()> {
    if !acknowledged {
        return Err(BastionError::RecoveryNotAcknowledged(format!(
            "Confirm offline key backup by completing the interactive prompt (type '{RECOVERY_CONFIRMATION_PHRASE}') \
             or pass --acknowledge-recovery-risk for non-interactive automation."
        )));
    }
    Ok(())
}
