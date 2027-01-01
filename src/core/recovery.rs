//! Sensitive BitLocker recovery-password artifact writing.

use crate::core::fsutil::write_new_text;
use crate::error::{Result, VfError};
use std::path::{Path, PathBuf};

pub const RECOVERY_ARTIFACT_RELATIVE: &str = "encryption/SENSITIVE-bitlocker-recovery-passwords.txt";

#[derive(Debug, Clone)]
pub struct RecoveryPasswordRecord {
    pub drive_letter: String,
    pub password: String,
}

#[derive(Debug, Clone)]
pub struct RecoveryExportOutcome {
    pub exported: bool,
    pub path: Option<PathBuf>,
    pub reason: String,
}

pub fn persist_recovery_passwords(
    output_dir: &Path,
    records: &[RecoveryPasswordRecord],
) -> Result<RecoveryExportOutcome> {
    let usable: Vec<&RecoveryPasswordRecord> = records
        .iter()
        .filter(|record| !record.password.trim().is_empty())
        .collect();
    if usable.is_empty() {
        return Ok(RecoveryExportOutcome {
            exported: false,
            path: None,
            reason: "BitLocker recovery password export was requested, but no recovery password data was retrieved. recovery_password_exported remains false.".into(),
        });
    }
    let path = output_dir.join(RECOVERY_ARTIFACT_RELATIVE);
    let mut body = String::from(
        "SENSITIVE: BitLocker recovery passwords. Handle under the recorded legal authority. Do not place this file on the target operating system drive.\n",
    );
    for record in usable {
        body.push_str(&format!(
            "{} {}\n",
            record.drive_letter.trim(),
            record.password.trim()
        ));
    }
    write_new_text(&path, &body)?;
    if !path.is_file() {
        return Err(VfError::msg(
            "BitLocker recovery password artifact was not created.",
        ));
    }
    Ok(RecoveryExportOutcome {
        exported: true,
        path: Some(path),
        reason: "BitLocker recovery passwords were written to the sensitive artifact.".into(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn recovery_passwords_are_written_only_when_data_exists() {
        let dir = tempdir().unwrap();
        let empty = persist_recovery_passwords(dir.path(), &[]).unwrap();
        assert!(!empty.exported);
        assert!(empty.path.is_none());
        assert!(!dir.path().join(RECOVERY_ARTIFACT_RELATIVE).exists());

        let written = persist_recovery_passwords(
            dir.path(),
            &[RecoveryPasswordRecord {
                drive_letter: "C:".into(),
                password: "111111-222222-333333-444444-555555-666666-777777-888888".into(),
            }],
        )
        .unwrap();
        assert!(written.exported);
        let text = std::fs::read_to_string(dir.path().join(RECOVERY_ARTIFACT_RELATIVE)).unwrap();
        assert!(text.contains("SENSITIVE"));
        assert!(text.contains("111111-222222-333333-444444-555555-666666-777777-888888"));
    }
}
