//! Live encryption state classifier and alert engine.

use serde::{Deserialize, Serialize};

pub const POWER_OFF_WARNING: &str = "DO NOT POWER OFF OR REBOOT THIS MACHINE";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BitLockerCondition {
    FullyDecrypted,
    Protected,
    Suspended,
    DeviceEncryptionWaitingForActivation,
    EncryptionInProgress,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BitLockerVolumeState {
    pub drive_letter: String,
    pub conversion_status: u32,
    pub protection_status: u32,
    pub encryption_method: Option<String>,
    pub key_protector_types: Vec<u32>,
    pub hardware_encrypted: Option<bool>,
    pub device_encryption: bool,
    pub recovery_password_exported: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VeraCryptState {
    pub veracrypt_driver_loaded: bool,
    pub truecrypt_driver_loaded: bool,
    pub device_objects: Vec<String>,
    pub mount_points: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EfsFileRecord {
    pub path: String,
    pub encrypted_attribute: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptionAlert {
    pub source: String,
    pub severity: String,
    pub message: String,
    pub power_off_danger: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EncryptionSnapshot {
    pub bitlocker_volumes: Vec<BitLockerVolumeState>,
    pub veracrypt: Option<VeraCryptState>,
    pub efs_files: Vec<EfsFileRecord>,
    pub alerts: Vec<EncryptionAlert>,
    pub encryption_detected: bool,
    pub power_off_warning: bool,
    pub status_unknown: bool,
    pub notes: Vec<String>,
}

/// Microsoft Win32_EncryptableVolume conversion status values.
pub const CONVERSION_FULLY_DECRYPTED: u32 = 0;
pub const CONVERSION_FULLY_ENCRYPTED: u32 = 1;
pub const CONVERSION_ENCRYPTION_IN_PROGRESS: u32 = 2;
pub const CONVERSION_DECRYPTION_IN_PROGRESS: u32 = 3;
pub const CONVERSION_ENCRYPTION_PAUSED: u32 = 4;
pub const CONVERSION_DECRYPTION_PAUSED: u32 = 5;

/// Microsoft Win32_EncryptableVolume protection status values.
pub const PROTECTION_OFF: u32 = 0;
pub const PROTECTION_ON: u32 = 1;
pub const PROTECTION_UNKNOWN: u32 = 2;

pub fn classify_bitlocker(volume: &BitLockerVolumeState) -> BitLockerCondition {
    match (volume.conversion_status, volume.protection_status) {
        (CONVERSION_FULLY_DECRYPTED, _) => BitLockerCondition::FullyDecrypted,
        (CONVERSION_FULLY_ENCRYPTED, PROTECTION_ON) => BitLockerCondition::Protected,
        (CONVERSION_FULLY_ENCRYPTED, PROTECTION_OFF) if volume.device_encryption => {
            BitLockerCondition::DeviceEncryptionWaitingForActivation
        }
        (CONVERSION_FULLY_ENCRYPTED, PROTECTION_OFF) => BitLockerCondition::Suspended,
        (CONVERSION_ENCRYPTION_IN_PROGRESS, _)
        | (CONVERSION_ENCRYPTION_PAUSED, _)
        | (CONVERSION_DECRYPTION_IN_PROGRESS, _)
        | (CONVERSION_DECRYPTION_PAUSED, _) => BitLockerCondition::EncryptionInProgress,
        _ => BitLockerCondition::Unknown,
    }
}

pub fn bitlocker_alerts(volume: &BitLockerVolumeState) -> Vec<EncryptionAlert> {
    let mut alerts = Vec::new();
    let drive = if volume.drive_letter.is_empty() {
        "unknown volume".to_string()
    } else {
        volume.drive_letter.clone()
    };
    match classify_bitlocker(volume) {
        BitLockerCondition::FullyDecrypted => {}
        BitLockerCondition::Protected => {
            alerts.push(EncryptionAlert {
                source: "BitLocker".into(),
                severity: "high".into(),
                message: format!(
                    "BitLocker protection is active on {drive}. Powering off or rebooting can re-lock the volume and destroy access to live decrypted data."
                ),
                power_off_danger: true,
            });
        }
        BitLockerCondition::Suspended => {
            alerts.push(EncryptionAlert {
                source: "BitLocker".into(),
                severity: "critical".into(),
                message: format!(
                    "BitLocker is suspended on {drive} (conversion complete, protection off). Do not power off or reboot: a reboot or policy sync can re-enable protection and re-lock the volume."
                ),
                power_off_danger: true,
            });
        }
        BitLockerCondition::DeviceEncryptionWaitingForActivation => {
            alerts.push(EncryptionAlert {
                source: "Windows Device Encryption".into(),
                severity: "critical".into(),
                message: format!(
                    "Windows Device Encryption on {drive} is waiting for activation (ConversionStatus = 1, ProtectionStatus = 0). Do not power off or reboot: a reboot or policy sync can re-lock the volume."
                ),
                power_off_danger: true,
            });
        }
        BitLockerCondition::EncryptionInProgress => {
            alerts.push(EncryptionAlert {
                source: "BitLocker".into(),
                severity: "high".into(),
                message: format!(
                    "BitLocker conversion is in progress or paused on {drive}. Do not power off or reboot during live response."
                ),
                power_off_danger: true,
            });
        }
        BitLockerCondition::Unknown => {
            if volume.protection_status == PROTECTION_ON || volume.conversion_status != CONVERSION_FULLY_DECRYPTED {
                alerts.push(EncryptionAlert {
                    source: "BitLocker".into(),
                    severity: "high".into(),
                    message: format!(
                        "BitLocker reported a non-clear state on {drive} (ConversionStatus = {}, ProtectionStatus = {}). Do not power off or reboot.",
                        volume.conversion_status, volume.protection_status
                    ),
                    power_off_danger: true,
                });
            }
        }
    }
    if volume.hardware_encrypted == Some(true) {
        alerts.push(EncryptionAlert {
            source: "Encrypted Hard Drive".into(),
            severity: "high".into(),
            message: format!(
                "Hardware Encrypted Hard Drive (EHDD) status is indicated for {drive}. Treat the volume as encrypted media and do not power off."
            ),
            power_off_danger: true,
        });
    }
    alerts
}

pub fn veracrypt_alerts(state: &VeraCryptState) -> Vec<EncryptionAlert> {
    let mut alerts = Vec::new();
    let present = state.veracrypt_driver_loaded
        || state.truecrypt_driver_loaded
        || !state.device_objects.is_empty()
        || !state.mount_points.is_empty();
    if !present {
        return alerts;
    }
    if state.veracrypt_driver_loaded {
        alerts.push(EncryptionAlert {
            source: "VeraCrypt".into(),
            severity: "critical".into(),
            message: "VeraCrypt driver veracrypt.sys is loaded. Hidden volumes are invisible unless mounted, and powering off destroys keys in Random Access Memory (RAM).".into(),
            power_off_danger: true,
        });
    }
    if state.truecrypt_driver_loaded {
        alerts.push(EncryptionAlert {
            source: "TrueCrypt".into(),
            severity: "critical".into(),
            message: "TrueCrypt driver truecrypt.sys is loaded. Hidden volumes are invisible unless mounted, and powering off destroys keys in Random Access Memory (RAM).".into(),
            power_off_danger: true,
        });
    }
    if !state.device_objects.is_empty() {
        alerts.push(EncryptionAlert {
            source: "VeraCrypt".into(),
            severity: "critical".into(),
            message: format!(
                "VeraCrypt device objects are present: {}. Hidden volumes remain invisible unless mounted.",
                state.device_objects.join(", ")
            ),
            power_off_danger: true,
        });
    }
    if !state.mount_points.is_empty() {
        alerts.push(EncryptionAlert {
            source: "VeraCrypt".into(),
            severity: "high".into(),
            message: format!(
                "VeraCrypt or TrueCrypt virtual mount points are present: {}.",
                state.mount_points.join(", ")
            ),
            power_off_danger: true,
        });
    }
    alerts
}

pub fn efs_alerts(files: &[EfsFileRecord]) -> Vec<EncryptionAlert> {
    let encrypted: Vec<&EfsFileRecord> = files.iter().filter(|f| f.encrypted_attribute).collect();
    if encrypted.is_empty() {
        return Vec::new();
    }
    vec![EncryptionAlert {
        source: "Encrypting File System".into(),
        severity: "high".into(),
        message: format!(
            "Encrypting File System (EFS) encrypted files were found ({} flagged). Raw sector imaging of \\\\.\\X: leaves Encrypting File System (EFS) files encrypted. A logical file-level export while logged in as the owning user is required to obtain plaintext.",
            encrypted.len()
        ),
        power_off_danger: true,
    }]
}

pub fn evaluate_encryption(snapshot: &mut EncryptionSnapshot) {
    let mut alerts = Vec::new();
    for volume in &snapshot.bitlocker_volumes {
        alerts.extend(bitlocker_alerts(volume));
    }
    if let Some(vc) = &snapshot.veracrypt {
        alerts.extend(veracrypt_alerts(vc));
    }
    alerts.extend(efs_alerts(&snapshot.efs_files));
    if snapshot.status_unknown {
        alerts.push(EncryptionAlert {
            source: "Encryption query".into(),
            severity: "high".into(),
            message: "Encryption status unknown. BitLocker or related queries failed or the collector is not elevated. Treat the host as possibly encrypted.".into(),
            power_off_danger: true,
        });
    }
    snapshot.encryption_detected = alerts.iter().any(|a| a.source != "Encryption query") || snapshot.status_unknown;
    snapshot.power_off_warning = alerts.iter().any(|a| a.power_off_danger);
    snapshot.alerts = alerts;
}

pub fn key_protector_name(code: u32) -> &'static str {
    match code {
        0 => "Unknown or other protector",
        1 => "Trusted Platform Module (TPM)",
        2 => "External key",
        3 => "Numerical password (recovery password)",
        4 => "Trusted Platform Module (TPM) and Personal Identification Number (PIN)",
        5 => "Trusted Platform Module (TPM) and startup key",
        6 => "Trusted Platform Module (TPM), Personal Identification Number (PIN), and startup key",
        7 => "Public key",
        8 => "Passphrase",
        9 => "Trusted Platform Module (TPM) certificate",
        10 => "CryptoAPI Next Generation (CNG) protector",
        _ => "Unrecognized protector type",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vol(conversion: u32, protection: u32, device: bool) -> BitLockerVolumeState {
        BitLockerVolumeState {
            drive_letter: "C:".into(),
            conversion_status: conversion,
            protection_status: protection,
            encryption_method: Some("XTS-AES 128".into()),
            key_protector_types: vec![1, 3],
            hardware_encrypted: Some(false),
            device_encryption: device,
            recovery_password_exported: false,
        }
    }

    #[test]
    fn waiting_for_activation_is_flagged() {
        let v = vol(1, 0, true);
        assert_eq!(
            classify_bitlocker(&v),
            BitLockerCondition::DeviceEncryptionWaitingForActivation
        );
        let alerts = bitlocker_alerts(&v);
        assert!(alerts.iter().any(|a| a.message.contains("waiting for activation")));
        assert!(alerts.iter().any(|a| a.power_off_danger));
    }

    #[test]
    fn suspended_bitlocker_warns_not_to_power_off() {
        let v = vol(1, 0, false);
        assert_eq!(classify_bitlocker(&v), BitLockerCondition::Suspended);
        let alerts = bitlocker_alerts(&v);
        assert!(alerts.iter().any(|a| a.message.to_lowercase().contains("suspended")));
        assert!(alerts.iter().any(|a| a.message.contains("Do not power off")));
    }

    #[test]
    fn veracrypt_driver_triggers_hidden_volume_warning() {
        let state = VeraCryptState {
            veracrypt_driver_loaded: true,
            truecrypt_driver_loaded: false,
            device_objects: vec!["\\Device\\VeraCryptVolumeV".into()],
            mount_points: vec!["V:".into()],
        };
        let alerts = veracrypt_alerts(&state);
        assert!(alerts.iter().any(|a| a.message.contains("Hidden volumes")));
        assert!(alerts.iter().any(|a| a.power_off_danger));
    }

    #[test]
    fn efs_warns_raw_imaging_leaves_files_encrypted() {
        let files = vec![EfsFileRecord {
            path: "C:\\Users\\a\\secret.txt".into(),
            encrypted_attribute: true,
        }];
        let alerts = efs_alerts(&files);
        assert_eq!(alerts.len(), 1);
        assert!(alerts[0].message.contains("leaves Encrypting File System (EFS) files encrypted"));
    }

    #[test]
    fn evaluate_sets_power_off_banner() {
        let mut snap = EncryptionSnapshot {
            bitlocker_volumes: vec![vol(1, 1, false)],
            veracrypt: None,
            efs_files: vec![],
            alerts: vec![],
            encryption_detected: false,
            power_off_warning: false,
            status_unknown: false,
            notes: vec![],
        };
        evaluate_encryption(&mut snap);
        assert!(snap.encryption_detected);
        assert!(snap.power_off_warning);
    }
}
