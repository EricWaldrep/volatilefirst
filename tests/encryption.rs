use volatilefirst::core::encryption::{
    bitlocker_alerts, classify_bitlocker, efs_alerts, evaluate_encryption, veracrypt_alerts,
    BitLockerCondition, BitLockerVolumeState, EfsFileRecord, EncryptionSnapshot, VeraCryptState,
    POWER_OFF_WARNING,
};

fn volume(conversion: u32, protection: u32, device: bool) -> BitLockerVolumeState {
    BitLockerVolumeState {
        drive_letter: "C:".into(),
        conversion_status: conversion,
        protection_status: protection,
        encryption_method: None,
        key_protector_types: vec![1, 3],
        hardware_encrypted: Some(false),
        device_encryption: device,
        recovery_password_exported: false,
    }
}

#[test]
fn classifies_bitlocker_veracrypt_and_efs_alerts() {
    assert_eq!(
        classify_bitlocker(&volume(1, 0, true)),
        BitLockerCondition::DeviceEncryptionWaitingForActivation
    );
    assert_eq!(
        classify_bitlocker(&volume(1, 0, false)),
        BitLockerCondition::Suspended
    );
    let waiting = bitlocker_alerts(&volume(1, 0, true));
    assert!(waiting.iter().any(|a| a.power_off_danger));
    assert!(waiting
        .iter()
        .any(|a| a.message.contains("waiting for activation")));

    let vc = veracrypt_alerts(&VeraCryptState {
        veracrypt_driver_loaded: true,
        truecrypt_driver_loaded: true,
        device_objects: vec!["\\Device\\VeraCryptVolumeZ".into()],
        mount_points: vec!["Z:".into()],
    });
    assert!(vc.iter().any(|a| a.message.contains("hidden volumes") || a.message.contains("Hidden volumes")));

    let efs = efs_alerts(&[EfsFileRecord {
        path: "C:\\Users\\x\\a.txt".into(),
        encrypted_attribute: true,
    }]);
    assert!(efs[0].message.contains("Raw sector imaging") || efs[0].message.contains("Raw"));

    let mut snap = EncryptionSnapshot {
        bitlocker_volumes: vec![volume(1, 1, false)],
        veracrypt: None,
        efs_files: vec![],
        alerts: vec![],
        encryption_detected: false,
        power_off_warning: false,
        status_unknown: false,
        notes: vec![],
    };
    evaluate_encryption(&mut snap);
    assert!(snap.power_off_warning);
    assert_eq!(POWER_OFF_WARNING, "DO NOT POWER OFF OR REBOOT THIS MACHINE");
}
