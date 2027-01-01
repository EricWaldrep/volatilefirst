//! Live BitLocker, VeraCrypt, TrueCrypt, and Encrypting File System (EFS) detection.

use super::to_wide;
use crate::core::encryption::{
    BitLockerVolumeState, EfsFileRecord, EncryptionSnapshot, VeraCryptState,
};
use crate::core::fsutil::{create_new_file, write_new_text};
use crate::core::recovery::{persist_recovery_passwords, RecoveryPasswordRecord};
use crate::error::{Result, VfError};
use crate::platform::CollectOptions;
use serde::Deserialize;
use std::io::copy;
use std::path::Path;
use std::process::Command;
use walkdir::WalkDir;
use windows::Win32::Storage::FileSystem::{
    GetFileAttributesW, FILE_ATTRIBUTE_ENCRYPTED, INVALID_FILE_ATTRIBUTES,
};
use wmi::{COMLibrary, WMIConnection};

#[derive(Debug, Deserialize)]
struct BitLockerLiveRow {
    #[serde(rename = "DriveLetter")]
    drive_letter: Option<String>,
    #[serde(rename = "ConversionStatus")]
    conversion_status: Option<u32>,
    #[serde(rename = "ProtectionStatus")]
    protection_status: Option<u32>,
    #[serde(rename = "KeyProtectorTypes")]
    key_protector_types: Option<Vec<u32>>,
    #[serde(rename = "EncryptionMethod")]
    encryption_method: Option<String>,
}

pub fn detect_encryption_preliminary(options: &CollectOptions) -> Result<EncryptionSnapshot> {
    let mut snapshot = EncryptionSnapshot::default();
    match query_bitlocker(false, Path::new("")) {
        Ok(volumes) => snapshot.bitlocker_volumes = volumes,
        Err(err) => {
            snapshot.status_unknown = true;
            snapshot.notes.push(format!(
                "Encryption status unknown. BitLocker query failed: {err}"
            ));
        }
    }
    snapshot.veracrypt = Some(detect_veracrypt());
    snapshot.notes.push(
        "Phase 0 preliminary encryption query checked BitLocker and VeraCrypt only. Encrypting File System (EFS) scanning is deferred until after Random Access Memory (RAM) capture.".into(),
    );
    let _ = options;
    Ok(snapshot)
}

pub fn detect_encryption(options: &CollectOptions) -> Result<EncryptionSnapshot> {
    let mut snapshot = EncryptionSnapshot::default();
    match query_bitlocker(
        options.include_bitlocker_recovery_passwords,
        &options.output_dir,
    ) {
        Ok(volumes) => snapshot.bitlocker_volumes = volumes,
        Err(err) => {
            snapshot.status_unknown = true;
            snapshot.notes.push(format!(
                "Encryption status unknown. BitLocker query failed: {err}"
            ));
        }
    }
    snapshot.veracrypt = Some(detect_veracrypt());
    snapshot.efs_files = scan_efs();
    if options.export_efs {
        let export_errors = export_efs(&snapshot.efs_files, &options.output_dir)?;
        snapshot.notes.push(
            "Encrypting File System (EFS) logical export was requested and attempted after Random Access Memory (RAM) capture.".into(),
        );
        snapshot.notes.extend(export_errors);
    } else {
        snapshot.notes.push(
            "Encrypting File System (EFS) logical export was not requested. Raw sector imaging leaves Encrypting File System (EFS) files encrypted.".into(),
        );
    }
    if options.include_bitlocker_recovery_passwords {
        snapshot.notes.push(
            "BitLocker recovery password export was requested. Passwords are written only when real recovery password data is retrieved.".into(),
        );
    } else {
        snapshot.notes.push(
            "BitLocker recovery passwords were not exported. Pass --include-bitlocker-recovery-passwords only when legal authority and handling procedures allow it.".into(),
        );
    }
    Ok(snapshot)
}

fn query_bitlocker(include_recovery: bool, output_dir: &Path) -> Result<Vec<BitLockerVolumeState>> {
    let script = r#"
$ErrorActionPreference = 'Stop'
$vols = @(Get-CimInstance -Namespace 'root/cimv2/Security/MicrosoftVolumeEncryption' -ClassName Win32_EncryptableVolume)
$rows = foreach ($v in $vols) {
  $c = Invoke-CimMethod -InputObject $v -MethodName GetConversionStatus
  $p = Invoke-CimMethod -InputObject $v -MethodName GetProtectionStatus
  $k = Invoke-CimMethod -InputObject $v -MethodName GetKeyProtectors
  $types = @()
  foreach ($id in @($k.VolumeKeyProtectorID)) {
    if (-not $id) { continue }
    $t = Invoke-CimMethod -InputObject $v -MethodName GetKeyProtectorType -Arguments @{ VolumeKeyProtectorID = $id }
    $types += [uint32]$t.KeyProtectorType
  }
  $method = $null
  try {
    $m = Invoke-CimMethod -InputObject $v -MethodName GetEncryptionMethod
    $method = [string]$m.EncryptionMethod
  } catch {}
  [pscustomobject]@{
    DriveLetter = [string]$v.DriveLetter
    ConversionStatus = [uint32]$c.ConversionStatus
    ProtectionStatus = [uint32]$p.ProtectionStatus
    KeyProtectorTypes = @($types)
    EncryptionMethod = $method
  }
}
if (-not $rows) { '[]' } else { @($rows) | ConvertTo-Json -Compress -Depth 4 }
"#;
    let output = Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .output()
        .map_err(|e| VfError::msg(format!("PowerShell BitLocker query failed: {e}")))?;
    if !output.status.success() {
        return Err(VfError::msg(format!(
            "PowerShell BitLocker query exited unsuccessfully: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(VfError::msg(
            "PowerShell BitLocker query returned no output.",
        ));
    }
    let rows: Vec<BitLockerLiveRow> = if trimmed.starts_with('[') {
        serde_json::from_str(trimmed).map_err(|e| {
            VfError::msg(format!(
                "BitLocker query returned malformed JavaScript Object Notation (JSON): {e}"
            ))
        })?
    } else {
        serde_json::from_str::<BitLockerLiveRow>(trimmed)
            .map(|row| vec![row])
            .map_err(|e| {
                VfError::msg(format!(
                    "BitLocker query returned unparseable output: {e}"
                ))
            })?
    };
    if rows.is_empty() {
        return Err(VfError::msg(
            "BitLocker query succeeded but returned no volumes. Encryption status unknown.",
        ));
    }
    let mut volumes: Vec<BitLockerVolumeState> = rows
        .into_iter()
        .map(|row| {
            let conversion = row.conversion_status.unwrap_or(99);
            let protection = row.protection_status.unwrap_or(2);
            BitLockerVolumeState {
                drive_letter: row.drive_letter.unwrap_or_default(),
                conversion_status: conversion,
                protection_status: protection,
                encryption_method: row.encryption_method,
                key_protector_types: row.key_protector_types.unwrap_or_default(),
                hardware_encrypted: None,
                device_encryption: conversion == 1 && protection == 0,
                recovery_password_exported: false,
            }
        })
        .collect();
    if include_recovery {
        export_recovery_passwords(&mut volumes, output_dir)?;
    }
    Ok(volumes)
}

fn export_recovery_passwords(volumes: &mut [BitLockerVolumeState], output_dir: &Path) -> Result<()> {
    let mut records = Vec::new();
    for volume in volumes.iter() {
        if volume.drive_letter.is_empty() {
            continue;
        }
        let script = format!(
            "$v = Get-BitLockerVolume -MountPoint '{}'; if ($v -and $v.KeyProtector) {{ ($v.KeyProtector | Where-Object {{ $_.KeyProtectorType -eq 'RecoveryPassword' }} | ForEach-Object {{ $_.RecoveryPassword }}) -join ',' }}",
            volume.drive_letter.replace('\'', "''")
        );
        if let Ok(output) = Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", &script])
            .output()
        {
            if output.status.success() {
                let text = String::from_utf8_lossy(&output.stdout);
                for password in text.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    records.push(RecoveryPasswordRecord {
                        drive_letter: volume.drive_letter.clone(),
                        password: password.to_string(),
                    });
                }
            }
        }
    }
    let outcome = persist_recovery_passwords(output_dir, &records)?;
    for volume in volumes.iter_mut() {
        volume.recovery_password_exported = outcome.exported
            && records
                .iter()
                .any(|record| record.drive_letter == volume.drive_letter);
    }
    let _ = outcome;
    Ok(())
}

fn detect_veracrypt() -> VeraCryptState {
    let mut state = VeraCryptState {
        veracrypt_driver_loaded: driver_running("veracrypt"),
        truecrypt_driver_loaded: driver_running("truecrypt"),
        device_objects: Vec::new(),
        mount_points: Vec::new(),
    };
    for i in 0..16 {
        let letter = (b'A' + i) as char;
        let device = format!("VeraCryptVolume{letter}");
        if query_dos_exists(&device) {
            state.device_objects.push(format!("\\Device\\{device}"));
            state.mount_points.push(format!("{letter}:"));
        }
        let tc = format!("TrueCryptVolume{letter}");
        if query_dos_exists(&tc) {
            state.device_objects.push(format!("\\Device\\{tc}"));
        }
    }
    state
}

fn driver_running(name: &str) -> bool {
    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct Driver {
        name: Option<String>,
        state: Option<String>,
        path_name: Option<String>,
    }
    if let Ok(com) = COMLibrary::new() {
        if let Ok(con) = WMIConnection::new(com) {
            if let Ok(rows) =
                con.raw_query::<Driver>("SELECT Name, State, PathName FROM Win32_SystemDriver")
            {
                return rows.into_iter().any(|d| {
                    let hay = format!(
                        "{} {}",
                        d.name.unwrap_or_default(),
                        d.path_name.unwrap_or_default()
                    )
                    .to_ascii_lowercase();
                    hay.contains(name)
                        && d.state
                            .unwrap_or_default()
                            .eq_ignore_ascii_case("Running")
                });
            }
        }
    }
    false
}

fn query_dos_exists(device: &str) -> bool {
    use windows::Win32::Storage::FileSystem::QueryDosDeviceW;
    let wide = to_wide(device);
    let mut buf = [0u16; 512];
    let n = unsafe { QueryDosDeviceW(windows::core::PCWSTR(wide.as_ptr()), Some(&mut buf)) };
    n > 0
}

fn scan_efs() -> Vec<EfsFileRecord> {
    let mut files = Vec::new();
    let users = Path::new("C:\\Users");
    if !users.exists() {
        return files;
    }
    for entry in WalkDir::new(users).max_depth(6).into_iter().flatten() {
        if !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path();
        if is_encrypted(path) {
            files.push(EfsFileRecord {
                path: path.display().to_string(),
                encrypted_attribute: true,
            });
        }
        if files.len() >= 5000 {
            break;
        }
    }
    files
}

fn is_encrypted(path: &Path) -> bool {
    let wide = to_wide(&path.to_string_lossy());
    let attrs = unsafe { GetFileAttributesW(windows::core::PCWSTR(wide.as_ptr())) };
    attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_ENCRYPTED.0) != 0
}

fn export_efs(files: &[EfsFileRecord], output_dir: &Path) -> Result<Vec<String>> {
    let dest_root = output_dir.join("encryption").join("efs-export");
    let mut notes = Vec::new();
    std::fs::create_dir_all(&dest_root).map_err(|e| VfError::io_path(&dest_root, e))?;
    let mut mapping = String::from("export_name,original_path,sha256,error\n");
    for (index, file) in files.iter().enumerate() {
        let src = Path::new(&file.path);
        let name = format!("{index:05}.bin");
        let dest = dest_root.join(&name);
        match copy_exclusive(src, &dest) {
            Ok(_) => match crate::core::hash::sha256_file(&dest) {
                Ok(hash) => mapping.push_str(&format!("{name},{},{hash},\n", file.path.replace(',', ";"))),
                Err(err) => {
                    mapping.push_str(&format!("{name},{},,hash-failed\n", file.path.replace(',', ";")));
                    notes.push(format!("Encrypting File System (EFS) hash failed for {}: {err}", file.path));
                }
            },
            Err(err) => {
                mapping.push_str(&format!("{name},{},,copy-failed\n", file.path.replace(',', ";")));
                notes.push(format!(
                    "Encrypting File System (EFS) copy failed for {}: {err}",
                    file.path
                ));
            }
        }
    }
    let map_path = dest_root.join("efs-original-path-map.csv");
    write_new_text(&map_path, &mapping)?;
    Ok(notes)
}

fn copy_exclusive(src: &Path, dest: &Path) -> Result<()> {
    let mut input = std::fs::File::open(src).map_err(|e| VfError::io_path(src, e))?;
    let mut output = create_new_file(dest)?;
    copy(&mut input, &mut output).map_err(|e| VfError::io_path(dest, e))?;
    output.sync_all().map_err(|e| VfError::io_path(dest, e))?;
    Ok(())
}
