//! Deterministic mock host used by order-of-volatility tests.

use super::{CollectOptions, HostPlatform, ImageSource, ImageSourceKind};
use crate::core::encryption::{BitLockerVolumeState, EncryptionSnapshot, VeraCryptState};
use crate::core::imager::{image_file, ImageRequest, ImagingReport};
use crate::core::phases::Phase2Step;
use crate::core::ram::{
    DiscoveredPlugin, LaunchResult, SignatureStatus, SignatureVerifier,
};
use crate::core::types::{
    HardwareIdentity, PreflightSnapshot, ProcessRecord, VolatileSnapshot, VolumeFsInfo,
    VolumeMapping,
};
use crate::error::{Result, VfError};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

pub struct MockPlatform {
    pub steps: Mutex<Vec<String>>,
    pub hvci_active: bool,
    pub encryption: EncryptionSnapshot,
    pub system_root: PathBuf,
    pub exe: PathBuf,
}

impl MockPlatform {
    pub fn new(exe: PathBuf) -> Self {
        Self {
            steps: Mutex::new(Vec::new()),
            hvci_active: true,
            encryption: EncryptionSnapshot {
                bitlocker_volumes: vec![BitLockerVolumeState {
                    drive_letter: "C:".into(),
                    conversion_status: 1,
                    protection_status: 0,
                    encryption_method: Some("XTS-AES 128".into()),
                    key_protector_types: vec![1],
                    hardware_encrypted: Some(false),
                    device_encryption: true,
                    recovery_password_exported: false,
                }],
                veracrypt: Some(VeraCryptState {
                    veracrypt_driver_loaded: false,
                    truecrypt_driver_loaded: false,
                    device_objects: vec![],
                    mount_points: vec![],
                }),
                efs_files: vec![],
                alerts: vec![],
                encryption_detected: false,
                power_off_warning: false,
                status_unknown: false,
                notes: vec![],
            },
            system_root: PathBuf::from("/"),
            exe,
        }
    }

    fn record(&self, step: &str) {
        self.steps.lock().unwrap().push(step.to_string());
    }
}

impl SignatureVerifier for MockPlatform {
    fn verify(&self, _path: &Path) -> SignatureStatus {
        SignatureStatus::Valid
    }
}

impl crate::core::ram::PluginLauncher for MockPlatform {
    fn launch(&self, plugin: &DiscoveredPlugin, output_dir: &Path) -> Result<LaunchResult> {
        self.record("ram-launch");
        let out = output_dir.join("memory.raw");
        std::fs::write(&out, format!("mock-ram-{}", plugin.file_name)).map_err(|e| VfError::io_path(&out, e))?;
        Ok(LaunchResult {
            exit_code: 0,
            output_artifact: Some(out),
            notes: vec!["mock launch".into()],
        })
    }
}

impl HostPlatform for MockPlatform {
    fn platform_name(&self) -> &'static str {
        "mock"
    }

    fn preflight(&self) -> Result<PreflightSnapshot> {
        self.record("phase0");
        Ok(PreflightSnapshot {
            utc_clock: crate::core::timeutil::utc_now_iso8601(),
            local_time_zone: "UTC".into(),
            local_time_zone_name: "UTC".into(),
            utc_offset_minutes: 0,
            daylight_saving_active: false,
            physical_memory_bytes: Some(8 * 1024 * 1024 * 1024),
            monotonic_uptime_seconds: 42,
            os_name: "MockOS".into(),
            os_version: "1".into(),
            os_build: "1".into(),
            current_user: "mock".into(),
            elevated: true,
            privilege_summary: "elevated mock".into(),
            device_guard_available: true,
            security_services_running: vec![2],
            hvci_active: self.hvci_active,
            hvci_note: "mock hvci".into(),
            platform: "mock".into(),
        })
    }

    fn collect_phase2_step(
        &self,
        step: Phase2Step,
        snapshot: &mut VolatileSnapshot,
        options: &CollectOptions,
    ) -> Result<()> {
        self.record(step.as_str());
        match step {
            Phase2Step::Processes => {
                snapshot.processes.push(ProcessRecord {
                    pid: 4,
                    parent_pid: 0,
                    image_path: "mock.exe".into(),
                    command_line: "mock.exe".into(),
                    start_time_utc: None,
                    start_time_raw: None,
                    user: "mock".into(),
                    session_id: Some(1),
                    integrity_level: "high".into(),
                    modules: vec![],
                    handles: vec![],
                    handle_count: 0,
                });
            }
            Phase2Step::Volumes => {
                snapshot.volumes.push(VolumeMapping {
                    volume_name: "mockvol".into(),
                    dos_device: "X:".into(),
                    mount_points: vec!["X:\\".into()],
                });
            }
            Phase2Step::Clipboard => {
                snapshot.clipboard_captured = options.capture_clipboard;
                snapshot.clipboard_text = Some("clip".into());
            }
            Phase2Step::DiskBackedHashes => {
                snapshot.notes.push("disk hashes last".into());
            }
            _ => {}
        }
        Ok(())
    }

    fn detect_encryption_preliminary(&self, _options: &CollectOptions) -> Result<EncryptionSnapshot> {
        self.record("phase0-encryption");
        Ok(self.encryption.clone())
    }

    fn detect_encryption(&self, options: &CollectOptions) -> Result<EncryptionSnapshot> {
        self.record("phase3");
        self.record("efs-scan");
        if options.export_efs {
            self.record("efs-export");
        }
        Ok(self.encryption.clone())
    }

    fn list_image_sources(&self, requested: &[String], _destination: &Path) -> Result<Vec<ImageSource>> {
        Ok(requested
            .iter()
            .map(|s| ImageSource {
                label: s.clone(),
                path: PathBuf::from(s),
                kind: ImageSourceKind::File,
            })
            .collect())
    }

    fn list_existing_vss(&self) -> Result<Vec<ImageSource>> {
        Ok(vec![])
    }

    fn image_source(
        &self,
        source: &ImageSource,
        dest_dir: &Path,
        dest_stem: &str,
        segment_size: Option<u64>,
        fs_info: &VolumeFsInfo,
    ) -> Result<ImagingReport> {
        self.record("phase4-image");
        image_file(
            &source.path,
            &ImageRequest {
                source_label: source.label.clone(),
                dest_dir: dest_dir.to_path_buf(),
                dest_stem: dest_stem.to_string(),
                segment_size,
                block_size: 4096,
                file_system: fs_info.file_system.clone(),
                free_bytes: fs_info.free_bytes,
            },
        )
    }

    fn system_drive_root(&self) -> PathBuf {
        self.system_root.clone()
    }

    fn same_drive(&self, _path: &Path, _system_root: &Path) -> bool {
        false
    }

    fn volume_fs_info(&self, path: &Path) -> VolumeFsInfo {
        VolumeFsInfo {
            path: path.display().to_string(),
            file_system: Some("exFAT".into()),
            capacity_bytes: Some(64 * 1024 * 1024 * 1024),
            free_bytes: Some(32 * 1024 * 1024 * 1024),
            volume_label: Some("USB".into()),
            volume_serial: Some("MOCKSERIAL".into()),
            drive_type: Some("removable".into()),
            volume_model: Some("Mock USB".into()),
            recognized_root: true,
            internal_fixed: false,
            removable: true,
            network: false,
        }
    }

    fn hardware_identity(&self) -> HardwareIdentity {
        HardwareIdentity {
            manufacturer: Some("MockVendor".into()),
            model: Some("MockModel".into()),
            serial_number: Some("MOCK123".into()),
            bios_serial: Some("BIOS123".into()),
        }
    }

    fn current_exe(&self) -> PathBuf {
        self.exe.clone()
    }

    fn code_integrity_events(&self) -> Vec<String> {
        vec![]
    }

    fn ftk_imager_path(&self, _plugins_dir: &Path) -> Option<PathBuf> {
        None
    }

    fn run_ftk_imager(&self, _imager: &Path, _source: &ImageSource, _dest_dir: &Path) -> Result<PathBuf> {
        Err(VfError::msg("Forensic Toolkit (FTK) Imager is not present in the mock platform"))
    }
}
