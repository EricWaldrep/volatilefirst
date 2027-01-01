//! Order-of-volatility collection runner.

use crate::core::case_summary::{render_case_summary, CaseSummaryInput};
use crate::core::encryption::{evaluate_encryption, EncryptionSnapshot, POWER_OFF_WARNING};
use crate::core::hash::sha256_file;
use crate::core::imager::{is_fat32, FAT32_MAX_FILE_BYTES};
use crate::core::log::CollectionLog;
use crate::core::manifest::{
    build_manifest, write_json_artifact, write_manifest_files, write_text_artifact,
    AcquisitionHashLedger,
};
use crate::core::paths::{
    default_plugins_dir, enforce_destination_inspection, enforce_output_policy,
    refuse_nonempty_output, DestinationInspection,
};
use crate::core::phases::{Phase, Phase2Step};
use crate::core::ram::{orchestrate_ram_capture, RamCaptureReport};
use crate::core::swgde::SwgdeAcquisitionMetadata;
use crate::core::timeutil::utc_now_iso8601;
use crate::core::types::{CollectionEvent, PreflightSnapshot, VolatileSnapshot};
use crate::error::{Result, VfError};
use crate::platform::{CollectOptions, HostPlatform};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

pub const EXIT_OK: i32 = 0;
pub const EXIT_ERROR: i32 = 1;
pub const EXIT_INCOMPLETE: i32 = 2;
pub const EXIT_HASH_MISMATCH: i32 = 3;
pub const EXIT_CANCELLED: i32 = 4;

#[derive(Clone, Default)]
pub struct CollectionHooks {
    pub progress: Option<Arc<dyn Fn(&str) + Send + Sync>>,
    pub cancel: Option<Arc<AtomicBool>>,
    pub on_encryption: Option<Arc<dyn Fn(&EncryptionSnapshot) + Send + Sync>>,
}

#[derive(Debug, Clone)]
pub struct CollectionConfig {
    pub output_dir: PathBuf,
    pub plugins_dir: Option<PathBuf>,
    pub examiner: String,
    pub case_id: String,
    pub legal_authority: Option<String>,
    pub agency: Option<String>,
    pub location: Option<String>,
    pub exhibit_id: Option<String>,
    pub reference_clock_note: Option<String>,
    pub reference_clock_offset_seconds: Option<i64>,
    pub custody_transferred_from: Option<String>,
    pub custody_transferred_to: Option<String>,
    pub custody_transfer_utc: Option<String>,
    pub custody_transfer_notes: Option<String>,
    pub capture_clipboard: bool,
    pub image_volumes: bool,
    pub image_sources: Vec<String>,
    pub segment_size: Option<u64>,
    pub existing_vss: bool,
    pub export_efs: bool,
    pub ftk_e01: bool,
    pub allow_system_drive_output: bool,
    pub include_bitlocker_recovery_passwords: bool,
    pub echo_log: bool,
}

impl Default for CollectionConfig {
    fn default() -> Self {
        Self {
            output_dir: PathBuf::from("."),
            plugins_dir: None,
            examiner: String::new(),
            case_id: String::new(),
            legal_authority: None,
            agency: None,
            location: None,
            exhibit_id: None,
            reference_clock_note: None,
            reference_clock_offset_seconds: None,
            custody_transferred_from: None,
            custody_transferred_to: None,
            custody_transfer_utc: None,
            custody_transfer_notes: None,
            capture_clipboard: false,
            image_volumes: false,
            image_sources: Vec::new(),
            segment_size: None,
            existing_vss: false,
            export_efs: false,
            ftk_e01: false,
            allow_system_drive_output: false,
            include_bitlocker_recovery_passwords: false,
            echo_log: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CollectionReport {
    pub started_utc: String,
    pub ended_utc: String,
    pub output_dir: PathBuf,
    pub phase_events: Vec<CollectionEvent>,
    pub phase2_steps: Vec<String>,
    pub preflight: PreflightSnapshot,
    pub ram: RamCaptureReport,
    pub encryption: EncryptionSnapshot,
    pub imaging_performed: bool,
    pub power_off_warning: bool,
    pub incomplete_items: Vec<String>,
    pub system_drive_override: bool,
    pub hash_mismatch: bool,
    pub cancelled: bool,
    pub exit_code: i32,
}

pub fn run_collection(
    config: &CollectionConfig,
    platform: &dyn HostPlatform,
) -> Result<CollectionReport> {
    run_collection_with_hooks(config, platform, &CollectionHooks::default())
}

pub fn run_collection_with_hooks(
    config: &CollectionConfig,
    platform: &dyn HostPlatform,
    hooks: &CollectionHooks,
) -> Result<CollectionReport> {
    require_identity(config)?;
    if config.ftk_e01 && !config.image_volumes && config.image_sources.is_empty() {
        return Err(VfError::msg(
            "--ftk-e01 requires --image-volumes with explicit --image-source values, or at least one --image-source.",
        ));
    }
    if config.image_volumes && config.image_sources.is_empty() {
        return Err(VfError::msg(
            "--image-volumes requires explicit --image-source volume letters. VolatileFirst does not image every drive from C: to Z:.",
        ));
    }

    let started = utc_now_iso8601();
    let system_root = platform.system_drive_root();
    let decision = enforce_output_policy(
        &config.output_dir,
        &system_root,
        config.allow_system_drive_output,
        None,
        |path, root| platform.same_drive(path, root),
    )?;
    let dest_info = platform.volume_fs_info(&decision.resolved);
    let inspection = DestinationInspection {
        drive_type: dest_info.drive_type.clone(),
        recognized_root: dest_info.recognized_root,
        internal_fixed: dest_info.internal_fixed,
        removable: dest_info.removable,
        network: dest_info.network,
        file_system: dest_info.file_system.clone(),
        free_bytes: dest_info.free_bytes,
        capacity_bytes: dest_info.capacity_bytes,
    };
    enforce_destination_inspection(
        &decision.resolved,
        &inspection,
        config.allow_system_drive_output,
    )?;
    refuse_nonempty_output(&decision.resolved)?;
    let preflight_preview = platform.preflight()?;
    if is_fat32(dest_info.file_system.as_deref()) {
        if let Some(ram_bytes) = preflight_preview.physical_memory_bytes {
            if ram_bytes > FAT32_MAX_FILE_BYTES {
                return Err(VfError::msg(format!(
                    "Random Access Memory (RAM) capture to File Allocation Table 32-bit (FAT32) is refused because physical memory ({ram_bytes} bytes) exceeds the 4 gigabyte (GB) FAT32 file size limit. Use New Technology File System (NTFS) or Extended File Allocation Table (exFAT)."
                )));
            }
        }
    }
    if let (Some(free), Some(ram_bytes)) = (dest_info.free_bytes, preflight_preview.physical_memory_bytes) {
        if free < ram_bytes {
            return Err(VfError::msg(format!(
                "Destination free space ({free} bytes) is smaller than physical memory ({ram_bytes} bytes). Random Access Memory (RAM) capture is refused before any output folder is created."
            )));
        }
    }
    if config.image_volumes || !config.image_sources.is_empty() {
        platform.list_image_sources(&config.image_sources, &decision.resolved)?;
    }
    fs::create_dir_all(&decision.resolved).map_err(|e| VfError::io_path(&decision.resolved, e))?;

    let log_path = decision.resolved.join("collection.log");
    let log = CollectionLog::create(&log_path, config.echo_log)?;
    progress(hooks, "Destination policy passed. Collection folder created.");
    if decision.override_used {
        log.warn(&format!(
            "WARNING: --allow-system-drive-output is active. Collection output is being written to the target operating system drive at {}.",
            decision.resolved.display()
        ))?;
    } else {
        log.info("Output path passed the zero-target-write policy check.")?;
    }
    log.info(&format!(
        "Destination file system: {:?}; drive type: {:?}; free: {:?}; serial: {:?}",
        dest_info.file_system, dest_info.drive_type, dest_info.free_bytes, dest_info.volume_serial
    ))?;

    let exe = platform.current_exe();
    let plugins_dir = config
        .plugins_dir
        .clone()
        .unwrap_or_else(|| default_plugins_dir(&exe));
    log.info(&format!("Plug-in folder: {}", plugins_dir.display()))?;

    let mut ledger = AcquisitionHashLedger::default();
    let mut events = Vec::new();
    let mut phase2_steps = Vec::new();
    let mut incomplete_items = Vec::new();
    let output_dir = decision.resolved.clone();
    let result = (|| -> Result<CollectionReport> {
        check_cancel(hooks)?;

        record_phase(&mut events, Phase::Phase0Preflight, "start");
        log.action("Phase 0: read-only pre-flight started. No Random Access Memory (RAM) driver has been loaded.")?;
        progress(hooks, "Phase 0: read-only pre-flight.");
        let preflight = preflight_preview.clone();
        if !preflight.elevated {
            log.warn("WARNING: VolatileFirst is not running elevated as Administrator. Encryption queries and some collectors may fail.")?;
            incomplete_items.push("Elevation: collector is not running as Administrator".into());
        }
        write_json_artifact(
            &decision.resolved,
            "phase0-preflight.json",
            &preflight,
            &mut ledger,
        )?;
        log.info(&format!(
            "Phase 0 complete. Hypervisor-Protected Code Integrity (HVCI) active: {}. {}",
            preflight.hvci_active, preflight.hvci_note
        ))?;

        let options = CollectOptions {
            capture_clipboard: config.capture_clipboard,
            export_efs: config.export_efs,
            include_bitlocker_recovery_passwords: config.include_bitlocker_recovery_passwords,
            output_dir: decision.resolved.clone(),
        };
        let preliminary_options = CollectOptions {
            capture_clipboard: false,
            export_efs: false,
            include_bitlocker_recovery_passwords: false,
            output_dir: decision.resolved.clone(),
        };
        let mut preliminary = platform.detect_encryption_preliminary(&preliminary_options).unwrap_or_else(|err| {
            let mut snap = EncryptionSnapshot::default();
            snap.status_unknown = true;
            snap.notes.push(format!("Preliminary encryption query failed: {err}"));
            snap
        });
        evaluate_encryption(&mut preliminary);
        if preliminary.power_off_warning || preliminary.status_unknown {
            notify_encryption(hooks, &preliminary);
            log.warn("Preliminary encryption notice: treat this host as possibly encrypted until Phase 3 confirms status.")?;
            log.warn(POWER_OFF_WARNING)?;
        }
        record_phase(&mut events, Phase::Phase0Preflight, "complete");

        check_cancel(hooks)?;
        record_phase(&mut events, Phase::Phase1Ram, "start");
        log.action("Phase 1: Random Access Memory (RAM) capture started before any disk hashing.")?;
        progress(hooks, "Phase 1: Random Access Memory (RAM) capture.");
        log.info("Phase 1 destination free-space and File Allocation Table 32-bit (FAT32) checks already passed before the case folder was created.")?;
        let ram_dir = decision.resolved.join("ram");
        fs::create_dir_all(&ram_dir).map_err(|e| VfError::io_path(&ram_dir, e))?;
        let ram = orchestrate_ram_capture(
            &plugins_dir,
            &ram_dir,
            preflight.hvci_active,
            platform,
            platform,
            Vec::new(),
        );
        for warning in &ram.warnings {
            log.warn(warning)?;
        }
        for attempt in &ram.attempts {
            log.info(&format!(
                "Random Access Memory (RAM) plug-in attempt: {} sha256={} publisher={:?} version={:?} launched={} exit={:?} success={}",
                attempt.path.display(),
                attempt.sha256,
                attempt.publisher_subject,
                attempt.file_version,
                attempt.launched,
                attempt.exit_code,
                attempt.success
            ))?;
            if let Some(artifact) = &attempt.output_artifact {
                if artifact.exists() {
                    match ledger.record_file(&decision.resolved, artifact) {
                        Ok(_) => {
                            let rel = artifact
                                .strip_prefix(&decision.resolved)
                                .unwrap_or(artifact)
                                .to_string_lossy()
                                .replace('\\', "/");
                            ledger.record_hash_with_method(
                                &rel,
                                ledger.acquisition_hash(&rel).cloned().unwrap_or_default(),
                                "post-write-third-party-ram",
                            );
                        }
                        Err(err) => {
                            incomplete_items.push(format!("Random Access Memory (RAM) hash: {err}"));
                            ledger.mark_incomplete(
                                "ram/plugin-report.json",
                                format!("Failed to hash Random Access Memory (RAM) output: {err}"),
                            );
                        }
                    }
                }
            }
        }
        if !ram.captured {
            incomplete_items.push("Random Access Memory (RAM) image".into());
            ledger.mark_incomplete(
                "ram/plugin-report.json",
                "Random Access Memory (RAM) capture did not complete",
            );
            log.warn("Phase 1 did not produce a memory image. Continuing to Phase 2.")?;
        }
        write_json_artifact(
            &decision.resolved,
            "ram/plugin-report.json",
            &ram,
            &mut ledger,
        )?;
        let code_integrity = platform.code_integrity_events();
        write_json_artifact(
            &decision.resolved,
            "ram/code-integrity-events.json",
            &code_integrity,
            &mut ledger,
        )?;
        log.info("Microsoft-Windows-CodeIntegrity/Operational events were collected after Random Access Memory (RAM) capture.")?;
        record_phase(&mut events, Phase::Phase1Ram, "complete");

        let self_sha256 = match sha256_file(&exe) {
            Ok(hash) => hash,
            Err(err) => {
                log.warn(&format!("Unable to hash the collector binary after Random Access Memory (RAM) capture: {err}"))?;
                "unavailable".into()
            }
        };
        log.info(&format!(
            "VolatileFirst self Secure Hash Algorithm 256-bit (SHA-256), recorded after Phase 1 so Random Access Memory (RAM) capture remains first before collector-binary hashing: {self_sha256}"
        ))?;

        check_cancel(hooks)?;
        record_phase(&mut events, Phase::Phase2Volatile, "start");
        log.action("Phase 2: native read-only volatile collection started in order-of-volatility guidance.")?;
        progress(hooks, "Phase 2: volatile collection.");
        let mut volatile = VolatileSnapshot::default();
        for step in Phase2Step::all_in_order() {
            check_cancel(hooks)?;
            if step == Phase2Step::Clipboard && !config.capture_clipboard {
                log.info("Clipboard capture skipped (privacy default is off).")?;
                continue;
            }
            log.action(&format!("Phase 2 step: {}", step.as_str()))?;
            match platform.collect_phase2_step(step, &mut volatile, &options) {
                Ok(()) => phase2_steps.push(step.as_str().to_string()),
                Err(err) => {
                    let note = format!("Phase 2 step {} failed: {err}", step.as_str());
                    volatile.collector_errors.push(note.clone());
                    incomplete_items.push(note.clone());
                    log.error(&note)?;
                }
            }
        }
        for err in &volatile.collector_errors {
            incomplete_items.push(err.clone());
            log.warn(err)?;
        }
        write_phase2_artifacts(&decision.resolved, &volatile, &mut ledger)?;
        record_phase(&mut events, Phase::Phase2Volatile, "complete");

        check_cancel(hooks)?;
        record_phase(&mut events, Phase::Phase3Encryption, "start");
        log.action("Phase 3: live read-only encryption detection started.")?;
        progress(hooks, "Phase 3: encryption detection.");
        let mut encryption = match platform.detect_encryption(&options) {
            Ok(snap) => snap,
            Err(err) => {
                let mut snap = EncryptionSnapshot::default();
                snap.status_unknown = true;
                snap.notes.push(format!("Encryption detection failed: {err}"));
                snap
            }
        };
        evaluate_encryption(&mut encryption);
        write_json_artifact(
            &decision.resolved,
            "encryption/encryption.json",
            &encryption,
            &mut ledger,
        )?;
        record_tree_files(&decision.resolved, &decision.resolved.join("encryption"), &mut ledger, &mut incomplete_items)?;
        if encryption.status_unknown {
            incomplete_items.push("Encryption status unknown".into());
            ledger.mark_incomplete("encryption/encryption.json", "Encryption status unknown");
        }
        if encryption
            .notes
            .iter()
            .any(|note| note.contains("copy failed") || note.contains("hash failed"))
        {
            incomplete_items.push("Encrypting File System (EFS) export incomplete".into());
        }
        if config.include_bitlocker_recovery_passwords
            && encryption
                .bitlocker_volumes
                .iter()
                .all(|volume| !volume.recovery_password_exported)
        {
            incomplete_items.push(
                "BitLocker recovery password export requested but no recovery password data was written"
                    .into(),
            );
        }
        if encryption.power_off_warning {
            notify_encryption(hooks, &encryption);
            log.warn(POWER_OFF_WARNING)?;
            for alert in &encryption.alerts {
                log.warn(&format!("{}: {}", alert.source, alert.message))?;
            }
            eprintln!("\n**********************************************");
            eprintln!("{POWER_OFF_WARNING}");
            eprintln!("**********************************************\n");
        } else {
            log.info("No encryption alerts were raised.")?;
        }
        record_phase(&mut events, Phase::Phase3Encryption, "complete");

        check_cancel(hooks)?;
        record_phase(&mut events, Phase::Phase4Imaging, "start");
        log.action("Phase 4: conditional read-only decrypted logical volume imaging.")?;
        progress(hooks, "Phase 4: optional imaging.");
        write_json_artifact(
            &decision.resolved,
            "phase4-destination.json",
            &dest_info,
            &mut ledger,
        )?;
        let mut imaging_performed = false;
        let mut imaging_notes = Vec::new();
        if config.image_volumes || !config.image_sources.is_empty() {
            imaging_performed = true;
            let sources = platform.list_image_sources(&config.image_sources, &decision.resolved)?;
            let image_dir = decision.resolved.join("images");
            fs::create_dir_all(&image_dir).map_err(|e| VfError::io_path(&image_dir, e))?;
            for source in sources {
                log.action(&format!("Imaging source {} read-only", source.label))?;
                match platform.image_source(
                    &source,
                    &image_dir,
                    &sanitize_stem(&source.label),
                    config.segment_size,
                    &dest_info,
                ) {
                    Ok(report) => {
                        for sector in &report.bad_sectors {
                            log.warn(&format!(
                                "Bad sector at byte offset {} length {}: {}",
                                sector.byte_offset, sector.length, sector.error
                            ))?;
                        }
                        if report.incomplete {
                            incomplete_items.push(format!("Image {}", source.label));
                            let imaging_rel =
                                format!("images/{}.imaging.json", sanitize_stem(&source.label));
                            ledger.mark_incomplete(
                                &imaging_rel,
                                report
                                    .incomplete_reason
                                    .clone()
                                    .unwrap_or_else(|| "Imaging incomplete".into()),
                            );
                        }
                        if report.acquisition_matches_destination == Some(false) {
                            incomplete_items.push(format!(
                                "Image {} acquisition hash mismatch",
                                source.label
                            ));
                        }
                        for segment in &report.segments {
                            if let Err(err) = ledger.record_file(&decision.resolved, &segment.path) {
                                incomplete_items.push(format!("Image segment hash failed: {err}"));
                            } else if let Ok(rel) = segment.path.strip_prefix(&decision.resolved) {
                                ledger.record_hash_with_method(
                                    &rel.to_string_lossy().replace('\\', "/"),
                                    segment.sha256.clone(),
                                    "post-write-segment",
                                );
                            }
                        }
                        let rel = format!("images/{}.imaging.json", sanitize_stem(&source.label));
                        write_json_artifact(&decision.resolved, &rel, &report, &mut ledger)?;
                        imaging_notes.push(format!(
                            " imaged {} ({} bytes, streaming acquisition Secure Hash Algorithm 256-bit (SHA-256) {}, destination match {:?})",
                            source.label,
                            report.bytes_read,
                            report.acquisition_sha256,
                            report.acquisition_matches_destination
                        ));
                    }
                    Err(err) => {
                        log.error(&format!("Imaging failed for {}: {err}", source.label))?;
                        incomplete_items.push(format!("Image {}", source.label));
                        imaging_notes.push(format!("Imaging failed for {}: {err}", source.label));
                    }
                }
            }
            if config.ftk_e01 {
                if let Some(ftk) = platform.ftk_imager_path(&plugins_dir) {
                    log.action("Optional Exterro Forensic Toolkit (FTK) Imager Expert Witness Format (E01) adapter requested.")?;
                    let inspection = platform.inspect_plugin(&ftk);
                    if !inspection.status.acceptable_for_launch() {
                        log.error(&format!(
                            "Forensic Toolkit (FTK) Imager failed signature or publisher policy: {:?}",
                            inspection.status
                        ))?;
                        incomplete_items.push(
                            "Forensic Toolkit (FTK) Imager Expert Witness Format (E01) output".into(),
                        );
                    } else {
                        let sources =
                            platform.list_image_sources(&config.image_sources, &decision.resolved)?;
                        for source in sources {
                            match platform.run_ftk_imager(&ftk, &source, &decision.resolved.join("images"))
                            {
                                Ok(path) => {
                                    if let Err(err) = ledger.record_file(&decision.resolved, &path) {
                                        incomplete_items.push(format!(
                                            "Forensic Toolkit (FTK) Imager hash failed: {err}"
                                        ));
                                    }
                                }
                                Err(err) => {
                                    log.warn(&format!(
                                        "Forensic Toolkit (FTK) Imager adapter failed: {err}"
                                    ))?;
                                    incomplete_items.push(
                                        "Forensic Toolkit (FTK) Imager Expert Witness Format (E01) output"
                                            .into(),
                                    );
                                }
                            }
                        }
                    }
                } else {
                    log.warn("Forensic Toolkit (FTK) Imager plug-in was not found in the plugins folder.")?;
                    incomplete_items.push(
                        "Forensic Toolkit (FTK) Imager Expert Witness Format (E01) output".into(),
                    );
                }
            }
        } else {
            log.info("Logical volume imaging was not requested. Destination pre-check still recorded.")?;
            imaging_notes.push("Imaging not requested.".into());
        }

        if config.existing_vss {
            log.action("Enumerating already-existing Volume Shadow Copy Service (VSS) snapshots. VolatileFirst will not create a new snapshot.")?;
            match platform.list_existing_vss() {
                Ok(snaps) if snaps.is_empty() => {
                    log.info("No existing Volume Shadow Copy Service (VSS) snapshots were found.")?;
                }
                Ok(snaps) => {
                    imaging_performed = true;
                    let image_dir = decision.resolved.join("images");
                    fs::create_dir_all(&image_dir).map_err(|e| VfError::io_path(&image_dir, e))?;
                    for source in snaps {
                        match platform.image_source(
                            &source,
                            &image_dir,
                            &sanitize_stem(&source.label),
                            config.segment_size,
                            &dest_info,
                        ) {
                            Ok(report) => {
                                if report.incomplete {
                                    incomplete_items.push(format!(
                                        "Existing Volume Shadow Copy Service (VSS) {}",
                                        source.label
                                    ));
                                }
                                for segment in &report.segments {
                                    if let Err(err) =
                                        ledger.record_file(&decision.resolved, &segment.path)
                                    {
                                        incomplete_items.push(format!(
                                            "Volume Shadow Copy Service (VSS) segment hash failed: {err}"
                                        ));
                                    }
                                }
                                let rel =
                                    format!("images/{}.imaging.json", sanitize_stem(&source.label));
                                write_json_artifact(&decision.resolved, &rel, &report, &mut ledger)?;
                            }
                            Err(err) => {
                                log.error(&format!(
                                    "Existing Volume Shadow Copy Service (VSS) imaging failed: {err}"
                                ))?;
                                incomplete_items.push(format!(
                                    "Existing Volume Shadow Copy Service (VSS) {}",
                                    source.label
                                ));
                            }
                        }
                    }
                }
                Err(err) => {
                    log.warn(&format!(
                        "Unable to list existing Volume Shadow Copy Service (VSS) snapshots: {err}"
                    ))?;
                    incomplete_items
                        .push("Existing Volume Shadow Copy Service (VSS) listing failed".into());
                }
            }
        } else {
            log.info("Existing Volume Shadow Copy Service (VSS) imaging was not requested. No snapshot will be created.")?;
        }
        record_phase(&mut events, Phase::Phase4Imaging, "complete");

        record_phase(&mut events, Phase::Phase5Package, "start");
        log.action("Phase 5: packaging manifests and case summary.")?;
        progress(hooks, "Phase 5: packaging.");
        let ended = utc_now_iso8601();
        let mut metadata = SwgdeAcquisitionMetadata::new_partial(
            self_sha256.clone(),
            decision.resolved.display().to_string(),
            config.examiner.clone(),
            config.case_id.clone(),
            started.clone(),
            decision.override_used,
        );
        metadata.collection_ended_utc = ended.clone();
        metadata.usb_capacity_bytes = dest_info.capacity_bytes;
        metadata.usb_free_bytes = dest_info.free_bytes;
        metadata.usb_file_system = dest_info.file_system.clone();
        metadata.usb_volume_serial = dest_info.volume_serial.clone();
        metadata.usb_volume_label = dest_info.volume_label.clone();
        metadata.usb_drive_type = dest_info.drive_type.clone();
        metadata.usb_volume_model = dest_info.volume_model.clone();
        metadata.hardware = platform.hardware_identity();
        metadata.legal_authority = config.legal_authority.clone();
        metadata.agency = config.agency.clone();
        metadata.location = config.location.clone();
        metadata.exhibit_id = config.exhibit_id.clone();
        metadata.reference_clock_note = config.reference_clock_note.clone();
        metadata.reference_clock_offset_seconds = config.reference_clock_offset_seconds;
        metadata.custody_transferred_from = config.custody_transferred_from.clone();
        metadata.custody_transferred_to = config.custody_transferred_to.clone();
        metadata.custody_transfer_utc = config.custody_transfer_utc.clone();
        metadata.custody_transfer_notes = config.custody_transfer_notes.clone();

        let summary = render_case_summary(&CaseSummaryInput {
            case_id: &config.case_id,
            examiner: &config.examiner,
            legal_authority: config.legal_authority.as_deref(),
            agency: config.agency.as_deref(),
            location: config.location.as_deref(),
            exhibit_id: config.exhibit_id.as_deref(),
            custody_transferred_from: config.custody_transferred_from.as_deref(),
            custody_transferred_to: config.custody_transferred_to.as_deref(),
            custody_transfer_utc: config.custody_transfer_utc.as_deref(),
            custody_transfer_notes: config.custody_transfer_notes.as_deref(),
            output_dir: &decision.resolved.display().to_string(),
            started_utc: &started,
            ended_utc: &ended,
            preflight: &preflight,
            ram: &ram,
            encryption: &encryption,
            imaging_performed,
            imaging_notes: &imaging_notes,
            incomplete_items: &incomplete_items,
            system_drive_override: decision.override_used,
            self_sha256: &self_sha256,
            destination_serial: dest_info.volume_serial.as_deref(),
            hash_mismatch: false,
        });
        write_text_artifact(&decision.resolved, "case-summary.txt", &summary, &mut ledger)?;

        let report_stub = CollectionReport {
            started_utc: started.clone(),
            ended_utc: ended.clone(),
            output_dir: decision.resolved.clone(),
            phase_events: events.clone(),
            phase2_steps: phase2_steps.clone(),
            preflight: preflight.clone(),
            ram: ram.clone(),
            encryption: encryption.clone(),
            imaging_performed,
            power_off_warning: encryption.power_off_warning,
            incomplete_items: incomplete_items.clone(),
            system_drive_override: decision.override_used,
            hash_mismatch: false,
            cancelled: false,
            exit_code: classify_exit(false, &incomplete_items, false),
        };
        write_json_artifact(
            &decision.resolved,
            "collection-report.json",
            &report_stub,
            &mut ledger,
        )?;

        log.action("Phase 5: closing collection.log before hashing and writing the single final manifest.")?;
        record_phase(&mut events, Phase::Phase5Package, "complete");
        log.finalize()?;
        ledger.record_file(&decision.resolved, &log_path)?;

        let mut manifest = build_manifest(&decision.resolved, &ledger, metadata.clone())?;
        write_manifest_files(&decision.resolved, &manifest)?;
        let hash_mismatch = manifest.tamper_detected || !manifest.walk_errors.is_empty();
        let exit_code = classify_exit(hash_mismatch, &incomplete_items, false);
        if exit_code != report_stub.exit_code || hash_mismatch {
            let mut final_report = report_stub.clone();
            final_report.hash_mismatch = hash_mismatch;
            final_report.exit_code = exit_code;
            replace_json_artifact(
                &decision.resolved,
                "collection-report.json",
                &final_report,
                &mut ledger,
            )?;
            manifest = build_manifest(&decision.resolved, &ledger, metadata)?;
            write_manifest_files(&decision.resolved, &manifest)?;
        }
        let power_off_warning = encryption.power_off_warning;
        Ok(CollectionReport {
            started_utc: started,
            ended_utc: ended,
            output_dir: output_dir.clone(),
            phase_events: events,
            phase2_steps,
            preflight,
            ram,
            encryption,
            imaging_performed,
            power_off_warning,
            incomplete_items,
            system_drive_override: decision.override_used,
            hash_mismatch,
            cancelled: false,
            exit_code,
        })
    })();

    match result {
        Ok(report) => Ok(report),
        Err(err) => {
            let _ = preserve_partial_package(config, &output_dir, &log, &mut ledger, &err);
            Err(err)
        }
    }
}

fn preserve_partial_package(
    config: &CollectionConfig,
    output_dir: &Path,
    log: &CollectionLog,
    ledger: &mut AcquisitionHashLedger,
    err: &VfError,
) -> Result<()> {
    let _ = log.error(&format!("Collection stopped before a complete package: {err}"));
    let _ = log.finalize();
    if log.path().exists() {
        let _ = ledger.record_file(output_dir, log.path());
    }
    let mut metadata = SwgdeAcquisitionMetadata::new_partial(
        "unavailable".into(),
        output_dir.display().to_string(),
        config.examiner.clone(),
        config.case_id.clone(),
        utc_now_iso8601(),
        config.allow_system_drive_output,
    );
    metadata.legal_authority = config.legal_authority.clone();
    metadata.agency = config.agency.clone();
    metadata.location = config.location.clone();
    metadata.exhibit_id = config.exhibit_id.clone();
    metadata.reference_clock_note = config.reference_clock_note.clone();
    metadata.reference_clock_offset_seconds = config.reference_clock_offset_seconds;
    metadata.custody_transferred_from = config.custody_transferred_from.clone();
    metadata.custody_transferred_to = config.custody_transferred_to.clone();
    metadata.custody_transfer_utc = config.custody_transfer_utc.clone();
    metadata.custody_transfer_notes = config.custody_transfer_notes.clone();
    let exit_code = if matches!(err, VfError::Cancelled(_)) {
        EXIT_CANCELLED
    } else {
        EXIT_ERROR
    };
    let partial_report = serde_json::json!({
        "output_dir": output_dir,
        "case_id": config.case_id,
        "examiner": config.examiner,
        "incomplete": true,
        "cancelled": matches!(err, VfError::Cancelled(_)),
        "exit_code": exit_code,
        "error": err.to_string(),
    });
    let _ = replace_json_artifact(output_dir, "collection-report.json", &partial_report, ledger);
    if let Ok(manifest) = build_manifest(output_dir, ledger, metadata) {
        let _ = write_manifest_files(output_dir, &manifest);
    }
    Ok(())
}

fn record_tree_files(
    output_root: &Path,
    dir: &Path,
    ledger: &mut AcquisitionHashLedger,
    incomplete_items: &mut Vec<String>,
) -> Result<()> {
    if !dir.exists() {
        return Ok(());
    }
    for entry in walkdir::WalkDir::new(dir).into_iter().flatten() {
        if !entry.file_type().is_file() {
            continue;
        }
        if let Err(err) = ledger.record_file(output_root, entry.path()) {
            incomplete_items.push(format!(
                "Failed to hash {}: {err}",
                entry.path().display()
            ));
        }
    }
    Ok(())
}

fn replace_json_artifact<T: serde::Serialize>(
    output_root: &Path,
    relative: &str,
    value: &T,
    ledger: &mut AcquisitionHashLedger,
) -> Result<()> {
    let path = output_root.join(relative);
    if path.exists() {
        fs::remove_file(&path).map_err(|e| VfError::io_path(&path, e))?;
    }
    crate::core::fsutil::write_new_bytes(&path, &serde_json::to_vec_pretty(value)?)?;
    ledger.record_file(output_root, &path)?;
    Ok(())
}

fn require_identity(config: &CollectionConfig) -> Result<()> {
    if config.case_id.trim().is_empty() {
        return Err(VfError::msg(
            "Case identifier is required. Pass --case-id with a non-empty value.",
        ));
    }
    if config.examiner.trim().is_empty() {
        return Err(VfError::msg(
            "Examiner name is required. Pass --examiner with a non-empty value.",
        ));
    }
    Ok(())
}

fn classify_exit(hash_mismatch: bool, incomplete_items: &[String], cancelled: bool) -> i32 {
    if cancelled {
        EXIT_CANCELLED
    } else if hash_mismatch {
        EXIT_HASH_MISMATCH
    } else if !incomplete_items.is_empty() {
        EXIT_INCOMPLETE
    } else {
        EXIT_OK
    }
}

fn progress(hooks: &CollectionHooks, message: &str) {
    if let Some(cb) = &hooks.progress {
        cb(message);
    }
}

fn notify_encryption(hooks: &CollectionHooks, snapshot: &EncryptionSnapshot) {
    if let Some(cb) = &hooks.on_encryption {
        cb(snapshot);
    }
}

fn check_cancel(hooks: &CollectionHooks) -> Result<()> {
    if hooks
        .cancel
        .as_ref()
        .map(|flag| flag.load(Ordering::SeqCst))
        .unwrap_or(false)
    {
        Err(VfError::Cancelled(
            "The operator cancelled collection. Partial artifacts were preserved.".into(),
        ))
    } else {
        Ok(())
    }
}

fn record_phase(events: &mut Vec<CollectionEvent>, phase: Phase, step: &str) {
    events.push(CollectionEvent {
        phase: phase.as_str().to_string(),
        step: step.to_string(),
        utc: utc_now_iso8601(),
    });
}

fn sanitize_stem(label: &str) -> String {
    label
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect()
}

fn write_phase2_artifacts(
    output_root: &Path,
    volatile: &VolatileSnapshot,
    ledger: &mut AcquisitionHashLedger,
) -> Result<()> {
    write_json_artifact(output_root, "volatile/tcp-udp.json", &volatile.connections, ledger)?;
    write_json_artifact(output_root, "volatile/arp.json", &volatile.arp, ledger)?;
    write_json_artifact(output_root, "volatile/routes.json", &volatile.routes, ledger)?;
    write_json_artifact(output_root, "volatile/dns-cache.json", &volatile.dns_cache, ledger)?;
    write_json_artifact(output_root, "volatile/netbios.json", &volatile.netbios, ledger)?;
    write_json_artifact(
        output_root,
        "volatile/smb.json",
        &serde_json::json!({
            "sessions": volatile.smb_sessions,
            "open_files": volatile.smb_open_files,
            "mapped_drives": volatile.mapped_drives,
        }),
        ledger,
    )?;
    write_json_artifact(output_root, "volatile/processes.json", &volatile.processes, ledger)?;
    write_json_artifact(output_root, "volatile/sessions.json", &volatile.sessions, ledger)?;
    write_json_artifact(output_root, "volatile/volumes.json", &volatile.volumes, ledger)?;
    if volatile.clipboard_captured {
        write_text_artifact(
            output_root,
            "volatile/clipboard.txt",
            volatile.clipboard_text.as_deref().unwrap_or(""),
            ledger,
        )?;
    }
    write_json_artifact(
        output_root,
        "volatile/hashes/process-executables.json",
        &volatile.process_executable_hashes,
        ledger,
    )?;
    write_json_artifact(
        output_root,
        "volatile/hashes/services.json",
        &volatile.service_hashes,
        ledger,
    )?;
    write_json_artifact(
        output_root,
        "volatile/hashes/scheduled-tasks.json",
        &volatile.scheduled_task_hashes,
        ledger,
    )?;
    write_json_artifact(
        output_root,
        "volatile/hashes/autoruns.json",
        &volatile.autorun_items,
        ledger,
    )?;
    write_json_artifact(output_root, "volatile/notes.json", &volatile.notes, ledger)?;
    write_json_artifact(
        output_root,
        "volatile/collector-errors.json",
        &volatile.collector_errors,
        ledger,
    )?;
    Ok(())
}

pub fn observed_phases(report: &CollectionReport) -> Vec<Phase> {
    let mut phases = Vec::new();
    for event in &report.phase_events {
        if event.step == "start" {
            if let Some(phase) = parse_phase(&event.phase) {
                phases.push(phase);
            }
        }
    }
    phases
}

fn parse_phase(name: &str) -> Option<Phase> {
    Phase::all_in_order()
        .into_iter()
        .find(|p| p.as_str() == name)
}
