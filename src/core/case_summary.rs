//! Plain-English responder summary for warrant returns and certifications.

use crate::core::encryption::{EncryptionSnapshot, POWER_OFF_WARNING};
use crate::core::ram::RamCaptureReport;
use crate::core::swgde::{LIVE_COLLECTION_DISCLOSURE, LIVE_IMAGING_DISCLOSURE};
use crate::core::types::PreflightSnapshot;
use crate::version::{COMPANY, PRODUCT_NAME, PRODUCT_VERSION, TAGLINE, WEBSITE};

pub struct CaseSummaryInput<'a> {
    pub case_id: &'a str,
    pub examiner: &'a str,
    pub legal_authority: Option<&'a str>,
    pub agency: Option<&'a str>,
    pub location: Option<&'a str>,
    pub exhibit_id: Option<&'a str>,
    pub custody_transferred_from: Option<&'a str>,
    pub custody_transferred_to: Option<&'a str>,
    pub custody_transfer_utc: Option<&'a str>,
    pub custody_transfer_notes: Option<&'a str>,
    pub output_dir: &'a str,
    pub started_utc: &'a str,
    pub ended_utc: &'a str,
    pub preflight: &'a PreflightSnapshot,
    pub ram: &'a RamCaptureReport,
    pub encryption: &'a EncryptionSnapshot,
    pub imaging_performed: bool,
    pub imaging_notes: &'a [String],
    pub incomplete_items: &'a [String],
    pub system_drive_override: bool,
    pub self_sha256: &'a str,
    pub destination_serial: Option<&'a str>,
    pub hash_mismatch: bool,
}

pub fn render_case_summary(input: &CaseSummaryInput<'_>) -> String {
    let mut out = String::new();
    out.push_str(&format!("{PRODUCT_NAME} {PRODUCT_VERSION}\n"));
    out.push_str(&format!("{TAGLINE}\n"));
    out.push_str(&format!("{COMPANY} ({WEBSITE})\n\n"));
    out.push_str("CASE SUMMARY FOR SEARCH WARRANT RETURN, INCIDENT REPORT, OR FEDERAL RULE OF EVIDENCE (FRE) 902(14) / 902(11) CERTIFICATION PACKET\n\n");
    out.push_str("This summary accompanies, and does not replace, a FRE 902(11) or FRE 902(14) certification by a qualified person.\n\n");
    out.push_str(&format!("Case identifier: {}\n", input.case_id));
    out.push_str(&format!("Examiner: {}\n", input.examiner));
    out.push_str(&format!(
        "Legal authority or warrant reference: {}\n",
        input.legal_authority.unwrap_or("not recorded")
    ));
    out.push_str(&format!("Agency: {}\n", input.agency.unwrap_or("not recorded")));
    out.push_str(&format!("Location: {}\n", input.location.unwrap_or("not recorded")));
    out.push_str(&format!(
        "Exhibit identifier: {}\n",
        input.exhibit_id.unwrap_or("not recorded")
    ));
    out.push_str(&format!(
        "Custody transferred from: {}\n",
        input.custody_transferred_from.unwrap_or("not recorded")
    ));
    out.push_str(&format!(
        "Custody transferred to: {}\n",
        input.custody_transferred_to.unwrap_or("not recorded")
    ));
    out.push_str(&format!(
        "Custody transfer time (UTC): {}\n",
        input.custody_transfer_utc.unwrap_or("not recorded")
    ));
    out.push_str(&format!(
        "Custody transfer notes: {}\n",
        input.custody_transfer_notes.unwrap_or("not recorded")
    ));
    out.push_str(&format!("Collection started (UTC): {}\n", input.started_utc));
    out.push_str(&format!("Collection ended (UTC): {}\n", input.ended_utc));
    out.push_str(&format!("Output path: {}\n", input.output_dir));
    out.push_str(&format!(
        "Destination media serial: {}\n",
        input.destination_serial.unwrap_or("not queryable")
    ));
    out.push_str(&format!(
        "VolatileFirst executable Secure Hash Algorithm 256-bit (SHA-256): {}\n\n",
        input.self_sha256
    ));

    out.push_str("HOST BASELINE (PHASE 0, READ-ONLY PRE-FLIGHT)\n");
    out.push_str(&format!("Operating system: {} {} build {}\n", input.preflight.os_name, input.preflight.os_version, input.preflight.os_build));
    out.push_str(&format!("Current user: {}\n", input.preflight.current_user));
    out.push_str(&format!("Privilege: {}\n", input.preflight.privilege_summary));
    out.push_str(&format!(
        "Local time zone: {} (offset {} minutes, daylight saving active: {})\n",
        input.preflight.local_time_zone_name,
        input.preflight.utc_offset_minutes,
        yes_no(input.preflight.daylight_saving_active)
    ));
    out.push_str(&format!("Local clock note: {}\n", input.preflight.local_time_zone));
    out.push_str(&format!("Monotonic uptime (seconds): {}\n", input.preflight.monotonic_uptime_seconds));
    out.push_str(&format!(
        "Hypervisor-Protected Code Integrity (HVCI) active: {}\n",
        yes_no(input.preflight.hvci_active)
    ));
    out.push_str(&format!("{}\n\n", input.preflight.hvci_note));

    out.push_str("RANDOM ACCESS MEMORY (RAM) CAPTURE (PHASE 1)\n");
    if input.ram.captured {
        out.push_str("A Random Access Memory (RAM) image was captured with a responder-supplied plug-in. The RAM image hash is a post-write hash of the third-party tool output, not a streaming acquisition hash from VolatileFirst.\n");
    } else {
        out.push_str("A Random Access Memory (RAM) image was not captured. Collection continued to later phases rather than aborting.\n");
    }
    for warning in &input.ram.warnings {
        out.push_str(&format!("- {warning}\n"));
    }
    out.push('\n');

    out.push_str("ENCRYPTION STATUS (PHASE 3)\n");
    if input.encryption.status_unknown {
        out.push_str("Encryption status unknown.\n");
        out.push_str(&format!("{POWER_OFF_WARNING}\n"));
    }
    if input.encryption.encryption_detected || input.encryption.power_off_warning {
        out.push_str(&format!("{POWER_OFF_WARNING}\n"));
        out.push_str("Encryption indicators were classified or encryption status could not be confirmed on this live host.\n");
        for alert in &input.encryption.alerts {
            out.push_str(&format!("- [{}] {}\n", alert.source, alert.message));
        }
    } else {
        out.push_str("No BitLocker, VeraCrypt, TrueCrypt, or Encrypting File System (EFS) indicators were classified during this collection.\n");
    }
    out.push('\n');

    out.push_str("LOGICAL VOLUME IMAGING (PHASE 4)\n");
    if input.imaging_performed {
        out.push_str("Read-only logical volume imaging was requested and attempted.\n");
    } else {
        out.push_str("Logical volume imaging was not requested for this collection.\n");
    }
    out.push_str(&format!("{LIVE_IMAGING_DISCLOSURE}\n"));
    for note in input.imaging_notes {
        out.push_str(&format!("- {note}\n"));
    }
    out.push('\n');

    out.push_str("INTEGRITY AND LIMITATIONS\n");
    out.push_str(&format!("{LIVE_COLLECTION_DISCLOSURE}\n"));
    out.push_str("Every packaged artifact has an acquisition-time Secure Hash Algorithm 256-bit (SHA-256) when one was recorded, plus a second verification pass by the same tool. Matching values are written to manifest.json, manifest.sha256, and SHA256SUMS. A missing acquisition hash is marked unverified and is never copied from the verification hash.\n");
    if input.hash_mismatch {
        out.push_str("HASH MISMATCH: one or more artifacts did not match their recorded acquisition hash.\n");
    }
    if input.system_drive_override {
        out.push_str("WARNING: The responder passed --allow-system-drive-output. Output was written to the target operating system drive.\n");
    } else {
        out.push_str("Collection output was redirected to the responder-selected destination under the default policy. Running the collector still creates operating system and driver side effects, which are disclosed above.\n");
    }
    if input.incomplete_items.is_empty() {
        out.push_str("No artifacts were marked incomplete.\n");
    } else {
        out.push_str("Incomplete or blocked artifacts:\n");
        for item in input.incomplete_items {
            out.push_str(&format!("- {item}\n"));
        }
    }
    out.push_str("\nThis summary is intended to accompany the collection log, manifests, and artifacts. It is not a substitute for examiner notes, legal authority, or laboratory analysis.\n");
    out.push_str("VolatileFirst is a standalone live-response collector. It is not Digital Forensics and Incident Response (DFIR) Toolkit.\n\n");
    out.push_str("QUALIFIED PERSON CERTIFICATION ATTACHMENT\n");
    out.push_str("I certify that the collection record in this case folder was produced or supervised as described above.\n");
    out.push_str("Qualified person name: _______________________________\n");
    out.push_str("Title or role: ______________________________________\n");
    out.push_str("Date: _______________________________________________\n");
    out.push_str("Signature: __________________________________________\n");
    out
}

fn yes_no(value: bool) -> &'static str {
    if value {
        "yes"
    } else {
        "no"
    }
}
