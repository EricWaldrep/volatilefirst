//! Random Access Memory (RAM) plug-in orchestrator and policy rules.

use crate::core::hash::sha256_file;
use crate::error::Result;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

pub const ALLOWED_WINPMEM_FILENAME: &str = "go-winpmem_amd64_1.0-rc2_signed.exe";
pub const REJECTED_WINPMEM_TESTSIGNED: &str = "v4.1.dev1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PluginKind {
    MagnetDumpIt,
    MagnetRamCapture,
    BelkasoftLiveRamCapturer,
    WinPmemSignedRc2,
}

impl PluginKind {
    pub fn priority(self) -> u8 {
        match self {
            PluginKind::MagnetDumpIt => 1,
            PluginKind::MagnetRamCapture => 2,
            PluginKind::BelkasoftLiveRamCapturer => 3,
            PluginKind::WinPmemSignedRc2 => 4,
        }
    }

    pub fn display_name(self) -> &'static str {
        match self {
            PluginKind::MagnetDumpIt => "Magnet DumpIt for Windows",
            PluginKind::MagnetRamCapture => "Magnet Random Access Memory (RAM) Capture",
            PluginKind::BelkasoftLiveRamCapturer => "Belkasoft Live Random Access Memory (RAM) Capturer",
            PluginKind::WinPmemSignedRc2 => "Legacy production-signed WinPmem go-winpmem_amd64_1.0-rc2_signed.exe",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SignatureStatus {
    Valid,
    Unsigned,
    Invalid,
    TestSigned,
    UnsupportedPlatform,
    Error(String),
}

impl SignatureStatus {
    pub fn acceptable_for_launch(&self) -> bool {
        matches!(self, SignatureStatus::Valid)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveredPlugin {
    pub kind: PluginKind,
    pub path: PathBuf,
    pub file_name: String,
    pub sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RejectedPlugin {
    pub path: PathBuf,
    pub file_name: String,
    pub reason: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PluginDiscovery {
    pub accepted: Vec<DiscoveredPlugin>,
    pub rejected: Vec<RejectedPlugin>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginAttempt {
    pub kind: PluginKind,
    pub path: PathBuf,
    pub sha256: String,
    pub signature: SignatureStatus,
    pub publisher_subject: Option<String>,
    pub file_version: Option<String>,
    pub launched: bool,
    pub exit_code: Option<i32>,
    pub success: bool,
    pub output_artifact: Option<PathBuf>,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RamCaptureReport {
    pub hvci_active: bool,
    pub hvci_precheck_note: String,
    pub attempts: Vec<PluginAttempt>,
    pub captured: bool,
    pub continued_after_failure: bool,
    pub code_integrity_events: Vec<String>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignatureInspection {
    pub status: SignatureStatus,
    pub publisher_subject: Option<String>,
    pub file_version: Option<String>,
    pub policy_note: String,
}

pub trait SignatureVerifier {
    fn verify(&self, path: &Path) -> SignatureStatus;

    fn inspect(&self, path: &Path) -> SignatureInspection {
        SignatureInspection {
            status: self.verify(path),
            publisher_subject: None,
            file_version: None,
            policy_note: "Signature inspection used the platform verifier.".into(),
        }
    }
}

pub trait PluginLauncher {
    fn launch(&self, plugin: &DiscoveredPlugin, output_dir: &Path) -> Result<LaunchResult>;
}

#[derive(Debug, Clone)]
pub struct LaunchResult {
    pub exit_code: i32,
    pub output_artifact: Option<PathBuf>,
    pub notes: Vec<String>,
}

pub fn filename_lower(path: &Path) -> String {
    path.file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_ascii_lowercase()
}

pub fn is_rejected_test_signed_winpmem(file_name: &str) -> bool {
    let lower = file_name.to_ascii_lowercase();
    lower.contains(REJECTED_WINPMEM_TESTSIGNED) || lower.contains("winpmem") && lower.contains("dev1")
}

pub fn classify_plugin_filename(file_name: &str) -> Option<PluginKind> {
    let lower = file_name.to_ascii_lowercase();
    if is_rejected_test_signed_winpmem(&lower) {
        return None;
    }
    if lower == ALLOWED_WINPMEM_FILENAME {
        return Some(PluginKind::WinPmemSignedRc2);
    }
    if lower.contains("winpmem") {
        return None;
    }
    if lower == "dumpit.exe"
        || lower == "dumpit64.exe"
        || lower == "magnetdumpit.exe"
        || lower.starts_with("dumpit") && lower.ends_with(".exe")
    {
        return Some(PluginKind::MagnetDumpIt);
    }
    if lower == "magnetramcapture.exe"
        || lower == "magnetramcapture64.exe"
        || lower.contains("magnetramcapture") && lower.ends_with(".exe")
    {
        return Some(PluginKind::MagnetRamCapture);
    }
    if lower == "ramcapturer.exe"
        || lower == "belkasoftliveramcapturer.exe"
        || lower == "belkasoftramcapturer.exe"
        || lower.contains("liveramcapturer") && lower.ends_with(".exe")
    {
        return Some(PluginKind::BelkasoftLiveRamCapturer);
    }
    None
}

pub fn discover_plugins(plugins_dir: &Path) -> PluginDiscovery {
    let mut discovery = PluginDiscovery::default();
    if !plugins_dir.is_dir() {
        discovery.warnings.push(format!(
            "Plug-in folder was not found: {}. Random Access Memory (RAM) capture will be skipped and collection will continue to Phase 2.",
            plugins_dir.display()
        ));
        return discovery;
    }
    let entries = match fs::read_dir(plugins_dir) {
        Ok(e) => e,
        Err(err) => {
            discovery.warnings.push(format!(
                "Unable to read plug-in folder {}: {err}",
                plugins_dir.display()
            ));
            return discovery;
        }
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let name = filename_lower(&path);
        if is_rejected_test_signed_winpmem(&name) {
            let reason = format!(
                "Rejected test-signed WinPmem '{name}'. Version v4.1.dev1 requires bcdedit /set testsigning on and is unacceptable on production evidence hosts."
            );
            discovery.warnings.push(reason.clone());
            discovery.rejected.push(RejectedPlugin {
                path: path.clone(),
                file_name: name,
                reason,
            });
            continue;
        }
        if name.contains("winpmem") && name != ALLOWED_WINPMEM_FILENAME {
            let reason = format!(
                "Rejected WinPmem plug-in '{name}'. Only the legacy production-signed file {ALLOWED_WINPMEM_FILENAME} is accepted."
            );
            discovery.warnings.push(reason.clone());
            discovery.rejected.push(RejectedPlugin {
                path: path.clone(),
                file_name: name,
                reason,
            });
            continue;
        }
        if let Some(kind) = classify_plugin_filename(&name) {
            let sha256 = sha256_file(&path).ok();
            discovery.accepted.push(DiscoveredPlugin {
                kind,
                path,
                file_name: name,
                sha256,
            });
        }
    }
    discovery.accepted.sort_by_key(|p| p.kind.priority());
    discovery
}

pub fn hvci_precheck_note(hvci_active: bool) -> String {
    if hvci_active {
        "Hypervisor-Protected Code Integrity (HVCI) is active (Win32_DeviceGuard SecurityServicesRunning contains 2). Kernel Random Access Memory (RAM) drivers may be blocked. VolatileFirst will still attempt a responder-supplied Microsoft-signed plug-in, record failures, and continue to Phase 2.".to_string()
    } else {
        "Hypervisor-Protected Code Integrity (HVCI) was not reported active during the Phase 0 pre-check.".to_string()
    }
}

pub fn orchestrate_ram_capture<V, L>(
    plugins_dir: &Path,
    output_dir: &Path,
    hvci_active: bool,
    verifier: &V,
    launcher: &L,
    code_integrity_events: Vec<String>,
) -> RamCaptureReport
where
    V: SignatureVerifier + ?Sized,
    L: PluginLauncher + ?Sized,
{
    let mut report = RamCaptureReport {
        hvci_active,
        hvci_precheck_note: hvci_precheck_note(hvci_active),
        attempts: Vec::new(),
        captured: false,
        continued_after_failure: false,
        code_integrity_events,
        warnings: Vec::new(),
    };
    report.warnings.push(report.hvci_precheck_note.clone());

    let discovery = discover_plugins(plugins_dir);
    report.warnings.extend(discovery.warnings);
    if discovery.accepted.is_empty() {
        report.continued_after_failure = true;
        report.warnings.push(
            "No acceptable Random Access Memory (RAM) plug-in was available. Collection continues to Phase 2 without a memory image.".to_string(),
        );
        return report;
    }

    for plugin in discovery.accepted {
        let sha256 = match sha256_file(&plugin.path) {
            Ok(h) => h,
            Err(err) => {
                report.warnings.push(format!(
                    "Unable to hash plug-in {}: {err}",
                    plugin.path.display()
                ));
                continue;
            }
        };
        let inspection = verifier.inspect(&plugin.path);
        let signature = inspection.status.clone();
        let mut attempt = PluginAttempt {
            kind: plugin.kind,
            path: plugin.path.clone(),
            sha256: sha256.clone(),
            signature: signature.clone(),
            publisher_subject: inspection.publisher_subject.clone(),
            file_version: inspection.file_version.clone(),
            launched: false,
            exit_code: None,
            success: false,
            output_artifact: None,
            notes: vec![
                format!(
                    "Pre-launch Secure Hash Algorithm 256-bit (SHA-256) of {} is {sha256}",
                    plugin.file_name
                ),
                format!(
                    "Publisher subject: {}; file version: {}; {}",
                    inspection
                        .publisher_subject
                        .clone()
                        .unwrap_or_else(|| "unrecorded".into()),
                    inspection
                        .file_version
                        .clone()
                        .unwrap_or_else(|| "unrecorded".into()),
                    inspection.policy_note
                ),
            ],
        };
        if matches!(signature, SignatureStatus::TestSigned) {
            attempt.notes.push(
                "Authenticode inspection classified this plug-in as test-signed. Launch refused.".into(),
            );
            report.attempts.push(attempt);
            continue;
        }
        if !signature.acceptable_for_launch() {
            attempt.notes.push(format!(
                "Authenticode verification did not succeed ({signature:?}). Launch refused."
            ));
            report.attempts.push(attempt);
            continue;
        }
        match launcher.launch(&plugin, output_dir) {
            Ok(result) => {
                attempt.launched = true;
                attempt.exit_code = Some(result.exit_code);
                attempt.output_artifact = result.output_artifact.clone();
                attempt.notes.extend(result.notes);
                let nonempty = result
                    .output_artifact
                    .as_ref()
                    .and_then(|p| std::fs::metadata(p).ok())
                    .map(|m| m.is_file() && m.len() > 0)
                    .unwrap_or(false);
                if result.exit_code == 0 && !nonempty {
                    attempt.notes.push(
                        "Plug-in exited successfully but the memory image was missing or empty. Empty Random Access Memory (RAM) outputs are rejected.".into(),
                    );
                }
                attempt.success = result.exit_code == 0 && nonempty;
                if attempt.success {
                    report.captured = true;
                    report.attempts.push(attempt);
                    return report;
                }
                attempt.notes.push(format!(
                    "{} exited with code {}. Trying the next plug-in in priority order.",
                    plugin.kind.display_name(),
                    result.exit_code
                ));
            }
            Err(err) => {
                attempt.launched = true;
                attempt.notes.push(format!("Launch failed: {err}"));
            }
        }
        report.attempts.push(attempt);
    }

    report.continued_after_failure = true;
    report.warnings.push(
        "All Random Access Memory (RAM) plug-in attempts failed or were refused. Collection continues to Phase 2 rather than aborting.".to_string(),
    );
    report
}

pub fn plugin_command_line(kind: PluginKind, plugin_path: &Path, output_dir: &Path) -> Vec<String> {
    let output = output_dir.join(match kind {
        PluginKind::MagnetDumpIt => "memory-dumpit.raw",
        PluginKind::MagnetRamCapture => "memory-magnet.raw",
        PluginKind::BelkasoftLiveRamCapturer => "memory-belkasoft.raw",
        PluginKind::WinPmemSignedRc2 => "memory-winpmem.raw",
    });
    let plugin = plugin_path.to_string_lossy().to_string();
    let out = output.to_string_lossy().to_string();
    match kind {
        PluginKind::MagnetDumpIt => vec![plugin, "/OUTPUT".into(), out, "/QUIET".into(), "/N".into()],
        PluginKind::MagnetRamCapture => {
            vec![plugin, "/accepteula".into(), "/go".into(), out]
        }
        PluginKind::BelkasoftLiveRamCapturer => vec![plugin, out],
        PluginKind::WinPmemSignedRc2 => vec![plugin, "acquire".into(), out],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::File;
    use std::io::Write;
    use tempfile::tempdir;

    struct AlwaysValid;
    impl SignatureVerifier for AlwaysValid {
        fn verify(&self, _path: &Path) -> SignatureStatus {
            SignatureStatus::Valid
        }
    }

    struct RecordingLauncher {
        pub launches: std::sync::Mutex<Vec<String>>,
        pub fail_first: bool,
    }
    impl PluginLauncher for RecordingLauncher {
        fn launch(&self, plugin: &DiscoveredPlugin, output_dir: &Path) -> Result<LaunchResult> {
            self.launches
                .lock()
                .unwrap()
                .push(plugin.file_name.clone());
            if self.fail_first && plugin.kind == PluginKind::MagnetDumpIt {
                return Ok(LaunchResult {
                    exit_code: 1,
                    output_artifact: None,
                    notes: vec!["simulated DumpIt failure".into()],
                });
            }
            let out = output_dir.join("memory.raw");
            fs::write(&out, b"ram").unwrap();
            Ok(LaunchResult {
                exit_code: 0,
                output_artifact: Some(out),
                notes: vec![],
            })
        }
    }

    fn touch(dir: &Path, name: &str) {
        let mut f = File::create(dir.join(name)).unwrap();
        f.write_all(name.as_bytes()).unwrap();
    }

    #[test]
    fn priority_order_prefers_dumpit_then_magnet_then_belkasoft_then_winpmem() {
        let dir = tempdir().unwrap();
        touch(dir.path(), "go-winpmem_amd64_1.0-rc2_signed.exe");
        touch(dir.path(), "RamCapturer.exe");
        touch(dir.path(), "MagnetRAMCapture.exe");
        touch(dir.path(), "DumpIt.exe");
        let found = discover_plugins(dir.path());
        let kinds: Vec<_> = found.accepted.iter().map(|p| p.kind).collect();
        assert_eq!(
            kinds,
            vec![
                PluginKind::MagnetDumpIt,
                PluginKind::MagnetRamCapture,
                PluginKind::BelkasoftLiveRamCapturer,
                PluginKind::WinPmemSignedRc2
            ]
        );
    }

    #[test]
    fn rejects_test_signed_winpmem_v4_1_dev1() {
        let dir = tempdir().unwrap();
        touch(dir.path(), "winpmem_mini_x64_v4.1.dev1.exe");
        touch(dir.path(), "go-winpmem_amd64_1.0-rc2_signed.exe");
        let found = discover_plugins(dir.path());
        assert_eq!(found.accepted.len(), 1);
        assert_eq!(found.accepted[0].kind, PluginKind::WinPmemSignedRc2);
        assert!(found
            .rejected
            .iter()
            .any(|r| r.file_name.contains("v4.1.dev1")));
        assert!(found
            .warnings
            .iter()
            .any(|w| w.contains("bcdedit /set testsigning on")));
    }

    #[test]
    fn falls_through_after_first_plugin_failure() {
        let plugins = tempdir().unwrap();
        let output = tempdir().unwrap();
        touch(plugins.path(), "DumpIt.exe");
        touch(plugins.path(), "MagnetRAMCapture.exe");
        let launcher = RecordingLauncher {
            launches: std::sync::Mutex::new(Vec::new()),
            fail_first: true,
        };
        let report = orchestrate_ram_capture(
            plugins.path(),
            output.path(),
            true,
            &AlwaysValid,
            &launcher,
            vec!["Code Integrity block event 3077".into()],
        );
        assert!(report.captured);
        assert_eq!(
            launcher.launches.lock().unwrap().as_slice(),
            ["dumpit.exe", "magnetramcapture.exe"]
        );
        assert!(report.hvci_active);
        assert!(!report.code_integrity_events.is_empty());
    }
}
