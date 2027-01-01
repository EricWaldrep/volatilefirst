use tempfile::tempdir;
use volatilefirst::core::ram::{
    discover_plugins, orchestrate_ram_capture, PluginKind, PluginLauncher, SignatureStatus,
    SignatureVerifier,
};
use volatilefirst::core::ram::{DiscoveredPlugin, LaunchResult};
use volatilefirst::error::Result;
use std::path::Path;

struct Valid;
impl SignatureVerifier for Valid {
    fn verify(&self, _path: &Path) -> SignatureStatus {
        SignatureStatus::Valid
    }
}

struct FailAll;
impl PluginLauncher for FailAll {
    fn launch(&self, _plugin: &DiscoveredPlugin, _output_dir: &Path) -> Result<LaunchResult> {
        Ok(LaunchResult {
            exit_code: 5,
            output_artifact: None,
            notes: vec!["blocked".into()],
        })
    }
}

#[test]
fn plugin_priority_and_test_signed_winpmem_rejection() {
    let dir = tempdir().unwrap();
    std::fs::write(dir.path().join("winpmem_mini_x64_v4.1.dev1.exe"), b"bad").unwrap();
    std::fs::write(dir.path().join("winpmem_mini_x64.exe"), b"other").unwrap();
    std::fs::write(dir.path().join("go-winpmem_amd64_1.0-rc2_signed.exe"), b"good").unwrap();
    std::fs::write(dir.path().join("DumpIt.exe"), b"dump").unwrap();
    std::fs::write(dir.path().join("MagnetRAMCapture.exe"), b"mrc").unwrap();
    std::fs::write(dir.path().join("RamCapturer.exe"), b"belka").unwrap();

    let found = discover_plugins(dir.path());
    assert_eq!(
        found.accepted.iter().map(|p| p.kind).collect::<Vec<_>>(),
        vec![
            PluginKind::MagnetDumpIt,
            PluginKind::MagnetRamCapture,
            PluginKind::BelkasoftLiveRamCapturer,
            PluginKind::WinPmemSignedRc2
        ]
    );
    assert!(found.rejected.iter().any(|r| r.file_name.contains("v4.1.dev1")));
    assert!(found
        .warnings
        .iter()
        .any(|w| w.contains("testsigning") || w.contains("v4.1.dev1")));

    let output = tempdir().unwrap();
    let report = orchestrate_ram_capture(
        dir.path(),
        output.path(),
        true,
        &Valid,
        &FailAll,
        vec!["Microsoft-Windows-CodeIntegrity/Operational block".into()],
    );
    assert!(!report.captured);
    assert!(report.continued_after_failure);
    assert!(report.hvci_active);
    assert_eq!(report.attempts.len(), 4);
}
