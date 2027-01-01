use std::fs;
use tempfile::tempdir;
use volatilefirst::core::phases::{phase2_sequence_is_valid, phase_sequence_is_valid, ram_precedes_disk_hashing, Phase, Phase2Step};
use volatilefirst::core::runner::{observed_phases, run_collection, CollectionConfig};
use volatilefirst::platform::mock::MockPlatform;

#[test]
fn collection_runs_phases_in_rfc_3227_order() {
    let dir = tempdir().unwrap();
    let plugins = dir.path().join("plugins");
    fs::create_dir_all(&plugins).unwrap();
    fs::write(plugins.join("DumpIt.exe"), b"signed-plugin").unwrap();
    let exe = dir.path().join("volatilefirst-test");
    fs::write(&exe, b"exe").unwrap();
    let output = dir.path().join("case");
    let platform = MockPlatform::new(exe);
    let config = CollectionConfig {
        output_dir: output.clone(),
        plugins_dir: Some(plugins),
        examiner: "Test Examiner".into(),
        case_id: "CASE-ORDER".into(),
        echo_log: false,
        ..CollectionConfig::default()
    };
    let report = run_collection(&config, &platform).unwrap();
    let phases = observed_phases(&report);
    assert!(phase_sequence_is_valid(&phases), "phases: {phases:?}");
    let steps: Vec<Phase2Step> = report
        .phase2_steps
        .iter()
        .filter_map(|name| {
            Phase2Step::all_in_order()
                .into_iter()
                .find(|s| s.as_str() == name)
        })
        .collect();
    assert!(phase2_sequence_is_valid(&steps), "steps: {steps:?}");
    assert!(ram_precedes_disk_hashing(&phases, &steps));
    assert_eq!(phases[0], Phase::Phase0Preflight);
    assert_eq!(phases[1], Phase::Phase1Ram);

    let recorded = platform.steps.lock().unwrap().clone();
    let ram_pos = recorded.iter().position(|s| s == "ram-launch").unwrap();
    let hash_pos = recorded
        .iter()
        .position(|s| s == "disk-backed-hashes")
        .unwrap();
    assert!(ram_pos < hash_pos);
    let efs_pos = recorded.iter().position(|s| s == "efs-scan").unwrap();
    assert!(ram_pos < efs_pos, "Random Access Memory capture must precede Encrypting File System scanning: {recorded:?}");
    let prelim = recorded.iter().position(|s| s == "phase0-encryption").unwrap();
    assert!(prelim < ram_pos);
    assert!(output.join("collection.log").exists());
    assert!(output.join("manifest.json").exists());
    assert!(output.join("manifest.sha256").exists());
    assert!(output.join("case-summary.txt").exists());
    assert!(report.power_off_warning);
}
