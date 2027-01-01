use std::fs;
use std::path::PathBuf;
use tempfile::tempdir;
use volatilefirst::core::hash::sha256_file;
use volatilefirst::core::manifest::verify_manifest;
use volatilefirst::core::runner::{run_collection, CollectionConfig};
use volatilefirst::core::verify::verify_case_dir;
use volatilefirst::platform::default_platform;
use volatilefirst::platform::mock::MockPlatform;

fn mock_config(output: PathBuf, plugins: PathBuf, exe: PathBuf) -> (MockPlatform, CollectionConfig) {
    let platform = MockPlatform::new(exe);
    let config = CollectionConfig {
        output_dir: output,
        plugins_dir: Some(plugins),
        examiner: "Test Examiner".into(),
        case_id: "CASE-BLOCKER".into(),
        echo_log: false,
        ..CollectionConfig::default()
    };
    (platform, config)
}

fn refused_nested_audit_paths() -> (PathBuf, PathBuf) {
    #[cfg(windows)]
    {
        let drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
        let parent = PathBuf::from(format!(r"{drive}\vf-refused-nested-audit"));
        let nested = parent.join("inner-case");
        (parent, nested)
    }
    #[cfg(not(windows))]
    {
        let parent = PathBuf::from("/var/tmp/vf-refused-nested-audit");
        let nested = parent.join("inner-case");
        (parent, nested)
    }
}

#[test]
fn refused_nested_destination_creates_nothing() {
    let (parent, nested) = refused_nested_audit_paths();
    let _ = fs::remove_dir_all(&parent);
    let platform = default_platform();
    let config = CollectionConfig {
        output_dir: nested.clone(),
        examiner: "Test Examiner".into(),
        case_id: "CASE-REFUSE".into(),
        echo_log: false,
        allow_system_drive_output: false,
        ..CollectionConfig::default()
    };
    let err = run_collection(&config, platform.as_ref()).unwrap_err();
    let text = err.to_string();
    assert!(
        text.contains("operating system drive")
            || text.contains("not an allowed")
            || text.contains("internal fixed"),
        "unexpected error: {text}"
    );
    assert!(
        !nested.exists(),
        "refused nested path must not exist after refusal"
    );
    assert!(
        !parent.exists(),
        "refused parent path must not exist after refusal"
    );
}

#[test]
fn nonempty_case_folder_is_refused_and_existing_files_are_untouched() {
    let dir = tempdir().unwrap();
    let plugins = dir.path().join("plugins");
    fs::create_dir_all(&plugins).unwrap();
    fs::write(plugins.join("DumpIt.exe"), b"signed-plugin").unwrap();
    let exe = dir.path().join("volatilefirst-test");
    fs::write(&exe, b"exe").unwrap();
    let output = dir.path().join("case");
    fs::create_dir_all(&output).unwrap();
    let original = output.join("collection.log");
    fs::write(&original, b"original-evidence-bytes").unwrap();
    let before = sha256_file(&original).unwrap();
    let (platform, config) = mock_config(output.clone(), plugins, exe);
    let err = run_collection(&config, &platform).unwrap_err();
    assert!(
        err.to_string().contains("not empty"),
        "unexpected error: {err}"
    );
    assert_eq!(fs::read(&original).unwrap(), b"original-evidence-bytes");
    assert_eq!(sha256_file(&original).unwrap(), before);
}

#[test]
fn full_collection_manifest_matches_every_file_on_disk() {
    let dir = tempdir().unwrap();
    let plugins = dir.path().join("plugins");
    fs::create_dir_all(&plugins).unwrap();
    fs::write(plugins.join("DumpIt.exe"), b"signed-plugin").unwrap();
    let exe = dir.path().join("volatilefirst-test");
    fs::write(&exe, b"exe").unwrap();
    let output = dir.path().join("case-e2e");
    let (platform, config) = mock_config(output.clone(), plugins, exe);
    let report = run_collection(&config, &platform).unwrap();
    assert!(!report.hash_mismatch, "normal collection must not report a hash mismatch");
    let verified = verify_manifest(&output).unwrap();
    assert!(!verified.tamper_detected);
    assert!(verified.artifacts.iter().all(|a| a.hashes_match));
    assert!(output.join("SHA256SUMS").exists());
    let verify = verify_case_dir(&output).unwrap();
    assert!(verify.mismatches.is_empty(), "{:?}", verify.mismatches);
    assert!(verify.sha256sums_mismatches.is_empty());
    let saved: serde_json::Value =
        serde_json::from_slice(&fs::read(output.join("collection-report.json")).unwrap()).unwrap();
    assert_eq!(
        saved.get("exit_code").and_then(|v| v.as_i64()),
        Some(report.exit_code as i64)
    );
    let log = fs::read_to_string(output.join("collection.log")).unwrap();
    assert!(log.contains("closing collection.log before hashing"));
    let log_hash = sha256_file(&output.join("collection.log")).unwrap();
    let entry = verified
        .artifacts
        .iter()
        .find(|a| a.relative_path == "collection.log")
        .unwrap();
    assert_eq!(entry.acquisition_sha256, log_hash);
    assert_eq!(entry.verification_sha256, log_hash);
}

#[test]
fn collection_report_records_incomplete_exit_code() {
    let dir = tempdir().unwrap();
    let plugins = dir.path().join("plugins");
    fs::create_dir_all(&plugins).unwrap();
    let exe = dir.path().join("volatilefirst-test");
    fs::write(&exe, b"exe").unwrap();
    let output = dir.path().join("case-exit");
    let (platform, config) = mock_config(output.clone(), plugins, exe);
    let report = run_collection(&config, &platform).unwrap();
    assert_eq!(report.exit_code, 2);
    let saved: serde_json::Value =
        serde_json::from_slice(&fs::read(output.join("collection-report.json")).unwrap()).unwrap();
    assert_eq!(saved.get("exit_code").and_then(|v| v.as_i64()), Some(2));
}

#[test]
fn cancelled_partial_manifest_keeps_case_identity() {
    use std::sync::atomic::AtomicBool;
    use std::sync::Arc;
    use volatilefirst::core::runner::{run_collection_with_hooks, CollectionHooks};

    let dir = tempdir().unwrap();
    let plugins = dir.path().join("plugins");
    fs::create_dir_all(&plugins).unwrap();
    fs::write(plugins.join("DumpIt.exe"), b"signed-plugin").unwrap();
    let exe = dir.path().join("volatilefirst-test");
    fs::write(&exe, b"exe").unwrap();
    let output = dir.path().join("case-cancel");
    let platform = MockPlatform::new(exe);
    let config = CollectionConfig {
        output_dir: output.clone(),
        plugins_dir: Some(plugins),
        examiner: "Cancel Examiner".into(),
        case_id: "CASE-CANCEL".into(),
        legal_authority: Some("WARRANT-9".into()),
        echo_log: false,
        ..CollectionConfig::default()
    };
    let cancel = Arc::new(AtomicBool::new(true));
    let hooks = CollectionHooks {
        cancel: Some(cancel),
        ..CollectionHooks::default()
    };
    let err = run_collection_with_hooks(&config, &platform, &hooks).unwrap_err();
    assert!(err.to_string().to_lowercase().contains("cancel"));
    let manifest: serde_json::Value =
        serde_json::from_slice(&fs::read(output.join("manifest.json")).unwrap()).unwrap();
    assert_eq!(
        manifest.pointer("/metadata/case_id").and_then(|v| v.as_str()),
        Some("CASE-CANCEL")
    );
    assert_eq!(
        manifest.pointer("/metadata/examiner").and_then(|v| v.as_str()),
        Some("Cancel Examiner")
    );
    assert_eq!(
        manifest
            .pointer("/metadata/legal_authority")
            .and_then(|v| v.as_str()),
        Some("WARRANT-9")
    );
    let report: serde_json::Value =
        serde_json::from_slice(&fs::read(output.join("collection-report.json")).unwrap()).unwrap();
    assert_eq!(report.get("exit_code").and_then(|v| v.as_i64()), Some(4));
}

#[test]
fn missing_case_or_examiner_is_rejected() {
    let dir = tempdir().unwrap();
    let platform = MockPlatform::new(dir.path().join("exe"));
    let config = CollectionConfig {
        output_dir: dir.path().join("case"),
        examiner: String::new(),
        case_id: String::new(),
        echo_log: false,
        ..CollectionConfig::default()
    };
    let err = run_collection(&config, &platform).unwrap_err();
    assert!(err.to_string().contains("required"));
}
