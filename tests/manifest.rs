use tempfile::tempdir;
use volatilefirst::core::manifest::{
    build_manifest, verify_manifest, write_manifest_files, write_text_artifact,
    AcquisitionHashLedger,
};
use volatilefirst::core::swgde::SwgdeAcquisitionMetadata;
use volatilefirst::core::timeutil::utc_now_iso8601;

#[test]
fn dual_pass_manifest_and_tamper_detection() {
    let dir = tempdir().unwrap();
    let mut ledger = AcquisitionHashLedger::default();
    write_text_artifact(dir.path(), "collection.log", "start", &mut ledger).unwrap();
    write_text_artifact(dir.path(), "volatile/arp.json", "[]", &mut ledger).unwrap();
    ledger.mark_incomplete("volatile/arp.json", "partial Address Resolution Protocol (ARP) read");
    let metadata = SwgdeAcquisitionMetadata::new_partial(
        "self".into(),
        dir.path().display().to_string(),
        "Examiner".into(),
        "CASE-M".into(),
        utc_now_iso8601(),
        false,
    );
    let doc = build_manifest(dir.path(), &ledger, metadata).unwrap();
    write_manifest_files(dir.path(), &doc).unwrap();
    assert!(doc.dual_pass);
    assert!(!doc.tamper_detected);
    assert_eq!(doc.incomplete_count, 1);
    for artifact in &doc.artifacts {
        assert_eq!(artifact.acquisition_sha256, artifact.verification_sha256);
        assert!(artifact.hashes_match);
    }

    std::fs::write(dir.path().join("collection.log"), "tampered").unwrap();
    let verified = verify_manifest(dir.path()).unwrap();
    assert!(verified.tamper_detected);
}
