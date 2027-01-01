//! Dual-pass Secure Hash Algorithm 256-bit (SHA-256) manifest engine.

use crate::core::fsutil::write_new_bytes;
use crate::core::hash::{hashes_equal, sha256_file};
use crate::core::swgde::SwgdeAcquisitionMetadata;
use crate::core::timeutil::utc_now_iso8601;
use crate::error::{Result, VfError};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManifestEntry {
    pub relative_path: String,
    pub size_bytes: u64,
    pub acquisition_sha256: String,
    pub verification_sha256: String,
    pub hashes_match: bool,
    pub hash_method: String,
    pub incomplete: bool,
    pub incomplete_reason: Option<String>,
    pub verified_utc: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManifestDocument {
    pub schema: String,
    pub hash_algorithm: String,
    pub hash_standard: String,
    pub dual_pass: bool,
    pub verification_pass_note: String,
    pub generated_utc: String,
    pub metadata: SwgdeAcquisitionMetadata,
    pub artifacts: Vec<ManifestEntry>,
    pub tamper_detected: bool,
    pub incomplete_count: usize,
    pub unverified_count: usize,
    pub manifest_complete: bool,
    pub walk_errors: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct AcquisitionHashLedger {
    hashes: BTreeMap<String, String>,
    methods: BTreeMap<String, String>,
    incomplete: BTreeMap<String, String>,
}

impl AcquisitionHashLedger {
    pub fn record_file(&mut self, output_root: &Path, path: &Path) -> Result<String> {
        let hash = sha256_file(path)?;
        let relative = relative_key(output_root, path);
        self.hashes.insert(relative.clone(), hash.clone());
        self.methods
            .entry(relative)
            .or_insert_with(|| "post-write".into());
        Ok(hash)
    }

    pub fn record_hash(&mut self, relative_path: &str, hash: String) {
        self.record_hash_with_method(relative_path, hash, "streaming-acquisition");
    }

    pub fn record_hash_with_method(&mut self, relative_path: &str, hash: String, method: &str) {
        let key = normalize_rel(relative_path);
        self.hashes.insert(key.clone(), hash);
        self.methods.insert(key, method.to_string());
    }

    pub fn mark_incomplete(&mut self, relative_path: &str, reason: impl Into<String>) {
        self.incomplete
            .insert(normalize_rel(relative_path), reason.into());
    }

    pub fn acquisition_hash(&self, relative_path: &str) -> Option<&String> {
        self.hashes.get(&normalize_rel(relative_path))
    }

    pub fn hash_method(&self, relative_path: &str) -> Option<&String> {
        self.methods.get(&normalize_rel(relative_path))
    }
}

fn normalize_rel(path: &str) -> String {
    path.replace('\\', "/")
}

fn relative_key(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

pub fn write_json_artifact<T: Serialize>(
    output_root: &Path,
    relative: &str,
    value: &T,
    ledger: &mut AcquisitionHashLedger,
) -> Result<PathBuf> {
    let path = output_root.join(relative);
    let data = serde_json::to_vec_pretty(value)?;
    write_new_bytes(&path, &data)?;
    ledger.record_file(output_root, &path)?;
    Ok(path)
}

pub fn write_text_artifact(
    output_root: &Path,
    relative: &str,
    text: &str,
    ledger: &mut AcquisitionHashLedger,
) -> Result<PathBuf> {
    let path = output_root.join(relative);
    write_new_bytes(&path, text.as_bytes())?;
    ledger.record_file(output_root, &path)?;
    Ok(path)
}

fn should_skip_manifest_file(relative: &str) -> bool {
    relative == "manifest.json"
        || relative == "manifest.sha256"
        || relative == "SHA256SUMS"
}

pub fn build_manifest(
    output_root: &Path,
    ledger: &AcquisitionHashLedger,
    metadata: SwgdeAcquisitionMetadata,
) -> Result<ManifestDocument> {
    let mut artifacts = Vec::new();
    let mut walk_errors = Vec::new();
    for entry in WalkDir::new(output_root) {
        let entry = match entry {
            Ok(e) => e,
            Err(err) => {
                walk_errors.push(format!("Manifest walk error: {err}"));
                continue;
            }
        };
        if !entry.file_type().is_file() {
            continue;
        }
        let relative = relative_key(output_root, entry.path());
        if should_skip_manifest_file(&relative) {
            continue;
        }
        let verification = match sha256_file(entry.path()) {
            Ok(hash) => hash,
            Err(err) => {
                walk_errors.push(format!("Unable to hash {relative}: {err}"));
                artifacts.push(ManifestEntry {
                    relative_path: relative.clone(),
                    size_bytes: 0,
                    acquisition_sha256: ledger
                        .acquisition_hash(&relative)
                        .cloned()
                        .unwrap_or_default(),
                    verification_sha256: String::new(),
                    hashes_match: false,
                    hash_method: ledger
                        .hash_method(&relative)
                        .cloned()
                        .unwrap_or_else(|| "missing".into()),
                    incomplete: true,
                    incomplete_reason: Some(format!("Verification hash failed: {err}")),
                    verified_utc: utc_now_iso8601(),
                });
                continue;
            }
        };
        let recorded = ledger.acquisition_hash(&relative).cloned();
        let missing_acquisition = recorded.is_none();
        let acquisition = recorded.unwrap_or_default();
        let hashes_match = !missing_acquisition && hashes_equal(&acquisition, &verification);
        let mut incomplete_reason = ledger.incomplete.get(&relative).cloned();
        if missing_acquisition {
            incomplete_reason = Some(
                incomplete_reason.unwrap_or_else(|| {
                    "No acquisition-time hash was recorded. The artifact is unverified.".into()
                }),
            );
        }
        let size_bytes = match entry.metadata() {
            Ok(m) => m.len(),
            Err(err) => {
                walk_errors.push(format!("Unable to read metadata for {relative}: {err}"));
                0
            }
        };
        artifacts.push(ManifestEntry {
            relative_path: relative.clone(),
            size_bytes,
            acquisition_sha256: acquisition,
            verification_sha256: verification,
            hashes_match,
            hash_method: ledger
                .hash_method(&relative)
                .cloned()
                .unwrap_or_else(|| "missing".into()),
            incomplete: incomplete_reason.is_some(),
            incomplete_reason,
            verified_utc: utc_now_iso8601(),
        });
    }
    artifacts.sort_by(|a, b| a.relative_path.cmp(&b.relative_path));
    let tamper_detected = artifacts.iter().any(|a| !a.hashes_match);
    let incomplete_count = artifacts.iter().filter(|a| a.incomplete).count();
    let unverified_count = artifacts
        .iter()
        .filter(|a| a.hash_method == "missing" || a.acquisition_sha256.is_empty())
        .count();
    let manifest_complete = walk_errors.is_empty() && unverified_count == 0 && !tamper_detected;
    Ok(ManifestDocument {
        schema: "volatilefirst.manifest.v1".into(),
        hash_algorithm: "SHA-256".into(),
        hash_standard: "National Institute of Standards and Technology (NIST) Federal Information Processing Standards (FIPS) 180-4".into(),
        dual_pass: true,
        verification_pass_note: "The verification Secure Hash Algorithm 256-bit (SHA-256) is a second verification pass by the same tool after the artifact was written. It is not an independent third-party hash.".into(),
        generated_utc: utc_now_iso8601(),
        metadata,
        artifacts,
        tamper_detected,
        incomplete_count,
        unverified_count,
        manifest_complete,
        walk_errors,
    })
}

pub fn write_manifest_files(output_root: &Path, document: &ManifestDocument) -> Result<()> {
    let json_path = output_root.join("manifest.json");
    let json = serde_json::to_vec_pretty(document)?;
    write_or_replace_packaging_file(&json_path, &json)?;

    let mut sha_lines = String::new();
    sha_lines.push_str("# VolatileFirst dual-pass Secure Hash Algorithm 256-bit (SHA-256) manifest\n");
    sha_lines.push_str("# Format: acquisition_sha256 verification_sha256 match incomplete relative_path\n");
    for artifact in &document.artifacts {
        sha_lines.push_str(&format!(
            "{} {} {} {} {}\n",
            if artifact.acquisition_sha256.is_empty() {
                "MISSING"
            } else {
                &artifact.acquisition_sha256
            },
            artifact.verification_sha256,
            if artifact.hashes_match { "MATCH" } else { "MISMATCH" },
            if artifact.incomplete { "INCOMPLETE" } else { "COMPLETE" },
            artifact.relative_path
        ));
    }
    let sha_path = output_root.join("manifest.sha256");
    write_or_replace_packaging_file(&sha_path, sha_lines.as_bytes())?;

    let mut sums = String::new();
    for artifact in &document.artifacts {
        sums.push_str(&format!(
            "{}  {}\n",
            artifact.verification_sha256, artifact.relative_path
        ));
    }
    let sums_path = output_root.join("SHA256SUMS");
    write_or_replace_packaging_file(&sums_path, sums.as_bytes())?;
    Ok(())
}

fn write_or_replace_packaging_file(path: &Path, data: &[u8]) -> Result<()> {
    if path.exists() {
        fs::remove_file(path).map_err(|e| VfError::io_path(path, e))?;
    }
    write_new_bytes(path, data)
}

pub fn verify_manifest(output_root: &Path) -> Result<ManifestDocument> {
    let json_path = output_root.join("manifest.json");
    let data = fs::read(&json_path).map_err(|e| VfError::io_path(&json_path, e))?;
    let mut document: ManifestDocument = serde_json::from_slice(&data)?;
    let mut tamper = false;
    for artifact in &mut document.artifacts {
        let path = output_root.join(&artifact.relative_path);
        if !path.exists() {
            artifact.hashes_match = false;
            artifact.incomplete = true;
            artifact.incomplete_reason = Some("Artifact listed in the manifest is missing.".into());
            tamper = true;
            continue;
        }
        let current = sha256_file(&path)?;
        artifact.verification_sha256 = current.clone();
        artifact.hashes_match = !artifact.acquisition_sha256.is_empty()
            && hashes_equal(&artifact.acquisition_sha256, &current);
        artifact.verified_utc = utc_now_iso8601();
        if !artifact.hashes_match {
            tamper = true;
        }
    }
    document.tamper_detected = tamper;
    document.generated_utc = utc_now_iso8601();
    document.manifest_complete = !tamper && document.unverified_count == 0 && document.walk_errors.is_empty();
    Ok(document)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::swgde::SwgdeAcquisitionMetadata;
    use tempfile::tempdir;

    fn metadata() -> SwgdeAcquisitionMetadata {
        SwgdeAcquisitionMetadata::new_partial(
            "abc".into(),
            "E:\\case".into(),
            "examiner".into(),
            "CASE-1".into(),
            utc_now_iso8601(),
            false,
        )
    }

    #[test]
    fn dual_pass_manifest_matches_and_detects_tamper() {
        let dir = tempdir().unwrap();
        let mut ledger = AcquisitionHashLedger::default();
        write_text_artifact(dir.path(), "notes.txt", "original", &mut ledger).unwrap();
        write_json_artifact(dir.path(), "phase0.json", &serde_json::json!({"ok": true}), &mut ledger)
            .unwrap();
        let doc = build_manifest(dir.path(), &ledger, metadata()).unwrap();
        write_manifest_files(dir.path(), &doc).unwrap();
        assert!(!doc.tamper_detected);
        assert!(doc.artifacts.iter().all(|a| a.hashes_match));
        assert!(doc.artifacts.iter().all(|a| a.acquisition_sha256 == a.verification_sha256));

        fs::write(dir.path().join("notes.txt"), "tampered").unwrap();
        let verified = verify_manifest(dir.path()).unwrap();
        assert!(verified.tamper_detected);
        assert!(verified
            .artifacts
            .iter()
            .any(|a| a.relative_path == "notes.txt" && !a.hashes_match));
    }

    #[test]
    fn incomplete_flag_is_preserved() {
        let dir = tempdir().unwrap();
        let mut ledger = AcquisitionHashLedger::default();
        write_text_artifact(dir.path(), "ram/partial.txt", "partial", &mut ledger).unwrap();
        ledger.mark_incomplete("ram/partial.txt", "Random Access Memory (RAM) plug-in blocked");
        let doc = build_manifest(dir.path(), &ledger, metadata()).unwrap();
        let entry = doc
            .artifacts
            .iter()
            .find(|a| a.relative_path == "ram/partial.txt")
            .unwrap();
        assert!(entry.incomplete);
        assert_eq!(doc.incomplete_count, 1);
    }

    #[test]
    fn missing_acquisition_hash_is_not_backfilled() {
        let dir = tempdir().unwrap();
        fs::write(dir.path().join("orphan.txt"), "no-ledger").unwrap();
        let ledger = AcquisitionHashLedger::default();
        let doc = build_manifest(dir.path(), &ledger, metadata()).unwrap();
        let entry = doc
            .artifacts
            .iter()
            .find(|a| a.relative_path == "orphan.txt")
            .unwrap();
        assert!(entry.acquisition_sha256.is_empty());
        assert!(!entry.hashes_match);
        assert!(entry.incomplete);
        assert!(!doc.manifest_complete);
        assert_eq!(doc.unverified_count, 1);
    }
}
