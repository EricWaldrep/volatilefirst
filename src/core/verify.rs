//! Command-Line Interface (CLI) verification of a packaged case folder.

use crate::core::hash::sha256_file;
use crate::core::manifest::verify_manifest;
use crate::error::{Result, VfError};
use std::path::Path;

#[derive(Debug, Clone)]
pub struct VerifyReport {
    pub files_checked: usize,
    pub mismatches: Vec<String>,
    pub missing: Vec<String>,
    pub sha256sums_mismatches: Vec<String>,
}

pub fn verify_case_dir(case_dir: &Path) -> Result<VerifyReport> {
    if !case_dir.is_dir() {
        return Err(VfError::msg(format!(
            "Case folder does not exist: {}",
            case_dir.display()
        )));
    }
    let document = verify_manifest(case_dir)?;
    let mut mismatches = Vec::new();
    let mut missing = Vec::new();
    for artifact in &document.artifacts {
        let path = case_dir.join(&artifact.relative_path);
        if !path.exists() {
            missing.push(artifact.relative_path.clone());
            continue;
        }
        if !artifact.hashes_match {
            mismatches.push(artifact.relative_path.clone());
        }
    }
    let mut sha256sums_mismatches = Vec::new();
    let sums_path = case_dir.join("SHA256SUMS");
    if !sums_path.exists() {
        return Err(VfError::msg(
            "SHA256SUMS is missing from the case folder.",
        ));
    }
    if sums_path.exists() {
        let text = std::fs::read_to_string(&sums_path).map_err(|e| VfError::io_path(&sums_path, e))?;
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let mut parts = line.splitn(2, "  ");
            let expected = parts.next().unwrap_or("").trim();
            let relative = parts.next().unwrap_or("").trim();
            if expected.is_empty() || relative.is_empty() {
                sha256sums_mismatches.push(format!("Unreadable SHA256SUMS line: {line}"));
                continue;
            }
            let path = case_dir.join(relative);
            match sha256_file(&path) {
                Ok(actual) if actual.eq_ignore_ascii_case(expected) => {}
                Ok(_) => sha256sums_mismatches.push(relative.to_string()),
                Err(_) => missing.push(relative.to_string()),
            }
        }
    }
    for entry in walkdir::WalkDir::new(case_dir).into_iter().flatten() {
        if !entry.file_type().is_file() {
            continue;
        }
        let relative = entry
            .path()
            .strip_prefix(case_dir)
            .unwrap_or(entry.path())
            .to_string_lossy()
            .replace('\\', "/");
        if relative == "manifest.json" || relative == "manifest.sha256" || relative == "SHA256SUMS" {
            continue;
        }
        if !document
            .artifacts
            .iter()
            .any(|artifact| artifact.relative_path == relative)
        {
            mismatches.push(format!("Unexpected file not listed in the manifest: {relative}"));
        }
    }
    Ok(VerifyReport {
        files_checked: document.artifacts.len(),
        mismatches,
        missing,
        sha256sums_mismatches,
    })
}
