//! Output path policy: refuse writes to the target operating system drive by default.

use crate::core::fsutil::folder_is_nonempty;
use crate::core::log::CollectionLog;
use crate::error::{Result, VfError};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct OutputPathDecision {
    pub resolved: PathBuf,
    pub on_system_drive: bool,
    pub override_used: bool,
}

#[derive(Debug, Clone, Default)]
pub struct DestinationInspection {
    pub drive_type: Option<String>,
    pub recognized_root: bool,
    pub internal_fixed: bool,
    pub removable: bool,
    pub network: bool,
    pub file_system: Option<String>,
    pub free_bytes: Option<u64>,
    pub capacity_bytes: Option<u64>,
}

pub fn resolve_output_path(path: &Path) -> Result<PathBuf> {
    if path.exists() {
        return std::fs::canonicalize(path).map_err(|e| VfError::io_path(path, e));
    }
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() && parent.exists() {
            let parent_canon =
                std::fs::canonicalize(parent).map_err(|e| VfError::io_path(parent, e))?;
            if let Some(name) = path.file_name() {
                return Ok(parent_canon.join(name));
            }
        }
    }
    if path.is_absolute() {
        Ok(path.to_path_buf())
    } else {
        let cwd = std::env::current_dir()?;
        Ok(cwd.join(path))
    }
}

pub fn enforce_output_policy(
    output: &Path,
    system_drive_root: &Path,
    allow_system_drive_output: bool,
    log: Option<&CollectionLog>,
    same_drive: impl Fn(&Path, &Path) -> bool,
) -> Result<OutputPathDecision> {
    let resolved = resolve_output_path(output)?;
    let on_system_drive = same_drive(&resolved, system_drive_root);
    if on_system_drive && !allow_system_drive_output {
        if let Some(log) = log {
            let _ = log.error(&format!(
                "Refusing to write output to the target operating system drive: {}",
                resolved.display()
            ));
        }
        return Err(VfError::SystemDriveOutput { path: resolved });
    }
    if on_system_drive && allow_system_drive_output {
        let warning = format!(
            "WARNING: --allow-system-drive-output is active. Collection output will be written to the target operating system drive at {}. This override violates the default zero-target-write policy and is recorded for the examiner.",
            resolved.display()
        );
        if let Some(log) = log {
            let _ = log.warn(&warning);
        } else {
            eprintln!("{warning}");
        }
    }
    Ok(OutputPathDecision {
        resolved,
        on_system_drive,
        override_used: on_system_drive && allow_system_drive_output,
    })
}

pub fn enforce_destination_inspection(
    resolved: &Path,
    inspection: &DestinationInspection,
    allow_override: bool,
) -> Result<()> {
    if inspection.network {
        return Err(VfError::DestinationRefused {
            path: resolved.to_path_buf(),
            reason: "mapped network drives are not allowed as collection destinations".into(),
        });
    }
    if !inspection.recognized_root && !allow_override {
        return Err(VfError::DestinationRefused {
            path: resolved.to_path_buf(),
            reason: "destination root could not be recognized; pass --allow-system-drive-output only after confirming the media".into(),
        });
    }
    if inspection.internal_fixed && !allow_override {
        return Err(VfError::DestinationRefused {
            path: resolved.to_path_buf(),
            reason: "destination is an internal fixed disk; use removable collection media or pass --allow-system-drive-output".into(),
        });
    }
    Ok(())
}

pub fn refuse_nonempty_output(path: &Path) -> Result<()> {
    if folder_is_nonempty(path)? {
        return Err(VfError::OutputFolderNotEmpty {
            path: path.to_path_buf(),
        });
    }
    Ok(())
}

pub fn default_plugins_dir(exe_path: &Path) -> PathBuf {
    exe_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("plugins")
}

pub fn timestamped_case_folder(base: &Path) -> PathBuf {
    let stamp = chrono::Local::now().format("%Y%m%d-%H%M%S");
    base.join(format!("CASE-{stamp}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn refuses_system_drive_without_override() {
        let dir = tempdir().unwrap();
        let err = enforce_output_policy(dir.path(), Path::new("/"), false, None, |_, _| true)
            .unwrap_err();
        match err {
            VfError::SystemDriveOutput { .. } => {}
            other => panic!("unexpected error: {other}"),
        }
    }

    #[test]
    fn allows_system_drive_with_override() {
        let dir = tempdir().unwrap();
        let decision =
            enforce_output_policy(dir.path(), Path::new("/"), true, None, |_, _| true).unwrap();
        assert!(decision.on_system_drive);
        assert!(decision.override_used);
    }

    #[test]
    fn allows_non_system_drive() {
        let dir = tempdir().unwrap();
        let decision =
            enforce_output_policy(dir.path(), Path::new("/"), false, None, |_, _| false).unwrap();
        assert!(!decision.on_system_drive);
        assert!(!decision.override_used);
    }

    #[test]
    fn refuses_internal_fixed_destination() {
        let inspection = DestinationInspection {
            recognized_root: true,
            internal_fixed: true,
            ..DestinationInspection::default()
        };
        let err = enforce_destination_inspection(Path::new("C:\\case"), &inspection, false).unwrap_err();
        match err {
            VfError::DestinationRefused { .. } => {}
            other => panic!("unexpected error: {other}"),
        }
    }
}
