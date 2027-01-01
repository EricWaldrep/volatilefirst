//! Evidence-safe file writes: create-new only, flush, and sync to disk.

use crate::error::{Result, VfError};
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::Path;

pub fn create_new_file(path: &Path) -> Result<File> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            std::fs::create_dir_all(parent).map_err(|e| VfError::io_path(parent, e))?;
        }
    }
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|e| VfError::io_path(path, e))
}

pub fn write_new_bytes(path: &Path, data: &[u8]) -> Result<()> {
    let mut file = create_new_file(path)?;
    file.write_all(data)
        .map_err(|e| VfError::io_path(path, e))?;
    file.flush().map_err(|e| VfError::io_path(path, e))?;
    file.sync_all().map_err(|e| VfError::io_path(path, e))?;
    Ok(())
}

pub fn write_new_text(path: &Path, text: &str) -> Result<()> {
    write_new_bytes(path, text.as_bytes())
}

pub fn sync_file(path: &Path) -> Result<()> {
    let file = File::open(path).map_err(|e| VfError::io_path(path, e))?;
    file.sync_all().map_err(|e| VfError::io_path(path, e))?;
    Ok(())
}

pub fn folder_is_nonempty(path: &Path) -> Result<bool> {
    if !path.exists() {
        return Ok(false);
    }
    if !path.is_dir() {
        return Ok(true);
    }
    let mut entries = std::fs::read_dir(path).map_err(|e| VfError::io_path(path, e))?;
    Ok(entries.next().is_some())
}
