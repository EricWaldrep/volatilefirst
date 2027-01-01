//! Coordinated Universal Time (UTC) International Organization for Standardization (ISO) 8601 collection audit log.

use crate::core::fsutil::create_new_file;
use crate::core::swgde;
use crate::core::timeutil::utc_now_iso8601;
use crate::error::{Result, VfError};
use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogLevel {
    Info,
    Warn,
    Error,
    Action,
}

impl LogLevel {
    fn as_str(self) -> &'static str {
        match self {
            LogLevel::Info => "INFO",
            LogLevel::Warn => "WARN",
            LogLevel::Error => "ERROR",
            LogLevel::Action => "ACTION",
        }
    }
}

pub struct CollectionLog {
    path: PathBuf,
    file: Mutex<Option<File>>,
    echo_stderr: bool,
}

impl CollectionLog {
    pub fn create(path: &Path, echo_stderr: bool) -> Result<Self> {
        let file = create_new_file(path)?;
        let log = Self {
            path: path.to_path_buf(),
            file: Mutex::new(Some(file)),
            echo_stderr,
        };
        log.write_line(LogLevel::Info, "VolatileFirst collection log opened")?;
        log.write_line(LogLevel::Info, swgde::LIVE_COLLECTION_DISCLOSURE)?;
        Ok(log)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn info(&self, message: &str) -> Result<()> {
        self.write_line(LogLevel::Info, message)
    }

    pub fn warn(&self, message: &str) -> Result<()> {
        self.write_line(LogLevel::Warn, message)
    }

    pub fn error(&self, message: &str) -> Result<()> {
        self.write_line(LogLevel::Error, message)
    }

    pub fn action(&self, message: &str) -> Result<()> {
        self.write_line(LogLevel::Action, message)
    }

    pub fn write_line(&self, level: LogLevel, message: &str) -> Result<()> {
        let line = format!("{} [{}] {}\n", utc_now_iso8601(), level.as_str(), message);
        {
            let mut guard = self.file.lock().expect("collection log mutex");
            let file = guard.as_mut().ok_or_else(|| {
                VfError::LogWrite("collection.log is already closed".into())
            })?;
            file.write_all(line.as_bytes())
                .map_err(|e| VfError::io_path(&self.path, e))?;
            file.flush().map_err(|e| VfError::io_path(&self.path, e))?;
            file.sync_all().map_err(|e| VfError::io_path(&self.path, e))?;
        }
        if self.echo_stderr {
            eprint!("{line}");
        }
        Ok(())
    }

    /// Flush, sync, and close the log so a later hash covers the final bytes.
    pub fn finalize(&self) -> Result<()> {
        let mut guard = self.file.lock().expect("collection log mutex");
        if let Some(mut file) = guard.take() {
            file.flush().map_err(|e| VfError::io_path(&self.path, e))?;
            file.sync_all().map_err(|e| VfError::io_path(&self.path, e))?;
        }
        Ok(())
    }
}
