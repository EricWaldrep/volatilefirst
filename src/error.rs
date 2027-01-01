//! Shared error type for VolatileFirst.

use std::path::PathBuf;

#[derive(Debug, thiserror::Error)]
pub enum VfError {
    #[error("{0}")]
    Message(String),

    #[error("I/O error at {path}: {source}")]
    IoPath {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error(transparent)]
    Io(#[from] std::io::Error),

    #[error(transparent)]
    Json(#[from] serde_json::Error),

    #[error("output path {path} is on the target operating system drive; pass --allow-system-drive-output to override")]
    SystemDriveOutput { path: PathBuf },

    #[error("output path {path} is not an allowed collection destination: {reason}")]
    DestinationRefused { path: PathBuf, reason: String },

    #[error("output folder {path} already exists and is not empty; choose a fresh case folder")]
    OutputFolderNotEmpty { path: PathBuf },

    #[error("collection aborted: {0}")]
    Aborted(String),

    #[error("collection cancelled: {0}")]
    Cancelled(String),

    #[error("collection log write failed: {0}")]
    LogWrite(String),
}

pub type Result<T> = std::result::Result<T, VfError>;

impl VfError {
    pub fn msg(text: impl Into<String>) -> Self {
        Self::Message(text.into())
    }

    pub fn io_path(path: impl Into<PathBuf>, source: std::io::Error) -> Self {
        Self::IoPath {
            path: path.into(),
            source,
        }
    }
}
