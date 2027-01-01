//! Host platform abstraction and operating-system specific collectors.

pub mod mock;

#[cfg(not(windows))]
pub mod linux;

#[cfg(windows)]
pub mod windows;

use crate::core::encryption::EncryptionSnapshot;
use crate::core::imager::ImagingReport;
use crate::core::ram::{PluginLauncher, SignatureVerifier};
use crate::core::types::{
    HardwareIdentity, PreflightSnapshot, VolatileSnapshot, VolumeFsInfo,
};
use crate::error::Result;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct CollectOptions {
    pub capture_clipboard: bool,
    pub export_efs: bool,
    pub include_bitlocker_recovery_passwords: bool,
    pub output_dir: PathBuf,
}

pub trait HostPlatform: SignatureVerifier + PluginLauncher {
    fn platform_name(&self) -> &'static str;
    fn preflight(&self) -> Result<PreflightSnapshot>;
    fn collect_phase2_step(
        &self,
        step: crate::core::phases::Phase2Step,
        snapshot: &mut VolatileSnapshot,
        options: &CollectOptions,
    ) -> Result<()>;
    fn detect_encryption_preliminary(&self, options: &CollectOptions) -> Result<EncryptionSnapshot> {
        self.detect_encryption(options)
    }
    fn detect_encryption(&self, options: &CollectOptions) -> Result<EncryptionSnapshot>;
    fn list_image_sources(&self, requested: &[String], destination: &Path) -> Result<Vec<ImageSource>>;
    fn inspect_plugin(&self, path: &Path) -> crate::core::ram::SignatureInspection {
        crate::core::ram::SignatureVerifier::inspect(self, path)
    }
    fn list_existing_vss(&self) -> Result<Vec<ImageSource>>;
    fn image_source(
        &self,
        source: &ImageSource,
        dest_dir: &Path,
        dest_stem: &str,
        segment_size: Option<u64>,
        fs_info: &VolumeFsInfo,
    ) -> Result<ImagingReport>;
    fn system_drive_root(&self) -> PathBuf;
    fn same_drive(&self, path: &Path, system_root: &Path) -> bool;
    fn volume_fs_info(&self, path: &Path) -> VolumeFsInfo;
    fn hardware_identity(&self) -> HardwareIdentity;
    fn current_exe(&self) -> PathBuf;
    fn code_integrity_events(&self) -> Vec<String>;
    fn ftk_imager_path(&self, plugins_dir: &Path) -> Option<PathBuf>;
    fn run_ftk_imager(&self, imager: &Path, source: &ImageSource, dest_dir: &Path) -> Result<PathBuf>;
}

#[derive(Debug, Clone)]
pub struct ImageSource {
    pub label: String,
    pub path: PathBuf,
    pub kind: ImageSourceKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImageSourceKind {
    LogicalVolume,
    ExistingVss,
    File,
}

pub fn default_platform() -> Box<dyn HostPlatform> {
    #[cfg(windows)]
    {
        Box::new(windows::WindowsPlatform::new())
    }
    #[cfg(not(windows))]
    {
        Box::new(linux::LinuxPlatform::new())
    }
}
