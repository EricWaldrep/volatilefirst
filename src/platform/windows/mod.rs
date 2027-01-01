//! Windows-native collectors, BitLocker queries, Authenticode checks, and Win32 GUI.

pub mod authenticode;
pub mod bitlocker;
pub mod codeintegrity;
pub mod collectors;
pub mod gui;
pub mod preflight;
pub mod volumes;

use super::{CollectOptions, HostPlatform, ImageSource, ImageSourceKind};
use crate::core::encryption::EncryptionSnapshot;
use crate::core::imager::{image_block_source, BlockSource, ImageRequest, ImagingReport};
use crate::core::phases::Phase2Step;
use crate::core::ram::{DiscoveredPlugin, LaunchResult, SignatureStatus};
use crate::core::types::{
    HardwareIdentity, PreflightSnapshot, VolatileSnapshot, VolumeFsInfo,
};
use crate::error::{Result, VfError};
use std::path::{Path, PathBuf};
use std::process::Command;

pub struct WindowsPlatform;

impl WindowsPlatform {
    pub fn new() -> Self {
        Self
    }
}

impl crate::core::ram::SignatureVerifier for WindowsPlatform {
    fn verify(&self, path: &Path) -> SignatureStatus {
        authenticode::verify_authenticode(path)
    }

    fn inspect(&self, path: &Path) -> crate::core::ram::SignatureInspection {
        authenticode::inspect_authenticode(path)
    }
}

impl crate::core::ram::PluginLauncher for WindowsPlatform {
    fn launch(&self, plugin: &DiscoveredPlugin, output_dir: &Path) -> Result<LaunchResult> {
        std::fs::create_dir_all(output_dir).map_err(|e| VfError::io_path(output_dir, e))?;
        let argv = crate::core::ram::plugin_command_line(plugin.kind, &plugin.path, output_dir);
        if argv.is_empty() {
            return Err(VfError::msg("Plug-in command line was empty"));
        }
        let expected = output_dir.join(match plugin.kind {
            crate::core::ram::PluginKind::MagnetDumpIt => "memory-dumpit.raw",
            crate::core::ram::PluginKind::MagnetRamCapture => "memory-magnet.raw",
            crate::core::ram::PluginKind::BelkasoftLiveRamCapturer => "memory-belkasoft.raw",
            crate::core::ram::PluginKind::WinPmemSignedRc2 => "memory-winpmem.raw",
        });
        if expected.exists() {
            return Err(VfError::msg(format!(
                "Refusing Random Access Memory (RAM) capture because {} already exists from an earlier run.",
                expected.display()
            )));
        }
        let output = Command::new(&argv[0])
            .args(&argv[1..])
            .current_dir(output_dir)
            .output()
            .map_err(|e| VfError::msg(format!("Failed to launch {}: {e}", plugin.path.display())))?;
        let artifact = if expected.exists() {
            Some(expected)
        } else {
            None
        };
        Ok(LaunchResult {
            exit_code: output.status.code().unwrap_or(-1),
            output_artifact: artifact,
            notes: vec![
                format!("stdout: {}", String::from_utf8_lossy(&output.stdout).trim()),
                format!("stderr: {}", String::from_utf8_lossy(&output.stderr).trim()),
            ],
        })
    }
}

impl HostPlatform for WindowsPlatform {
    fn platform_name(&self) -> &'static str {
        "windows"
    }

    fn preflight(&self) -> Result<PreflightSnapshot> {
        preflight::collect_preflight()
    }

    fn collect_phase2_step(
        &self,
        step: Phase2Step,
        snapshot: &mut VolatileSnapshot,
        options: &CollectOptions,
    ) -> Result<()> {
        collectors::collect_step(step, snapshot, options)
    }

    fn detect_encryption_preliminary(&self, options: &CollectOptions) -> Result<EncryptionSnapshot> {
        bitlocker::detect_encryption_preliminary(options)
    }

    fn detect_encryption(&self, options: &CollectOptions) -> Result<EncryptionSnapshot> {
        bitlocker::detect_encryption(options)
    }

    fn list_image_sources(&self, requested: &[String], destination: &Path) -> Result<Vec<ImageSource>> {
        volumes::list_image_sources(requested, destination)
    }

    fn list_existing_vss(&self) -> Result<Vec<ImageSource>> {
        volumes::list_existing_vss()
    }

    fn image_source(
        &self,
        source: &ImageSource,
        dest_dir: &Path,
        dest_stem: &str,
        segment_size: Option<u64>,
        fs_info: &VolumeFsInfo,
    ) -> Result<ImagingReport> {
        let mut block = volumes::WindowsVolumeSource::open(&source.path)?;
        image_block_source(
            &mut block,
            &ImageRequest {
                source_label: source.label.clone(),
                dest_dir: dest_dir.to_path_buf(),
                dest_stem: dest_stem.to_string(),
                segment_size,
                block_size: crate::core::imager::DEFAULT_BLOCK_SIZE,
                file_system: fs_info.file_system.clone(),
                free_bytes: fs_info.free_bytes,
            },
        )
    }

    fn system_drive_root(&self) -> PathBuf {
        volumes::system_drive_root()
    }

    fn same_drive(&self, path: &Path, system_root: &Path) -> bool {
        volumes::same_drive(path, system_root)
    }

    fn volume_fs_info(&self, path: &Path) -> VolumeFsInfo {
        volumes::volume_fs_info(path)
    }

    fn hardware_identity(&self) -> HardwareIdentity {
        preflight::hardware_identity()
    }

    fn current_exe(&self) -> PathBuf {
        std::env::current_exe().unwrap_or_else(|_| PathBuf::from("volatilefirst.exe"))
    }

    fn code_integrity_events(&self) -> Vec<String> {
        codeintegrity::recent_block_events()
    }

    fn ftk_imager_path(&self, plugins_dir: &Path) -> Option<PathBuf> {
        for name in ["ftkimager.exe", "FTK Imager.exe", "ftkimager64.exe"] {
            let candidate = plugins_dir.join(name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
        None
    }

    fn run_ftk_imager(&self, imager: &Path, source: &ImageSource, dest_dir: &Path) -> Result<PathBuf> {
        std::fs::create_dir_all(dest_dir).map_err(|e| VfError::io_path(dest_dir, e))?;
        let stem = dest_dir.join(sanitize(&source.label));
        let dest = PathBuf::from(format!("{}.E01", stem.display()));
        let status = Command::new(imager)
            .arg(source.path.as_os_str())
            .arg(&stem)
            .arg("--e01")
            .status()
            .map_err(|e| VfError::msg(format!("Forensic Toolkit (FTK) Imager launch failed: {e}")))?;
        if !status.success() {
            return Err(VfError::msg(format!(
                "Forensic Toolkit (FTK) Imager exited with {status}"
            )));
        }
        if dest.exists() {
            Ok(dest)
        } else if stem.exists() {
            Ok(stem)
        } else {
            Err(VfError::msg(
                "Forensic Toolkit (FTK) Imager finished without producing an Expert Witness Format (E01) file.",
            ))
        }
    }
}

fn sanitize(label: &str) -> String {
    label
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect()
}

pub fn to_wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

pub fn from_wide(buf: &[u16]) -> String {
    let len = buf.iter().position(|c| *c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..len])
}

pub fn from_wide_multi(buf: &[u16]) -> Vec<String> {
    let mut out = Vec::new();
    let mut start = 0usize;
    for (index, value) in buf.iter().enumerate() {
        if *value == 0 {
            if index > start {
                out.push(String::from_utf16_lossy(&buf[start..index]));
            } else if index == start && !out.is_empty() {
                break;
            }
            start = index + 1;
        }
    }
    out
}

// Silence unused import warning if ImagingReport is only used in trait signatures.
#[allow(dead_code)]
fn _kind_file() -> ImageSourceKind {
    ImageSourceKind::LogicalVolume
}

pub struct UnusedBlock;
impl BlockSource for UnusedBlock {
    fn len(&mut self) -> Result<u64> {
        Ok(0)
    }
    fn read_at(&mut self, _offset: u64, _buf: &mut [u8]) -> std::io::Result<usize> {
        Ok(0)
    }
}
