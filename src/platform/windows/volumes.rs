//! Read-only volume access, destination file system checks, and existing Volume Shadow Copy Service (VSS) listing.

use super::{from_wide, to_wide};
use crate::core::imager::BlockSource;
use crate::core::types::VolumeFsInfo;
use crate::error::{Result, VfError};
use crate::platform::{ImageSource, ImageSourceKind};
use serde::Deserialize;
use std::path::{Path, PathBuf};
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, GetDiskFreeSpaceExW, GetVolumeInformationW, ReadFile, SetFilePointerEx,
    FILE_ATTRIBUTE_NORMAL, FILE_BEGIN, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    OPEN_EXISTING,
};
use windows::Win32::System::Ioctl::IOCTL_DISK_GET_LENGTH_INFO;
use windows::Win32::System::IO::DeviceIoControl;
use windows::Win32::Storage::FileSystem::FILE_FLAG_SEQUENTIAL_SCAN;
use wmi::{COMLibrary, WMIConnection};

pub struct WindowsVolumeSource {
    handle: HANDLE,
    len: u64,
}

impl WindowsVolumeSource {
    pub fn open(path: &Path) -> Result<Self> {
        let wide = to_wide(&path.to_string_lossy());
        let handle = unsafe {
            CreateFileW(
                windows::core::PCWSTR(wide.as_ptr()),
                0x80000000, // GENERIC_READ
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                None,
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN,
                None,
            )
        }
        .map_err(|e| VfError::msg(format!("Read-only open failed for {}: {e}", path.display())))?;
        let mut length = 0i64;
        let mut returned = 0u32;
        let ok = unsafe {
            DeviceIoControl(
                handle,
                IOCTL_DISK_GET_LENGTH_INFO,
                None,
                0,
                Some(&mut length as *mut _ as *mut _),
                std::mem::size_of::<i64>() as u32,
                Some(&mut returned),
                None,
            )
        };
        let len = if ok.is_ok() && length > 0 {
            length as u64
        } else {
            std::fs::metadata(path).map(|m| m.len()).unwrap_or(0)
        };
        Ok(Self { handle, len })
    }
}

impl Drop for WindowsVolumeSource {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseHandle(self.handle);
        }
    }
}

impl BlockSource for WindowsVolumeSource {
    fn len(&mut self) -> Result<u64> {
        Ok(self.len)
    }

    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        unsafe {
            SetFilePointerEx(self.handle, offset as i64, None, FILE_BEGIN)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e.to_string()))?;
            let mut read = 0u32;
            ReadFile(self.handle, Some(buf), Some(&mut read), None)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e.to_string()))?;
            Ok(read as usize)
        }
    }
}

pub fn list_image_sources(requested: &[String], destination: &Path) -> Result<Vec<ImageSource>> {
    if requested.is_empty() {
        return Err(VfError::msg(
            "Imaging requires explicit source volume letters. VolatileFirst does not image every drive from C: to Z:.",
        ));
    }
    let dest_letter = drive_letter(destination);
    let mut sources = Vec::new();
    for item in requested {
        if let Some(letter) = drive_letter(Path::new(item)) {
            if dest_letter.as_ref().map(|d| d.eq_ignore_ascii_case(&letter)).unwrap_or(false) {
                return Err(VfError::msg(format!(
                    "Refusing to image destination volume {letter}:."
                )));
            }
            if is_network_drive(&letter) {
                return Err(VfError::msg(format!(
                    "Refusing to image mapped network drive {letter}:."
                )));
            }
        }
        sources.push(ImageSource {
            label: item.clone(),
            path: normalize_source(item),
            kind: if item.to_ascii_lowercase().contains("harddiskvolumeshadowcopy") {
                ImageSourceKind::ExistingVss
            } else if item.len() <= 3 {
                ImageSourceKind::LogicalVolume
            } else {
                ImageSourceKind::File
            },
        });
    }
    Ok(sources)
}

fn is_network_drive(letter: &str) -> bool {
    let root = to_wide(&format!("{letter}:\\"));
    let kind = unsafe { windows::Win32::Storage::FileSystem::GetDriveTypeW(windows::core::PCWSTR(root.as_ptr())) };
    kind == 4
}

fn normalize_source(item: &str) -> PathBuf {
    if item.starts_with("\\\\.\\") || item.starts_with("\\\\?\\") {
        PathBuf::from(item)
    } else if item.len() == 2 && item.as_bytes()[1] == b':' {
        PathBuf::from(format!("\\\\.\\{item}"))
    } else {
        PathBuf::from(item)
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Win32ShadowCopy {
    device_object: Option<String>,
    volume_name: Option<String>,
}

pub fn list_existing_vss() -> Result<Vec<ImageSource>> {
    let mut sources = Vec::new();
    let com = COMLibrary::new().map_err(|e| VfError::msg(e.to_string()))?;
    let con = WMIConnection::new(com).map_err(|e| VfError::msg(e.to_string()))?;
    let rows: Vec<Win32ShadowCopy> = con
        .raw_query("SELECT DeviceObject, VolumeName FROM Win32_ShadowCopy")
        .map_err(|e| VfError::msg(format!("Volume Shadow Copy Service (VSS) listing failed: {e}")))?;
    for (index, row) in rows.into_iter().enumerate() {
        if let Some(device) = row.device_object {
            sources.push(ImageSource {
                label: format!("vss-{}", index + 1),
                path: PathBuf::from(device.replace("\\Device\\", "\\\\?\\GLOBALROOT\\Device\\")),
                kind: ImageSourceKind::ExistingVss,
            });
        }
        let _ = row.volume_name;
    }
    Ok(sources)
}

pub fn system_drive_root() -> PathBuf {
    let drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
    PathBuf::from(format!("{drive}\\"))
}

pub fn same_drive(path: &Path, system_root: &Path) -> bool {
    let path_drive = drive_letter(path);
    let sys_drive = drive_letter(system_root);
    match (path_drive, sys_drive) {
        (Some(a), Some(b)) => a.eq_ignore_ascii_case(&b),
        _ => false,
    }
}

fn drive_letter(path: &Path) -> Option<String> {
    let text = path.to_string_lossy();
    let trimmed = text
        .trim_start_matches("\\\\?\\")
        .trim_start_matches("\\\\.\\");
    let bytes = trimmed.as_bytes();
    if bytes.len() >= 2 && bytes[1] == b':' {
        Some((bytes[0] as char).to_ascii_uppercase().to_string())
    } else {
        std::fs::canonicalize(path).ok().and_then(|p| {
            let t = p.to_string_lossy();
            let b = t.as_bytes();
            if b.len() >= 2 && b[1] == b':' {
                Some((b[0] as char).to_ascii_uppercase().to_string())
            } else {
                None
            }
        })
    }
}

pub fn volume_fs_info(path: &Path) -> VolumeFsInfo {
    let root = volume_root(path);
    let wide = to_wide(&root);
    let mut fs_name = [0u16; 64];
    let mut label = [0u16; 64];
    let mut serial = 0u32;
    let mut max_component = 0u32;
    let mut flags = 0u32;
    unsafe {
        let _ = GetVolumeInformationW(
            windows::core::PCWSTR(wide.as_ptr()),
            Some(&mut label),
            Some(&mut serial),
            Some(&mut max_component),
            Some(&mut flags),
            Some(&mut fs_name),
        );
    }
    let mut free = 0u64;
    let mut total = 0u64;
    let mut total_free = 0u64;
    unsafe {
        let _ = GetDiskFreeSpaceExW(
            windows::core::PCWSTR(wide.as_ptr()),
            Some(&mut free),
            Some(&mut total),
            Some(&mut total_free),
        );
    }
    let drive_type_code = unsafe { windows::Win32::Storage::FileSystem::GetDriveTypeW(windows::core::PCWSTR(wide.as_ptr())) };
    let letter = drive_letter(path);
    let usb_bus = letter.as_deref().and_then(usb_bus_type);
    let (drive_type, recognized_root, internal_fixed, removable, network) = match drive_type_code {
        2 => ("removable", true, false, true, false),
        3 if usb_bus == Some(true) => ("usb-fixed", true, false, true, false),
        3 => ("fixed", true, true, false, false),
        4 => ("network", true, false, false, true),
        5 => ("optical", true, false, false, false),
        6 => ("ramdisk", true, false, false, false),
        _ => ("unknown", false, false, false, false),
    };
    VolumeFsInfo {
        path: path.display().to_string(),
        file_system: Some(from_wide(&fs_name)).filter(|s| !s.is_empty()),
        capacity_bytes: if total > 0 { Some(total) } else { None },
        free_bytes: if free > 0 { Some(free) } else { None },
        volume_label: Some(from_wide(&label)).filter(|s| !s.is_empty()),
        volume_serial: if serial != 0 {
            Some(format!("{serial:08X}"))
        } else {
            None
        },
        drive_type: Some(drive_type.into()),
        volume_model: None,
        recognized_root,
        internal_fixed,
        removable,
        network,
    }
}

fn usb_bus_type(letter: &str) -> Option<bool> {
    if let Some(is_usb) = ioctl_bus_is_usb(letter) {
        return Some(is_usb);
    }
    wmi_bus_is_usb(letter)
}

fn ioctl_bus_is_usb(letter: &str) -> Option<bool> {
    use windows::Win32::Storage::FileSystem::BusTypeUsb;
    use windows::Win32::System::Ioctl::{
        PropertyStandardQuery, StorageDeviceProperty, IOCTL_STORAGE_QUERY_PROPERTY,
        STORAGE_DEVICE_DESCRIPTOR, STORAGE_PROPERTY_QUERY,
    };
    let device = to_wide(&format!("\\\\.\\{letter}:"));
    let handle = unsafe {
        CreateFileW(
            windows::core::PCWSTR(device.as_ptr()),
            0x80000000,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            None,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            None,
        )
    }
    .ok()?;
    let query = STORAGE_PROPERTY_QUERY {
        PropertyId: StorageDeviceProperty,
        QueryType: PropertyStandardQuery,
        AdditionalParameters: [0],
    };
    let mut descriptor = STORAGE_DEVICE_DESCRIPTOR::default();
    let mut returned = 0u32;
    let ok = unsafe {
        DeviceIoControl(
            handle,
            IOCTL_STORAGE_QUERY_PROPERTY,
            Some(&query as *const _ as *const _),
            std::mem::size_of::<STORAGE_PROPERTY_QUERY>() as u32,
            Some(&mut descriptor as *mut _ as *mut _),
            std::mem::size_of::<STORAGE_DEVICE_DESCRIPTOR>() as u32,
            Some(&mut returned),
            None,
        )
    };
    unsafe {
        let _ = CloseHandle(handle);
    }
    if ok.is_ok() {
        Some(descriptor.BusType == BusTypeUsb)
    } else {
        None
    }
}

fn wmi_bus_is_usb(letter: &str) -> Option<bool> {
    let script = format!(
        "$d = Get-Partition -DriveLetter '{letter}' -ErrorAction Stop | Get-Disk; [string]$d.BusType"
    );
    let output = std::process::Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    Some(text.to_ascii_uppercase().contains("USB"))
}

fn volume_root(path: &Path) -> String {
    if let Some(letter) = drive_letter(path) {
        format!("{letter}:\\")
    } else {
        path.display().to_string()
    }
}
