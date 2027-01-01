//! Phase 0 read-only pre-flight on Windows.

use super::from_wide;
use crate::core::timeutil::utc_now_iso8601;
use crate::core::types::{HardwareIdentity, PreflightSnapshot};
use crate::error::Result;
use serde::Deserialize;
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::Security::{
    GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
};
use windows::Win32::System::SystemInformation::{GetLocalTime, GetTickCount64, GlobalMemoryStatusEx, MEMORYSTATUSEX};
use windows::Win32::System::Time::{GetTimeZoneInformation, TIME_ZONE_INFORMATION};

const TIME_ZONE_ID_DAYLIGHT: u32 = 2;
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows::Win32::System::WindowsProgramming::GetUserNameW;
use wmi::{COMLibrary, WMIConnection};

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Win32DeviceGuard {
    security_services_running: Option<Vec<u32>>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Win32OperatingSystem {
    caption: Option<String>,
    version: Option<String>,
    build_number: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Win32ComputerSystem {
    manufacturer: Option<String>,
    model: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Win32Bios {
    serial_number: Option<String>,
}

pub fn collect_preflight() -> Result<PreflightSnapshot> {
    let uptime_ms = unsafe { GetTickCount64() };
    let user = current_user();
    let elevated = is_elevated();
    let (os_name, os_version, os_build) = os_info();
    let (device_guard_available, services, hvci_active, hvci_note) = device_guard();
    Ok(PreflightSnapshot {
        utc_clock: utc_now_iso8601(),
        local_time_zone: local_time_zone(),
        local_time_zone_name: time_zone_name(),
        utc_offset_minutes: utc_offset_minutes(),
        daylight_saving_active: daylight_saving_active(),
        physical_memory_bytes: physical_memory_bytes(),
        monotonic_uptime_seconds: uptime_ms / 1000,
        os_name,
        os_version,
        os_build,
        current_user: user,
        elevated,
        privilege_summary: if elevated {
            "elevated administrator token".into()
        } else {
            "not elevated".into()
        },
        device_guard_available,
        security_services_running: services,
        hvci_active,
        hvci_note,
        platform: "windows".into(),
    })
}

fn current_user() -> String {
    let mut buf = [0u16; 256];
    let mut len = buf.len() as u32;
    let ok = unsafe { GetUserNameW(windows::core::PWSTR(buf.as_mut_ptr()), &mut len) };
    if ok.is_ok() {
        from_wide(&buf)
    } else {
        std::env::var("USERNAME").unwrap_or_else(|_| "unknown".into())
    }
}

fn is_elevated() -> bool {
    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION::default();
        let mut ret = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            Some(&mut elevation as *mut _ as *mut _),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret,
        );
        let _ = CloseHandle(token);
        ok.is_ok() && elevation.TokenIsElevated != 0
    }
}

fn local_time_zone() -> String {
    let st = unsafe { GetLocalTime() };
    format!(
        "local clock {:04}-{:02}-{:02} {:02}:{:02}:{:02}; zone {}; offset {} minutes; daylight saving {}",
        st.wYear,
        st.wMonth,
        st.wDay,
        st.wHour,
        st.wMinute,
        st.wSecond,
        time_zone_name(),
        utc_offset_minutes(),
        daylight_saving_active()
    )
}

fn timezone_info() -> (TIME_ZONE_INFORMATION, u32) {
    let mut info = TIME_ZONE_INFORMATION::default();
    let id = unsafe { GetTimeZoneInformation(&mut info) };
    (info, id)
}

fn time_zone_name() -> String {
    let (info, id) = timezone_info();
    let wide = if id == TIME_ZONE_ID_DAYLIGHT {
        info.DaylightName
    } else {
        info.StandardName
    };
    from_wide(&wide)
}

fn utc_offset_minutes() -> i32 {
    let (info, id) = timezone_info();
    let bias = if id == TIME_ZONE_ID_DAYLIGHT {
        info.Bias + info.DaylightBias
    } else {
        info.Bias + info.StandardBias
    };
    -bias
}

fn daylight_saving_active() -> bool {
    timezone_info().1 == TIME_ZONE_ID_DAYLIGHT
}

fn physical_memory_bytes() -> Option<u64> {
    let mut status = MEMORYSTATUSEX {
        dwLength: std::mem::size_of::<MEMORYSTATUSEX>() as u32,
        ..Default::default()
    };
    unsafe {
        GlobalMemoryStatusEx(&mut status).ok()?;
    }
    Some(status.ullTotalPhys)
}

fn os_info() -> (String, String, String) {
    if let Ok(com) = COMLibrary::new() {
        if let Ok(con) = WMIConnection::new(com) {
            if let Ok(rows) = con.raw_query::<Win32OperatingSystem>("SELECT Caption, Version, BuildNumber FROM Win32_OperatingSystem") {
                if let Some(row) = rows.into_iter().next() {
                    return (
                        row.caption.unwrap_or_else(|| "Windows".into()),
                        row.version.unwrap_or_default(),
                        row.build_number.unwrap_or_default(),
                    );
                }
            }
        }
    }
    ("Windows".into(), String::new(), String::new())
}

fn device_guard() -> (bool, Vec<u32>, bool, String) {
    let query = || -> std::result::Result<Vec<u32>, String> {
        let com = COMLibrary::new().map_err(|e| e.to_string())?;
        let con = WMIConnection::with_namespace_path("ROOT\\Microsoft\\Windows\\DeviceGuard", com)
            .map_err(|e| e.to_string())?;
        let rows: Vec<Win32DeviceGuard> = con
            .raw_query("SELECT SecurityServicesRunning FROM Win32_DeviceGuard")
            .map_err(|e| e.to_string())?;
        Ok(rows
            .into_iter()
            .next()
            .and_then(|r| r.security_services_running)
            .unwrap_or_default())
    };
    match query() {
        Ok(services) => {
            let hvci = services.contains(&2);
            let note = if hvci {
                "Win32_DeviceGuard SecurityServicesRunning contains 2, confirming Hypervisor-Protected Code Integrity (HVCI) is active.".to_string()
            } else {
                "Win32_DeviceGuard SecurityServicesRunning does not contain 2. Hypervisor-Protected Code Integrity (HVCI) is not reported active.".to_string()
            };
            (true, services, hvci, note)
        }
        Err(err) => (
            false,
            vec![],
            false,
            format!("Win32_DeviceGuard query failed: {err}. Hypervisor-Protected Code Integrity (HVCI) status is unknown."),
        ),
    }
}

pub fn hardware_identity() -> HardwareIdentity {
    let mut identity = HardwareIdentity::default();
    if let Ok(com) = COMLibrary::new() {
        if let Ok(con) = WMIConnection::new(com) {
            if let Ok(rows) = con.raw_query::<Win32ComputerSystem>("SELECT Manufacturer, Model FROM Win32_ComputerSystem") {
                if let Some(row) = rows.into_iter().next() {
                    identity.manufacturer = row.manufacturer;
                    identity.model = row.model;
                }
            }
            if let Ok(rows) = con.raw_query::<Win32Bios>("SELECT SerialNumber FROM Win32_BIOS") {
                if let Some(row) = rows.into_iter().next() {
                    identity.bios_serial = row.serial_number.clone();
                    identity.serial_number = row.serial_number;
                }
            }
        }
    }
    identity
}
