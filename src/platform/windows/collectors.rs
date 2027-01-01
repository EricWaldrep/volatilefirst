//! Phase 2 native read-only Windows collectors.

use super::{from_wide, from_wide_multi, to_wide};
use crate::core::hash::sha256_file;
use crate::core::phases::Phase2Step;
use crate::core::types::{
    ArpEntry, DnsCacheEntry, HashedPath, LoadedModule, MappedDrive, NetBiosEntry,
    NetworkConnection, OpenHandle, PersistenceItem, ProcessRecord, RouteEntry, SessionRecord,
    SmbOpenFile, SmbSession, VolatileSnapshot, VolumeMapping,
};
use crate::error::Result;
use crate::platform::CollectOptions;
use serde::Deserialize;
use std::path::Path;
use std::process::Command;
use windows::Win32::Foundation::{CloseHandle, HANDLE, MAX_PATH};
use windows::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, GetIpForwardTable, GetIpNetTable, MIB_IPFORWARDTABLE,
    MIB_IPNETTABLE, MIB_TCPTABLE_OWNER_PID, MIB_UDPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
    UDP_TABLE_OWNER_PID,
};
use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6};
use windows::Win32::Storage::FileSystem::{
    FindFirstVolumeW, FindNextVolumeW, FindVolumeClose, GetLogicalDriveStringsW, QueryDosDeviceW,
};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::ProcessStatus::{
    EnumProcessModules, GetModuleFileNameExW, K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS,
};
use windows::Win32::System::RemoteDesktop::{
    WTSEnumerateSessionsW, WTSFreeMemory, WTS_CURRENT_SERVER_HANDLE, WTS_SESSION_INFOW,
};
use windows::Win32::System::Threading::{
    OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32, PROCESS_QUERY_INFORMATION,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_VM_READ,
};
use wmi::{COMLibrary, WMIConnection};

pub fn collect_step(
    step: Phase2Step,
    snapshot: &mut VolatileSnapshot,
    options: &CollectOptions,
) -> Result<()> {
    match step {
        Phase2Step::TcpUdpConnections => collect_connections(snapshot),
        Phase2Step::ArpTable => collect_arp(snapshot),
        Phase2Step::RoutingTable => collect_routes(snapshot),
        Phase2Step::DnsCache => collect_dns(snapshot),
        Phase2Step::NetBiosCache => collect_netbios(snapshot),
        Phase2Step::SmbSessions => collect_smb(snapshot),
        Phase2Step::Processes => collect_processes(snapshot),
        Phase2Step::Sessions => collect_sessions(snapshot),
        Phase2Step::Volumes => collect_volumes(snapshot),
        Phase2Step::Clipboard => collect_clipboard(snapshot, options),
        Phase2Step::DiskBackedHashes => collect_disk_hashes(snapshot),
    }
}

fn collect_connections(snapshot: &mut VolatileSnapshot) -> Result<()> {
    let tcp = tcp_table();
    let udp = udp_table();
    let tcp6 = tcp6_table();
    let udp6 = udp6_table();
    if tcp.is_empty() && udp.is_empty() && tcp6.is_empty() && udp6.is_empty() {
        snapshot.collector_errors.push(
            "Transmission Control Protocol (TCP) and User Datagram Protocol (UDP) collectors returned no rows for Internet Protocol version 4 (IPv4) or Internet Protocol version 6 (IPv6).".into(),
        );
    }
    snapshot.connections.extend(tcp);
    snapshot.connections.extend(udp);
    snapshot.connections.extend(tcp6);
    snapshot.connections.extend(udp6);
    Ok(())
}

fn tcp_table() -> Vec<NetworkConnection> {
    unsafe {
        let mut size = 0u32;
        let _ = GetExtendedTcpTable(
            None,
            &mut size,
            false,
            AF_INET.0 as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
        if size == 0 {
            return vec![];
        }
        let mut buf = vec![0u8; size as usize];
        let status = GetExtendedTcpTable(
            Some(buf.as_mut_ptr() as *mut _),
            &mut size,
            false,
            AF_INET.0 as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
        if status != 0 {
            return vec![];
        }
        let table = &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID);
        let rows = std::slice::from_raw_parts(table.table.as_ptr(), table.dwNumEntries as usize);
        rows.iter()
            .map(|row| NetworkConnection {
                protocol: "TCP".into(),
                local_address: ipv4(row.dwLocalAddr),
                local_port: u16::from_be(row.dwLocalPort as u16),
                remote_address: ipv4(row.dwRemoteAddr),
                remote_port: u16::from_be(row.dwRemotePort as u16),
                state: format!("{}", row.dwState),
                pid: row.dwOwningPid,
            })
            .collect()
    }
}

fn udp_table() -> Vec<NetworkConnection> {
    unsafe {
        let mut size = 0u32;
        let _ = GetExtendedUdpTable(
            None,
            &mut size,
            false,
            AF_INET.0 as u32,
            UDP_TABLE_OWNER_PID,
            0,
        );
        if size == 0 {
            return vec![];
        }
        let mut buf = vec![0u8; size as usize];
        let status = GetExtendedUdpTable(
            Some(buf.as_mut_ptr() as *mut _),
            &mut size,
            false,
            AF_INET.0 as u32,
            UDP_TABLE_OWNER_PID,
            0,
        );
        if status != 0 {
            return vec![];
        }
        let table = &*(buf.as_ptr() as *const MIB_UDPTABLE_OWNER_PID);
        let rows = std::slice::from_raw_parts(table.table.as_ptr(), table.dwNumEntries as usize);
        rows.iter()
            .map(|row| NetworkConnection {
                protocol: "UDP".into(),
                local_address: ipv4(row.dwLocalAddr),
                local_port: u16::from_be(row.dwLocalPort as u16),
                remote_address: String::new(),
                remote_port: 0,
                state: "LISTEN".into(),
                pid: row.dwOwningPid,
            })
            .collect()
    }
}

fn tcp6_table() -> Vec<NetworkConnection> {
    unsafe {
        let mut size = 0u32;
        let _ = GetExtendedTcpTable(
            None,
            &mut size,
            false,
            AF_INET6.0 as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
        if size == 0 {
            return vec![];
        }
        let mut buf = vec![0u8; size as usize];
        let status = GetExtendedTcpTable(
            Some(buf.as_mut_ptr() as *mut _),
            &mut size,
            false,
            AF_INET6.0 as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
        if status != 0 {
            return vec![];
        }
        let table = &*(buf.as_ptr() as *const windows::Win32::NetworkManagement::IpHelper::MIB_TCP6TABLE_OWNER_PID);
        let rows = std::slice::from_raw_parts(table.table.as_ptr(), table.dwNumEntries as usize);
        rows.iter()
            .map(|row| NetworkConnection {
                protocol: "TCP6".into(),
                local_address: ipv6(&row.ucLocalAddr),
                local_port: u16::from_be(row.dwLocalPort as u16),
                remote_address: ipv6(&row.ucRemoteAddr),
                remote_port: u16::from_be(row.dwRemotePort as u16),
                state: format!("{}", row.dwState),
                pid: row.dwOwningPid,
            })
            .collect()
    }
}

fn udp6_table() -> Vec<NetworkConnection> {
    unsafe {
        let mut size = 0u32;
        let _ = GetExtendedUdpTable(
            None,
            &mut size,
            false,
            AF_INET6.0 as u32,
            UDP_TABLE_OWNER_PID,
            0,
        );
        if size == 0 {
            return vec![];
        }
        let mut buf = vec![0u8; size as usize];
        let status = GetExtendedUdpTable(
            Some(buf.as_mut_ptr() as *mut _),
            &mut size,
            false,
            AF_INET6.0 as u32,
            UDP_TABLE_OWNER_PID,
            0,
        );
        if status != 0 {
            return vec![];
        }
        let table = &*(buf.as_ptr() as *const windows::Win32::NetworkManagement::IpHelper::MIB_UDP6TABLE_OWNER_PID);
        let rows = std::slice::from_raw_parts(table.table.as_ptr(), table.dwNumEntries as usize);
        rows.iter()
            .map(|row| NetworkConnection {
                protocol: "UDP6".into(),
                local_address: ipv6(&row.ucLocalAddr),
                local_port: u16::from_be(row.dwLocalPort as u16),
                remote_address: String::new(),
                remote_port: 0,
                state: "LISTEN".into(),
                pid: row.dwOwningPid,
            })
            .collect()
    }
}

fn ipv6(addr: &[u8; 16]) -> String {
    std::net::Ipv6Addr::from(*addr).to_string()
}

fn ipv4(addr: u32) -> String {
    format!(
        "{}.{}.{}.{}",
        addr & 0xff,
        (addr >> 8) & 0xff,
        (addr >> 16) & 0xff,
        (addr >> 24) & 0xff
    )
}

fn collect_arp(snapshot: &mut VolatileSnapshot) -> Result<()> {
    unsafe {
        let mut size = 0u32;
        let _ = GetIpNetTable(None, &mut size, false);
        if size == 0 {
            return Ok(());
        }
        let mut buf = vec![0u8; size as usize];
        if GetIpNetTable(Some(buf.as_mut_ptr() as *mut _), &mut size, false) != 0 {
            snapshot
                .collector_errors
                .push("Address Resolution Protocol (ARP) table query failed.".into());
            return Ok(());
        }
        let table = &*(buf.as_ptr() as *const MIB_IPNETTABLE);
        let rows = std::slice::from_raw_parts(table.table.as_ptr(), table.dwNumEntries as usize);
        for row in rows {
            let mac = row.bPhysAddr[..row.dwPhysAddrLen as usize]
                .iter()
                .map(|b| format!("{b:02X}"))
                .collect::<Vec<_>>()
                .join(":");
            snapshot.arp.push(ArpEntry {
                ip_address: ipv4(row.dwAddr),
                mac_address: mac,
                interface_index: row.dwIndex,
                entry_type: format!("{}", row.Anonymous.dwType),
            });
        }
    }
    Ok(())
}

fn collect_routes(snapshot: &mut VolatileSnapshot) -> Result<()> {
    unsafe {
        let mut size = 0u32;
        let _ = GetIpForwardTable(None, &mut size, false);
        if size == 0 {
            return Ok(());
        }
        let mut buf = vec![0u8; size as usize];
        if GetIpForwardTable(Some(buf.as_mut_ptr() as *mut _), &mut size, false) != 0 {
            return Ok(());
        }
        let table = &*(buf.as_ptr() as *const MIB_IPFORWARDTABLE);
        let rows = std::slice::from_raw_parts(table.table.as_ptr(), table.dwNumEntries as usize);
        for row in rows {
            snapshot.routes.push(RouteEntry {
                destination: ipv4(row.dwForwardDest),
                mask: ipv4(row.dwForwardMask),
                gateway: ipv4(row.dwForwardNextHop),
                interface_index: row.dwForwardIfIndex,
                metric: row.dwForwardMetric1,
            });
        }
    }
    Ok(())
}

fn collect_dns(snapshot: &mut VolatileSnapshot) -> Result<()> {
    #[repr(C)]
    struct DnsCacheEntryRaw {
        next: *mut DnsCacheEntryRaw,
        name: *mut u16,
        record_type: u16,
        data_length: u16,
        flags: u32,
    }
    #[link(name = "dnsapi")]
    extern "system" {
        fn DnsGetCacheDataTable(entries: *mut *mut DnsCacheEntryRaw) -> i32;
    }
    unsafe {
        let mut head: *mut DnsCacheEntryRaw = std::ptr::null_mut();
        if DnsGetCacheDataTable(&mut head) == 0 {
            snapshot
                .notes
                .push("DnsGetCacheDataTable returned no Domain Name System (DNS) cache entries.".into());
            return Ok(());
        }
        let mut current = head;
        while !current.is_null() {
            let entry = &*current;
            let name = if entry.name.is_null() {
                String::new()
            } else {
                let mut len = 0usize;
                while *entry.name.add(len) != 0 {
                    len += 1;
                }
                String::from_utf16_lossy(std::slice::from_raw_parts(entry.name, len))
            };
            snapshot.dns_cache.push(DnsCacheEntry {
                name,
                record_type: format!("{}", entry.record_type),
                data: "record data unavailable from DnsGetCacheDataTable".into(),
            });
            current = entry.next;
        }
    }
    Ok(())
}

fn collect_netbios(snapshot: &mut VolatileSnapshot) -> Result<()> {
    match Command::new("nbtstat").arg("-c").output() {
        Ok(output) => {
            let text = String::from_utf8_lossy(&output.stdout);
            for line in text.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty()
                    || trimmed.starts_with("Node")
                    || trimmed.starts_with("NetBIOS")
                    || trimmed.contains("Cache")
                {
                    continue;
                }
                snapshot.netbios.push(NetBiosEntry {
                    name: trimmed.split_whitespace().next().unwrap_or("").into(),
                    entry_type: "cache".into(),
                    raw: trimmed.into(),
                });
            }
        }
        Err(err) => snapshot
            .notes
            .push(format!("NetBIOS name cache query failed: {err}")),
    }
    Ok(())
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Win32ServerSession {
    client_name: Option<String>,
    user_name: Option<String>,
    num_opens: Option<u32>,
    idle_time: Option<u32>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Win32ServerConnection {
    share_name: Option<String>,
    user_name: Option<String>,
    number_of_locks: Option<u32>,
}

fn collect_smb(snapshot: &mut VolatileSnapshot) -> Result<()> {
    if let Ok(com) = COMLibrary::new() {
        if let Ok(con) = WMIConnection::new(com) {
            match con.raw_query::<Win32ServerSession>(
                "SELECT ClientName, UserName, NumOpens, IdleTime FROM Win32_ServerSession",
            ) {
                Ok(rows) => {
                    for row in rows {
                        snapshot.smb_sessions.push(SmbSession {
                            client: row.client_name.unwrap_or_default(),
                            user: row.user_name.unwrap_or_default(),
                            opens: row.num_opens.unwrap_or(0),
                            idle_seconds: row.idle_time,
                        });
                    }
                }
                Err(err) => snapshot.collector_errors.push(format!(
                    "Server Message Block (SMB) session query failed: {err}"
                )),
            }
            match con.raw_query::<Win32ServerConnection>(
                "SELECT ShareName, UserName, NumberOfLocks FROM Win32_ServerConnection",
            ) {
                Ok(rows) => {
                    for row in rows {
                        snapshot.smb_open_files.push(SmbOpenFile {
                            path: row.share_name.unwrap_or_default(),
                            user: row.user_name.unwrap_or_default(),
                            locks: row.number_of_locks.unwrap_or(0),
                        });
                    }
                }
                Err(err) => snapshot.collector_errors.push(format!(
                    "Server Message Block (SMB) connection query failed: {err}"
                )),
            }
        }
    }
    snapshot.mapped_drives = mapped_drives();
    Ok(())
}

fn mapped_drives() -> Vec<MappedDrive> {
    let mut buf = [0u16; 512];
    let len = unsafe { GetLogicalDriveStringsW(Some(&mut buf)) };
    let mut drives = Vec::new();
    if len == 0 {
        return drives;
    }
    let drives_list = from_wide_multi(&buf[..len as usize]);
    for drive in drives_list {
        let wide = to_wide(drive.trim_end_matches('\\'));
        let mut target = [0u16; 512];
        let n = unsafe { QueryDosDeviceW(windows::core::PCWSTR(wide.as_ptr()), Some(&mut target)) };
        if n > 0 {
            let remote = from_wide(&target);
            if remote.starts_with("\\??\\UNC\\") || remote.contains("LanmanRedirector") {
                drives.push(MappedDrive {
                    local: drive.to_string(),
                    remote,
                });
            }
        }
    }
    drives
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Win32Process {
    process_id: Option<u32>,
    command_line: Option<String>,
    creation_date: Option<String>,
}

fn collect_processes(snapshot: &mut VolatileSnapshot) -> Result<()> {
    let mut command_lines = std::collections::HashMap::new();
    let mut start_times = std::collections::HashMap::new();
    if let Ok(com) = COMLibrary::new() {
        if let Ok(con) = WMIConnection::new(com) {
            if let Ok(rows) = con.raw_query::<Win32Process>(
                "SELECT ProcessId, CommandLine, CreationDate FROM Win32_Process",
            ) {
                for row in rows {
                    if let Some(pid) = row.process_id {
                        command_lines.insert(pid, row.command_line.unwrap_or_default());
                        start_times.insert(pid, row.creation_date);
                    }
                }
            }
        }
    }

    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
            .map_err(|e| crate::error::VfError::msg(format!("CreateToolhelp32Snapshot failed: {e}")))?;
        let mut entry = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        if Process32FirstW(snap, &mut entry).is_ok() {
            loop {
                let pid = entry.th32ProcessID;
                let image = process_image(pid).unwrap_or_else(|| from_wide(&entry.szExeFile));
                let (modules, handles, handle_count, user, integrity) = process_details(pid);
                snapshot.processes.push(ProcessRecord {
                    pid,
                    parent_pid: entry.th32ParentProcessID,
                    image_path: image,
                    command_line: command_lines.get(&pid).cloned().unwrap_or_default(),
                    start_time_raw: start_times.get(&pid).cloned().flatten(),
                    start_time_utc: start_times
                        .get(&pid)
                        .cloned()
                        .flatten()
                        .and_then(|raw| crate::core::timeutil::wmi_creation_date_to_utc(&raw)),
                    user,
                    session_id: process_session_id(pid),
                    integrity_level: integrity,
                    modules,
                    handles,
                    handle_count,
                });
                if Process32NextW(snap, &mut entry).is_err() {
                    break;
                }
            }
        }
        let _ = CloseHandle(snap);
    }
    Ok(())
}

fn process_token_identity(pid: u32) -> (String, String) {
    use windows::Win32::Security::{
        GetTokenInformation, LookupAccountSidW, TokenIntegrityLevel, TokenUser, TOKEN_QUERY,
        TOKEN_USER,
    };
    unsafe {
        let handle = match OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) {
            Ok(h) => h,
            Err(_) => return (String::new(), String::new()),
        };
        let mut token = HANDLE::default();
        if windows::Win32::System::Threading::OpenProcessToken(handle, TOKEN_QUERY, &mut token).is_err()
        {
            let _ = CloseHandle(handle);
            return (String::new(), String::new());
        }
        let mut needed = 0u32;
        let _ = GetTokenInformation(token, TokenUser, None, 0, &mut needed);
        let mut user = String::new();
        if needed > 0 {
            let mut buf = vec![0u8; needed as usize];
            if GetTokenInformation(
                token,
                TokenUser,
                Some(buf.as_mut_ptr() as *mut _),
                needed,
                &mut needed,
            )
            .is_ok()
            {
                let token_user = &*(buf.as_ptr() as *const TOKEN_USER);
                let mut name = [0u16; 256];
                let mut name_len = name.len() as u32;
                let mut domain = [0u16; 256];
                let mut domain_len = domain.len() as u32;
                let mut sid_type = windows::Win32::Security::SID_NAME_USE::default();
                if LookupAccountSidW(
                    windows::core::PCWSTR::null(),
                    token_user.User.Sid,
                    windows::core::PWSTR(name.as_mut_ptr()),
                    &mut name_len,
                    windows::core::PWSTR(domain.as_mut_ptr()),
                    &mut domain_len,
                    &mut sid_type,
                )
                .is_ok()
                {
                    user = format!("{}\\{}", from_wide(&domain), from_wide(&name));
                }
            }
        }
        let mut integrity = String::new();
        let mut needed = 0u32;
        let _ = GetTokenInformation(token, TokenIntegrityLevel, None, 0, &mut needed);
        if needed > 0 {
            integrity = "recorded".into();
        }
        let _ = CloseHandle(token);
        let _ = CloseHandle(handle);
        (user, integrity)
    }
}

fn process_session_id(pid: u32) -> Option<u32> {
    let mut session = 0u32;
    let ok = unsafe {
        windows::Win32::System::RemoteDesktop::ProcessIdToSessionId(pid, &mut session)
    };
    if ok.is_ok() {
        Some(session)
    } else {
        None
    }
}

fn process_image(pid: u32) -> Option<String> {
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
        let mut buf = [0u16; 1024];
        let mut size = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(
            handle,
            PROCESS_NAME_WIN32,
            windows::core::PWSTR(buf.as_mut_ptr()),
            &mut size,
        );
        let _ = CloseHandle(handle);
        if ok.is_ok() {
            Some(from_wide(&buf))
        } else {
            None
        }
    }
}

fn process_details(pid: u32) -> (Vec<LoadedModule>, Vec<OpenHandle>, u32, String, String) {
    let mut modules = Vec::new();
    let handles = Vec::new();
    let mut handle_count = 0u32;
    let (user, integrity) = process_token_identity(pid);
    unsafe {
        if let Ok(handle) = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, false, pid) {
            let mut needed = 0u32;
            let mut mods = [windows::Win32::Foundation::HMODULE::default(); 256];
            if EnumProcessModules(
                handle,
                mods.as_mut_ptr(),
                (mods.len() * std::mem::size_of::<windows::Win32::Foundation::HMODULE>()) as u32,
                &mut needed,
            )
            .is_ok()
            {
                let count = (needed as usize / std::mem::size_of::<windows::Win32::Foundation::HMODULE>())
                    .min(mods.len());
                for module in mods.iter().take(count) {
                    let mut name = [0u16; MAX_PATH as usize];
                    let n = GetModuleFileNameExW(handle, *module, &mut name);
                    if n > 0 {
                        modules.push(LoadedModule {
                            path: from_wide(&name),
                            base_address: format!("{:p}", module.0),
                        });
                    }
                }
            }
            let _ = windows::Win32::System::Threading::GetProcessHandleCount(handle, &mut handle_count);
            let _ = CloseHandle(handle);
        }
    }
    let _ = handles.len();
    (modules, handles, handle_count, user, integrity)
}

fn collect_sessions(snapshot: &mut VolatileSnapshot) -> Result<()> {
    unsafe {
        let mut info: *mut WTS_SESSION_INFOW = std::ptr::null_mut();
        let mut count = 0u32;
        if WTSEnumerateSessionsW(WTS_CURRENT_SERVER_HANDLE, 0, 1, &mut info, &mut count).is_ok() {
            let rows = std::slice::from_raw_parts(info, count as usize);
            for row in rows {
                snapshot.sessions.push(SessionRecord {
                    session_id: row.SessionId,
                    user: wts_query(row.SessionId, windows::Win32::System::RemoteDesktop::WTSUserName),
                    domain: wts_query(row.SessionId, windows::Win32::System::RemoteDesktop::WTSDomainName),
                    state: format!("{:?}", row.State),
                    client_name: from_wide_ptr(row.pWinStationName),
                });
            }
            WTSFreeMemory(info as *mut _);
        }
    }
    Ok(())
}

fn wts_query(session_id: u32, class: windows::Win32::System::RemoteDesktop::WTS_INFO_CLASS) -> String {
    unsafe {
        let mut buffer = windows::core::PWSTR::null();
        let mut bytes = 0u32;
        if windows::Win32::System::RemoteDesktop::WTSQuerySessionInformationW(
            windows::Win32::System::RemoteDesktop::WTS_CURRENT_SERVER_HANDLE,
            session_id,
            class,
            &mut buffer,
            &mut bytes,
        )
        .is_ok()
        {
            let value = from_wide_ptr(buffer);
            windows::Win32::System::RemoteDesktop::WTSFreeMemory(buffer.0 as *mut _);
            value
        } else {
            String::new()
        }
    }
}

fn from_wide_ptr(ptr: windows::core::PWSTR) -> String {
    if ptr.is_null() {
        return String::new();
    }
    unsafe {
        let mut len = 0usize;
        while *ptr.0.add(len) != 0 {
            len += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(ptr.0, len))
    }
}

fn collect_volumes(snapshot: &mut VolatileSnapshot) -> Result<()> {
    unsafe {
        let mut name = [0u16; MAX_PATH as usize];
        let handle = match FindFirstVolumeW(&mut name) {
            Ok(h) => h,
            Err(_) => return Ok(()),
        };
        loop {
            let volume_name = from_wide(&name);
            let dos = volume_name
                .trim_start_matches("\\\\?\\")
                .trim_end_matches('\\')
                .to_string();
            let mut target = [0u16; 512];
            let wide = to_wide(&dos);
            let n = QueryDosDeviceW(windows::core::PCWSTR(wide.as_ptr()), Some(&mut target));
            snapshot.volumes.push(VolumeMapping {
                volume_name: volume_name.clone(),
                dos_device: if n > 0 { from_wide(&target) } else { String::new() },
                mount_points: vec![volume_name],
            });
            name = [0u16; MAX_PATH as usize];
            if FindNextVolumeW(handle, &mut name).is_err() {
                break;
            }
        }
        let _ = FindVolumeClose(handle);
    }
    Ok(())
}

fn collect_clipboard(snapshot: &mut VolatileSnapshot, options: &CollectOptions) -> Result<()> {
    if !options.capture_clipboard {
        return Ok(());
    }
    snapshot.clipboard_captured = true;
    unsafe {
        if windows::Win32::System::DataExchange::OpenClipboard(None).is_ok() {
            if let Ok(handle) = windows::Win32::System::DataExchange::GetClipboardData(13) {
                let ptr = windows::Win32::System::Memory::GlobalLock(windows::Win32::Foundation::HGLOBAL(handle.0));
                if !ptr.is_null() {
                    let mut len = 0usize;
                    let wide = ptr as *const u16;
                    while *wide.add(len) != 0 {
                        len += 1;
                    }
                    snapshot.clipboard_text =
                        Some(String::from_utf16_lossy(std::slice::from_raw_parts(wide, len)));
                    let _ = windows::Win32::System::Memory::GlobalUnlock(windows::Win32::Foundation::HGLOBAL(handle.0));
                }
            }
            let _ = windows::Win32::System::DataExchange::CloseClipboard();
        }
    }
    Ok(())
}

fn collect_disk_hashes(snapshot: &mut VolatileSnapshot) -> Result<()> {
    let mut seen = std::collections::BTreeSet::new();
    for proc in &snapshot.processes {
        if proc.image_path.is_empty() || !seen.insert(proc.image_path.clone()) {
            continue;
        }
        snapshot
            .process_executable_hashes
            .push(hash_path(&proc.image_path));
    }
    snapshot.service_hashes = hash_services();
    snapshot.scheduled_task_hashes = hash_scheduled_tasks();
    snapshot.autorun_items = autoruns();
    Ok(())
}

fn hash_path(path: &str) -> HashedPath {
    match sha256_file(Path::new(path)) {
        Ok(hash) => HashedPath {
            path: path.to_string(),
            sha256: Some(hash),
            error: None,
            incomplete: false,
        },
        Err(err) => HashedPath {
            path: path.to_string(),
            sha256: None,
            error: Some(err.to_string()),
            incomplete: true,
        },
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Win32Service {
    #[allow(dead_code)]
    name: Option<String>,
    path_name: Option<String>,
}

fn hash_services() -> Vec<HashedPath> {
    let mut out = Vec::new();
    if let Ok(com) = COMLibrary::new() {
        if let Ok(con) = WMIConnection::new(com) {
            if let Ok(rows) =
                con.raw_query::<Win32Service>("SELECT Name, PathName FROM Win32_Service")
            {
                for row in rows {
                    if let Some(path) = row.path_name {
                        let exe = extract_exe(&path);
                        if !exe.is_empty() {
                            out.push(hash_path(&exe));
                        }
                    }
                }
            }
        }
    }
    out
}

fn hash_scheduled_tasks() -> Vec<HashedPath> {
    let mut out = Vec::new();
    let root = Path::new("C:\\Windows\\System32\\Tasks");
    for entry in walkdir::WalkDir::new(root).into_iter().flatten() {
        if entry.file_type().is_file() {
            out.push(hash_path(&entry.path().to_string_lossy()));
        }
    }
    out
}

fn autoruns() -> Vec<PersistenceItem> {
    let mut items = Vec::new();
    let keys = [
        (
            "HKLM",
            "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
        ),
        (
            "HKLM",
            "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
        ),
        (
            "HKCU",
            "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
        ),
        (
            "HKCU",
            "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
        ),
    ];
    for (hive, sub) in keys {
        items.extend(read_run_key(hive, sub));
    }
    items
}

fn read_run_key(hive: &str, sub: &str) -> Vec<PersistenceItem> {
    use windows::Win32::System::Registry::{
        RegCloseKey, RegEnumValueW, RegOpenKeyExW, HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE,
        KEY_READ,
    };
    let mut items = Vec::new();
    let root = if hive == "HKLM" {
        HKEY_LOCAL_MACHINE
    } else {
        HKEY_CURRENT_USER
    };
    unsafe {
        let mut key = HKEY::default();
        let sub_w = to_wide(sub);
        if RegOpenKeyExW(root, windows::core::PCWSTR(sub_w.as_ptr()), 0, KEY_READ, &mut key).is_err()
        {
            return items;
        }
        let mut index = 0u32;
        loop {
            let mut name = [0u16; 256];
            let mut name_len = name.len() as u32;
            let mut data = [0u8; 2048];
            let mut data_len = data.len() as u32;
            let mut kind = 0u32;
            let status = RegEnumValueW(
                key,
                index,
                windows::core::PWSTR(name.as_mut_ptr()),
                &mut name_len,
                None,
                Some(&mut kind),
                Some(data.as_mut_ptr()),
                Some(&mut data_len),
            );
            if status.is_err() {
                break;
            }
            let value_name = from_wide(&name);
            let command = if data_len >= 2 {
                let wide = std::slice::from_raw_parts(data.as_ptr() as *const u16, (data_len as usize) / 2);
                from_wide(wide)
            } else {
                String::new()
            };
            let exe = extract_exe(&command);
            let sha = if exe.is_empty() {
                None
            } else {
                sha256_file(Path::new(&exe)).ok()
            };
            items.push(PersistenceItem {
                category: "autorun".into(),
                name: value_name,
                command,
                source: format!("{hive}\\{sub}"),
                sha256: sha,
            });
            index += 1;
        }
        let _ = RegCloseKey(key);
    }
    items
}

fn extract_exe(command: &str) -> String {
    let trimmed = command.trim();
    if trimmed.starts_with('"') {
        trimmed.trim_start_matches('"').split('"').next().unwrap_or("").to_string()
    } else {
        trimmed.split_whitespace().next().unwrap_or("").to_string()
    }
}

#[allow(dead_code)]
fn _unused_memory_info(handle: HANDLE) {
    unsafe {
        let mut counters = PROCESS_MEMORY_COUNTERS::default();
        let _ = K32GetProcessMemoryInfo(handle, &mut counters, std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32);
    }
}
