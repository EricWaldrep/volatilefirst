//! Linux host collectors used so the core can be exercised with `cargo test`.
//! These collectors are not a substitute for the Windows evidence path.

use super::{CollectOptions, HostPlatform, ImageSource, ImageSourceKind};
use crate::core::encryption::{EfsFileRecord, EncryptionSnapshot, VeraCryptState};
use crate::core::hash::sha256_file;
use crate::core::imager::{image_file, ImageRequest, ImagingReport};
use crate::core::phases::Phase2Step;
use crate::core::ram::{DiscoveredPlugin, LaunchResult, SignatureStatus};
use crate::core::timeutil::utc_now_iso8601;
use crate::core::types::{
    ArpEntry, HardwareIdentity, HashedPath, NetworkConnection, PreflightSnapshot, ProcessRecord,
    RouteEntry, SessionRecord, VolatileSnapshot, VolumeFsInfo, VolumeMapping,
};
use crate::error::{Result, VfError};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Command;

pub struct LinuxPlatform;

impl LinuxPlatform {
    pub fn new() -> Self {
        Self
    }
}

impl crate::core::ram::SignatureVerifier for LinuxPlatform {
    fn verify(&self, _path: &Path) -> SignatureStatus {
        SignatureStatus::UnsupportedPlatform
    }
}

impl crate::core::ram::PluginLauncher for LinuxPlatform {
    fn launch(&self, _plugin: &DiscoveredPlugin, _output_dir: &Path) -> Result<LaunchResult> {
        Err(VfError::msg(
            "Random Access Memory (RAM) plug-in launch requires Windows.",
        ))
    }
}

impl HostPlatform for LinuxPlatform {
    fn platform_name(&self) -> &'static str {
        "linux-test-host"
    }

    fn preflight(&self) -> Result<PreflightSnapshot> {
        let os_release = fs::read_to_string("/etc/os-release").unwrap_or_default();
        let os_name = os_release
            .lines()
            .find(|l| l.starts_with("PRETTY_NAME="))
            .map(|l| l.trim_start_matches("PRETTY_NAME=").trim_matches('"').to_string())
            .unwrap_or_else(|| "Linux".into());
        let uptime = fs::read_to_string("/proc/uptime")
            .ok()
            .and_then(|s| s.split_whitespace().next().map(|v| v.to_string()))
            .and_then(|v| v.parse::<f64>().ok())
            .unwrap_or(0.0) as u64;
        let user = std::env::var("USER").unwrap_or_else(|_| "unknown".into());
        let elevated = libc_geteuid() == 0;
        Ok(PreflightSnapshot {
            utc_clock: utc_now_iso8601(),
            local_time_zone: std::env::var("TZ").unwrap_or_else(|_| "local".into()),
            local_time_zone_name: std::env::var("TZ").unwrap_or_else(|_| "local".into()),
            utc_offset_minutes: 0,
            daylight_saving_active: false,
            physical_memory_bytes: linux_memory_bytes(),
            monotonic_uptime_seconds: uptime,
            os_name,
            os_version: std::env::consts::OS.to_string(),
            os_build: fs::read_to_string("/proc/version")
                .unwrap_or_default()
                .split_whitespace()
                .nth(2)
                .unwrap_or("unknown")
                .to_string(),
            current_user: user,
            elevated,
            privilege_summary: if elevated {
                "effective user id 0".into()
            } else {
                "unprivileged user".into()
            },
            device_guard_available: false,
            security_services_running: vec![],
            hvci_active: false,
            hvci_note: "Win32_DeviceGuard Hypervisor-Protected Code Integrity (HVCI) query is Windows-only. This Linux host cannot report HVCI.".into(),
            platform: "linux-test-host".into(),
        })
    }

    fn collect_phase2_step(
        &self,
        step: Phase2Step,
        snapshot: &mut VolatileSnapshot,
        options: &CollectOptions,
    ) -> Result<()> {
        match step {
            Phase2Step::TcpUdpConnections => {
                snapshot.connections.extend(parse_proc_net_tcp("/proc/net/tcp", "TCP")?);
                snapshot.connections.extend(parse_proc_net_tcp("/proc/net/udp", "UDP")?);
            }
            Phase2Step::ArpTable => {
                snapshot.arp = parse_arp()?;
            }
            Phase2Step::RoutingTable => {
                snapshot.routes = parse_routes()?;
            }
            Phase2Step::DnsCache => {
                snapshot.notes.push("Domain Name System (DNS) resolver cache collection is implemented on Windows.".into());
            }
            Phase2Step::NetBiosCache => {
                snapshot.notes.push("NetBIOS name cache collection is implemented on Windows.".into());
            }
            Phase2Step::SmbSessions => {
                snapshot.notes.push("Server Message Block (SMB) session collection is implemented on Windows.".into());
            }
            Phase2Step::Processes => {
                snapshot.processes = collect_linux_processes()?;
            }
            Phase2Step::Sessions => {
                snapshot.sessions.push(SessionRecord {
                    session_id: 0,
                    user: std::env::var("USER").unwrap_or_default(),
                    domain: String::new(),
                    state: "active".into(),
                    client_name: "local".into(),
                });
            }
            Phase2Step::Volumes => {
                snapshot.volumes = collect_linux_mounts()?;
            }
            Phase2Step::Clipboard => {
                snapshot.clipboard_captured = options.capture_clipboard;
                snapshot.notes.push("Clipboard capture on Linux is a test-host placeholder.".into());
            }
            Phase2Step::DiskBackedHashes => {
                let mut seen = std::collections::BTreeSet::new();
                for proc in &snapshot.processes {
                    if proc.image_path.is_empty() || !seen.insert(proc.image_path.clone()) {
                        continue;
                    }
                    let path = Path::new(&proc.image_path);
                    if !path.is_file() {
                        continue;
                    }
                    match sha256_file(path) {
                        Ok(hash) => snapshot.process_executable_hashes.push(HashedPath {
                            path: proc.image_path.clone(),
                            sha256: Some(hash),
                            error: None,
                            incomplete: false,
                        }),
                        Err(err) => snapshot.process_executable_hashes.push(HashedPath {
                            path: proc.image_path.clone(),
                            sha256: None,
                            error: Some(err.to_string()),
                            incomplete: true,
                        }),
                    }
                }
            }
        }
        Ok(())
    }

    fn detect_encryption_preliminary(&self, options: &CollectOptions) -> Result<EncryptionSnapshot> {
        self.detect_encryption(options)
    }

    fn detect_encryption(&self, _options: &CollectOptions) -> Result<EncryptionSnapshot> {
        Ok(EncryptionSnapshot {
            bitlocker_volumes: vec![],
            veracrypt: Some(VeraCryptState {
                veracrypt_driver_loaded: Path::new("/sys/module/veracrypt").exists(),
                truecrypt_driver_loaded: Path::new("/sys/module/truecrypt").exists(),
                device_objects: vec![],
                mount_points: vec![],
            }),
            efs_files: Vec::<EfsFileRecord>::new(),
            alerts: vec![],
            encryption_detected: false,
            power_off_warning: false,
            status_unknown: false,
            notes: vec!["BitLocker Windows Management Instrumentation (WMI) queries run only on Windows.".into()],
        })
    }

    fn list_image_sources(&self, requested: &[String], _destination: &Path) -> Result<Vec<ImageSource>> {
        let mut sources = Vec::new();
        for item in requested {
            let path = PathBuf::from(item);
            sources.push(ImageSource {
                label: item.clone(),
                path,
                kind: ImageSourceKind::File,
            });
        }
        Ok(sources)
    }

    fn list_existing_vss(&self) -> Result<Vec<ImageSource>> {
        Ok(vec![])
    }

    fn image_source(
        &self,
        source: &ImageSource,
        dest_dir: &Path,
        dest_stem: &str,
        segment_size: Option<u64>,
        fs_info: &VolumeFsInfo,
    ) -> Result<ImagingReport> {
        image_file(
            &source.path,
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
        PathBuf::from("/")
    }

    fn same_drive(&self, path: &Path, system_root: &Path) -> bool {
        let path_dev = nearest_dev(path);
        let root_dev = nearest_dev(system_root);
        match (path_dev, root_dev) {
            (Some(a), Some(b)) => a == b,
            _ => true,
        }
    }

    fn volume_fs_info(&self, path: &Path) -> VolumeFsInfo {
        let mounts = fs::read_to_string("/proc/mounts").unwrap_or_default();
        let canon = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        let mut best: Option<(usize, String, String)> = None;
        for line in mounts.lines() {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() < 3 {
                continue;
            }
            let mount = parts[1];
            if canon.starts_with(mount) {
                let score = mount.len();
                if best.as_ref().map(|b| score > b.0).unwrap_or(true) {
                    best = Some((score, mount.to_string(), parts[2].to_string()));
                }
            }
        }
        let (capacity, free) = statvfs_bytes(path);
        let on_root = self.same_drive(path, Path::new("/"));
        VolumeFsInfo {
            path: path.display().to_string(),
            file_system: best.as_ref().map(|b| b.2.clone()),
            capacity_bytes: capacity,
            free_bytes: free,
            volume_label: best.map(|b| b.1),
            volume_serial: None,
            drive_type: Some(if on_root { "internal-fixed".into() } else { "other".into() }),
            volume_model: None,
            recognized_root: true,
            internal_fixed: on_root,
            removable: !on_root,
            network: false,
        }
    }

    fn hardware_identity(&self) -> HardwareIdentity {
        HardwareIdentity {
            manufacturer: read_trim("/sys/class/dmi/id/sys_vendor"),
            model: read_trim("/sys/class/dmi/id/product_name"),
            serial_number: read_trim("/sys/class/dmi/id/product_serial"),
            bios_serial: read_trim("/sys/class/dmi/id/board_serial"),
        }
    }

    fn current_exe(&self) -> PathBuf {
        std::env::current_exe().unwrap_or_else(|_| PathBuf::from("volatilefirst"))
    }

    fn code_integrity_events(&self) -> Vec<String> {
        vec![]
    }

    fn ftk_imager_path(&self, plugins_dir: &Path) -> Option<PathBuf> {
        let candidate = plugins_dir.join("ftkimager");
        if candidate.exists() {
            Some(candidate)
        } else {
            None
        }
    }

    fn run_ftk_imager(&self, _imager: &Path, _source: &ImageSource, _dest_dir: &Path) -> Result<PathBuf> {
        Err(VfError::msg(
            "Exterro Forensic Toolkit (FTK) Imager adapter requires Windows.",
        ))
    }
}

fn linux_memory_bytes() -> Option<u64> {
    let text = fs::read_to_string("/proc/meminfo").ok()?;
    let line = text.lines().find(|l| l.starts_with("MemTotal:"))?;
    let kb: u64 = line.split_whitespace().nth(1)?.parse().ok()?;
    Some(kb.saturating_mul(1024))
}

fn read_trim(path: &str) -> Option<String> {
    fs::read_to_string(path).ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

fn nearest_dev(path: &Path) -> Option<u64> {
    let mut current = if path.exists() {
        path.to_path_buf()
    } else {
        path.parent().unwrap_or(path).to_path_buf()
    };
    loop {
        if let Ok(meta) = fs::metadata(&current) {
            return Some(meta.dev());
        }
        if !current.pop() {
            return None;
        }
    }
}

fn libc_geteuid() -> u32 {
    Command::new("id")
        .arg("-u")
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(1)
}

fn parse_proc_net_tcp(path: &str, protocol: &str) -> Result<Vec<NetworkConnection>> {
    let text = match fs::read_to_string(path) {
        Ok(t) => t,
        Err(_) => return Ok(vec![]),
    };
    let mut out = Vec::new();
    for line in text.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 10 {
            continue;
        }
        let (lip, lport) = parse_hex_addr(cols[1]);
        let (rip, rport) = parse_hex_addr(cols[2]);
        let pid = cols[9].parse().unwrap_or(0);
        out.push(NetworkConnection {
            protocol: protocol.into(),
            local_address: lip,
            local_port: lport,
            remote_address: rip,
            remote_port: rport,
            state: cols[3].into(),
            pid,
        });
    }
    Ok(out)
}

fn parse_hex_addr(value: &str) -> (String, u16) {
    let mut parts = value.split(':');
    let ip_hex = parts.next().unwrap_or("0");
    let port_hex = parts.next().unwrap_or("0");
    let port = u16::from_str_radix(port_hex, 16).unwrap_or(0);
    let ip = u32::from_str_radix(ip_hex, 16).unwrap_or(0);
    let addr = format!(
        "{}.{}.{}.{}",
        ip & 0xff,
        (ip >> 8) & 0xff,
        (ip >> 16) & 0xff,
        (ip >> 24) & 0xff
    );
    (addr, port)
}

fn parse_arp() -> Result<Vec<ArpEntry>> {
    let text = fs::read_to_string("/proc/net/arp").unwrap_or_default();
    let mut out = Vec::new();
    for line in text.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 6 {
            continue;
        }
        out.push(ArpEntry {
            ip_address: cols[0].into(),
            mac_address: cols[3].into(),
            interface_index: 0,
            entry_type: cols[2].into(),
        });
    }
    Ok(out)
}

fn parse_routes() -> Result<Vec<RouteEntry>> {
    let text = fs::read_to_string("/proc/net/route").unwrap_or_default();
    let mut out = Vec::new();
    for line in text.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 8 {
            continue;
        }
        out.push(RouteEntry {
            destination: cols[1].into(),
            mask: cols[7].into(),
            gateway: cols[2].into(),
            interface_index: 0,
            metric: cols[6].parse().unwrap_or(0),
        });
    }
    Ok(out)
}

fn collect_linux_processes() -> Result<Vec<ProcessRecord>> {
    let mut out = Vec::new();
    for entry in fs::read_dir("/proc")? {
        let entry = entry?;
        let name = entry.file_name();
        let pid: u32 = match name.to_string_lossy().parse() {
            Ok(p) => p,
            Err(_) => continue,
        };
        let stat = fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
        let parent_pid = stat
            .rsplit(')')
            .next()
            .and_then(|rest| rest.split_whitespace().nth(1))
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        let image_path = fs::read_link(format!("/proc/{pid}/exe"))
            .map(|p| p.display().to_string())
            .unwrap_or_default();
        let command_line = fs::read(format!("/proc/{pid}/cmdline"))
            .map(|b| String::from_utf8_lossy(&b).replace('\0', " ").trim().to_string())
            .unwrap_or_default();
        out.push(ProcessRecord {
            pid,
            parent_pid,
            image_path,
            command_line,
            start_time_utc: None,
            start_time_raw: None,
            user: String::new(),
            session_id: None,
            integrity_level: String::new(),
            modules: vec![],
            handles: vec![],
            handle_count: 0,
        });
    }
    Ok(out)
}

fn collect_linux_mounts() -> Result<Vec<VolumeMapping>> {
    let text = fs::read_to_string("/proc/mounts").unwrap_or_default();
    let mut out = Vec::new();
    for line in text.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 2 {
            continue;
        }
        out.push(VolumeMapping {
            volume_name: cols[0].into(),
            dos_device: cols[1].into(),
            mount_points: vec![cols[1].into()],
        });
    }
    Ok(out)
}

fn statvfs_bytes(path: &Path) -> (Option<u64>, Option<u64>) {
    let output = Command::new("df")
        .args(["-B1", "--output=size,avail"])
        .arg(path)
        .output();
    if let Ok(out) = output {
        let text = String::from_utf8_lossy(&out.stdout);
        if let Some(line) = text.lines().nth(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() >= 2 {
                return (cols[0].parse().ok(), cols[1].parse().ok());
            }
        }
    }
    (None, None)
}
