//! Shared forensic data types.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HardwareIdentity {
    pub manufacturer: Option<String>,
    pub model: Option<String>,
    pub serial_number: Option<String>,
    pub bios_serial: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct VolumeFsInfo {
    pub path: String,
    pub file_system: Option<String>,
    pub capacity_bytes: Option<u64>,
    pub free_bytes: Option<u64>,
    pub volume_label: Option<String>,
    pub volume_serial: Option<String>,
    pub drive_type: Option<String>,
    pub volume_model: Option<String>,
    pub recognized_root: bool,
    pub internal_fixed: bool,
    pub removable: bool,
    pub network: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreflightSnapshot {
    pub utc_clock: String,
    pub local_time_zone: String,
    pub local_time_zone_name: String,
    pub utc_offset_minutes: i32,
    pub daylight_saving_active: bool,
    pub physical_memory_bytes: Option<u64>,
    pub monotonic_uptime_seconds: u64,
    pub os_name: String,
    pub os_version: String,
    pub os_build: String,
    pub current_user: String,
    pub elevated: bool,
    pub privilege_summary: String,
    pub device_guard_available: bool,
    pub security_services_running: Vec<u32>,
    pub hvci_active: bool,
    pub hvci_note: String,
    pub platform: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkConnection {
    pub protocol: String,
    pub local_address: String,
    pub local_port: u16,
    pub remote_address: String,
    pub remote_port: u16,
    pub state: String,
    pub pid: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArpEntry {
    pub ip_address: String,
    pub mac_address: String,
    pub interface_index: u32,
    pub entry_type: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouteEntry {
    pub destination: String,
    pub mask: String,
    pub gateway: String,
    pub interface_index: u32,
    pub metric: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsCacheEntry {
    pub name: String,
    pub record_type: String,
    pub data: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetBiosEntry {
    pub name: String,
    pub entry_type: String,
    pub raw: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SmbSession {
    pub client: String,
    pub user: String,
    pub opens: u32,
    pub idle_seconds: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SmbOpenFile {
    pub path: String,
    pub user: String,
    pub locks: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MappedDrive {
    pub local: String,
    pub remote: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoadedModule {
    pub path: String,
    pub base_address: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpenHandle {
    pub handle_value: u64,
    pub type_index: u16,
    pub granted_access: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessRecord {
    pub pid: u32,
    pub parent_pid: u32,
    pub image_path: String,
    pub command_line: String,
    pub start_time_utc: Option<String>,
    pub start_time_raw: Option<String>,
    pub user: String,
    pub session_id: Option<u32>,
    pub integrity_level: String,
    pub modules: Vec<LoadedModule>,
    pub handles: Vec<OpenHandle>,
    pub handle_count: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionRecord {
    pub session_id: u32,
    pub user: String,
    pub domain: String,
    pub state: String,
    pub client_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VolumeMapping {
    pub volume_name: String,
    pub dos_device: String,
    pub mount_points: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HashedPath {
    pub path: String,
    pub sha256: Option<String>,
    pub error: Option<String>,
    pub incomplete: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersistenceItem {
    pub category: String,
    pub name: String,
    pub command: String,
    pub source: String,
    pub sha256: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct VolatileSnapshot {
    pub connections: Vec<NetworkConnection>,
    pub arp: Vec<ArpEntry>,
    pub routes: Vec<RouteEntry>,
    pub dns_cache: Vec<DnsCacheEntry>,
    pub netbios: Vec<NetBiosEntry>,
    pub smb_sessions: Vec<SmbSession>,
    pub smb_open_files: Vec<SmbOpenFile>,
    pub mapped_drives: Vec<MappedDrive>,
    pub processes: Vec<ProcessRecord>,
    pub sessions: Vec<SessionRecord>,
    pub volumes: Vec<VolumeMapping>,
    pub clipboard_captured: bool,
    pub clipboard_text: Option<String>,
    pub process_executable_hashes: Vec<HashedPath>,
    pub service_hashes: Vec<HashedPath>,
    pub scheduled_task_hashes: Vec<HashedPath>,
    pub autorun_items: Vec<PersistenceItem>,
    pub notes: Vec<String>,
    pub collector_errors: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CollectionEvent {
    pub phase: String,
    pub step: String,
    pub utc: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArtifactStatus {
    pub relative_path: String,
    pub incomplete: bool,
    pub incomplete_reason: Option<String>,
    pub acquisition_sha256: Option<String>,
}
