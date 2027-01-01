//! Request for Comments (RFC) 3227 and National Institute of Standards and Technology (NIST) Special Publication (SP) 800-86 order-of-volatility guidance.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Phase {
    Phase0Preflight = 0,
    Phase1Ram = 1,
    Phase2Volatile = 2,
    Phase3Encryption = 3,
    Phase4Imaging = 4,
    Phase5Package = 5,
}

impl Phase {
    pub fn as_str(self) -> &'static str {
        match self {
            Phase::Phase0Preflight => "phase0-preflight",
            Phase::Phase1Ram => "phase1-ram",
            Phase::Phase2Volatile => "phase2-volatile",
            Phase::Phase3Encryption => "phase3-encryption",
            Phase::Phase4Imaging => "phase4-imaging",
            Phase::Phase5Package => "phase5-package",
        }
    }

    pub fn all_in_order() -> [Phase; 6] {
        [
            Phase::Phase0Preflight,
            Phase::Phase1Ram,
            Phase::Phase2Volatile,
            Phase::Phase3Encryption,
            Phase::Phase4Imaging,
            Phase::Phase5Package,
        ]
    }
}

/// Strict Phase 2 collection steps. Disk-backed hashing is last.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Phase2Step {
    TcpUdpConnections = 0,
    ArpTable = 1,
    RoutingTable = 2,
    DnsCache = 3,
    NetBiosCache = 4,
    SmbSessions = 5,
    Processes = 6,
    Sessions = 7,
    Volumes = 8,
    Clipboard = 9,
    DiskBackedHashes = 10,
}

impl Phase2Step {
    pub fn as_str(self) -> &'static str {
        match self {
            Phase2Step::TcpUdpConnections => "tcp-udp-connections",
            Phase2Step::ArpTable => "arp-table",
            Phase2Step::RoutingTable => "routing-table",
            Phase2Step::DnsCache => "dns-cache",
            Phase2Step::NetBiosCache => "netbios-cache",
            Phase2Step::SmbSessions => "smb-sessions",
            Phase2Step::Processes => "processes",
            Phase2Step::Sessions => "sessions",
            Phase2Step::Volumes => "volumes",
            Phase2Step::Clipboard => "clipboard",
            Phase2Step::DiskBackedHashes => "disk-backed-hashes",
        }
    }

    pub fn all_in_order() -> [Phase2Step; 11] {
        [
            Phase2Step::TcpUdpConnections,
            Phase2Step::ArpTable,
            Phase2Step::RoutingTable,
            Phase2Step::DnsCache,
            Phase2Step::NetBiosCache,
            Phase2Step::SmbSessions,
            Phase2Step::Processes,
            Phase2Step::Sessions,
            Phase2Step::Volumes,
            Phase2Step::Clipboard,
            Phase2Step::DiskBackedHashes,
        ]
    }
}

pub fn phase_sequence_is_valid(observed: &[Phase]) -> bool {
    if observed.len() != 6 {
        return false;
    }
    observed == Phase::all_in_order()
}

pub fn phase2_sequence_is_valid(observed: &[Phase2Step]) -> bool {
    if observed.is_empty() {
        return false;
    }
    let mut last = None;
    for step in observed {
        if let Some(prev) = last {
            if *step < prev {
                return false;
            }
        }
        last = Some(*step);
    }
    observed.first() == Some(&Phase2Step::TcpUdpConnections)
        && observed.contains(&Phase2Step::DiskBackedHashes)
        && observed.last() == Some(&Phase2Step::DiskBackedHashes)
}

pub fn ram_precedes_disk_hashing(phase_order: &[Phase], phase2: &[Phase2Step]) -> bool {
    let ram_index = phase_order.iter().position(|p| *p == Phase::Phase1Ram);
    let phase2_index = phase_order.iter().position(|p| *p == Phase::Phase2Volatile);
    match (ram_index, phase2_index) {
        (Some(ram), Some(p2)) if ram < p2 => {
            phase2.last() == Some(&Phase2Step::DiskBackedHashes)
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_phase_order_is_valid() {
        assert!(phase_sequence_is_valid(&Phase::all_in_order()));
    }

    #[test]
    fn swapped_ram_and_preflight_is_invalid() {
        let mut order = Phase::all_in_order();
        order.swap(0, 1);
        assert!(!phase_sequence_is_valid(&order));
    }

    #[test]
    fn disk_hashes_must_be_last_in_phase2() {
        let mut steps = Phase2Step::all_in_order().to_vec();
        assert!(phase2_sequence_is_valid(&steps));
        steps.swap(0, 10);
        assert!(!phase2_sequence_is_valid(&steps));
    }
}
