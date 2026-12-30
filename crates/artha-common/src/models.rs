use crate::config::{EnforcementMode, NodeExposure};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeviceCapabilities {
    pub proc_sockets: bool,
    pub deep_packet: bool,
    pub arp_monitor: bool,
    pub auth_logs: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeviceInfo {
    pub id: String,
    pub hostname: String,
    pub os: String,
    pub arch: String,
    pub local_ips: Vec<String>,
    pub capabilities: DeviceCapabilities,
    pub agent_version: String,
    pub connected_at: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    pub online: bool,
    #[serde(default)]
    pub exposure: NodeExposure,
    #[serde(default)]
    pub enforcement: EnforcementMode,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub subnets: Vec<String>,
    #[serde(default)]
    pub gateway_ip: Option<String>,
    #[serde(default)]
    pub gateway_mac: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LanHostEntry {
    pub ip: String,
    pub macs: Vec<String>,
    pub mac_conflict: bool,
    pub is_gateway: bool,
    pub is_artha_node: bool,
    pub node_hostname: Option<String>,
    pub seen_by: Vec<String>,
    pub last_seen: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LanSubnetMap {
    pub subnet: String,
    pub gateway_ip: Option<String>,
    pub nodes: Vec<String>,
    pub hosts: Vec<LanHostEntry>,
    pub conflict_count: usize,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    #[default]
    Tcp,
    Udp,
    Icmp,
}

impl Protocol {
    pub fn as_str(&self) -> &'static str {
        match self {
            Protocol::Tcp => "tcp",
            Protocol::Udp => "udp",
            Protocol::Icmp => "icmp",
        }
    }
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum FlowDirection {
    Outbound,
    Inbound,
    Listening,
    #[default]
    Unknown,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum IpScope {
    Loopback,
    Lan,
    OverlayVpn,
    Multicast,
    Public,
    Unspecified,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum ProcessCategory {
    Game,
    Browser,
    System,
    DevTool,
    Container,
    NetworkApp,
    Other,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum PeerHint {
    DirectPeerCandidate,
    CloudOrRelay,
    LocalNetwork,
    OverlayPeer,
    Localhost,
    Unknown,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionSource {
    ProcSocket,
    FlowCorrelated,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SocketSnapshot {
    pub protocol: Protocol,
    pub local_ip: String,
    pub local_port: u16,
    pub remote_ip: String,
    pub remote_port: u16,
    pub state: String,
    pub inode: u64,
    pub pid: Option<u32>,
    pub process_name: Option<String>,
    pub display_name: Option<String>,
    pub cmdline: Option<String>,
    pub uid: u32,
    #[serde(default)]
    pub exe_path: Option<String>,
    #[serde(default)]
    pub exe_deleted: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DnsObservation {
    pub query_name: String,
    pub query_type: u16,
    pub resolved_ips: Vec<String>,
    pub is_response: bool,
    pub is_nxdomain: bool,
    pub src_ip: String,
    pub dst_ip: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TlsSniObservation {
    pub local_ip: String,
    pub local_port: u16,
    pub remote_ip: String,
    pub remote_port: u16,
    pub sni: Option<String>,
    pub is_tls: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct FlowDelta {
    pub protocol: Protocol,
    pub local_ip: String,
    pub local_port: u16,
    pub remote_ip: String,
    pub remote_port: u16,
    pub direction: FlowDirection,
    pub bytes_tx: u64,
    pub bytes_rx: u64,
    pub packets_tx: u64,
    pub packets_rx: u64,
    pub seen_syn: bool,
    pub seen_ack: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PacketAlertSample {
    SynProbe {
        src_ip: String,
        dst_port: u16,
        count: u32,
    },
    StealthTcp {
        src_ip: String,
        dst_port: u16,
        flags_label: String,
        count: u32,
    },
    UnsolicitedUdp {
        src_ip: String,
        dst_port: u16,
        count: u32,
    },
    IcmpFlood {
        src_ip: String,
        count: u32,
    },
    ArpConflict {
        ip: String,
        old_mac: String,
        new_mac: String,
        interface: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ArpEntry {
    pub ip: String,
    pub mac: String,
    pub interface: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuthFailureEvent {
    pub source_ip: Option<String>,
    pub username: Option<String>,
    pub service: String,
    pub raw_line: String,
    pub timestamp: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TelemetryBatch {
    pub device_id: String,
    pub timestamp: DateTime<Utc>,
    #[serde(default)]
    pub sockets: Vec<SocketSnapshot>,
    #[serde(default)]
    pub flow_deltas: Vec<FlowDelta>,
    #[serde(default)]
    pub packet_samples: Vec<PacketAlertSample>,
    #[serde(default)]
    pub arp_table: Vec<ArpEntry>,
    #[serde(default)]
    pub auth_events: Vec<AuthFailureEvent>,
    #[serde(default)]
    pub dns_observations: Vec<DnsObservation>,
    #[serde(default)]
    pub tls_observations: Vec<TlsSniObservation>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ActiveConnection {
    pub id: String,
    pub device_id: String,
    pub device_name: String,
    pub protocol: Protocol,
    pub local_ip: String,
    pub local_port: u16,
    pub remote_ip: String,
    pub remote_port: u16,
    pub state: String,
    pub direction: FlowDirection,
    pub source: ConnectionSource,
    pub pid: Option<u32>,
    pub process_name: Option<String>,
    pub display_name: Option<String>,
    pub cmdline: Option<String>,
    pub category: ProcessCategory,
    pub ip_scope: IpScope,
    pub peer_hint: PeerHint,
    pub remote_rdns: Option<String>,
    pub bytes_tx: u64,
    pub bytes_rx: u64,
    pub packets_tx: u64,
    pub packets_rx: u64,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    pub active: bool,
    #[serde(default)]
    pub remote_domain: Option<String>,
    #[serde(default)]
    pub exe_path: Option<String>,
    #[serde(default)]
    pub exe_deleted: bool,
    #[serde(default)]
    pub threat_match: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "snake_case")]
pub enum AlertSeverity {
    Low,
    Medium,
    High,
    Critical,
}

impl AlertSeverity {
    pub fn as_str(&self) -> &'static str {
        match self {
            AlertSeverity::Low => "low",
            AlertSeverity::Medium => "medium",
            AlertSeverity::High => "high",
            AlertSeverity::Critical => "critical",
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum AlertKind {
    PortScan,
    StealthScan,
    SynFlood,
    TrafficFlood,
    ArpSpoofing,
    AuthBruteForce,
    UnexpectedInbound,
    NewListener,
    SuspiciousOutbound,
    ThreatIntelMatch,
    DnsAnomaly,
    SuspiciousTls,
    SuspiciousProcessNetwork,
    AnomalousExfiltration,
}

impl AlertKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            AlertKind::PortScan => "port_scan",
            AlertKind::StealthScan => "stealth_scan",
            AlertKind::SynFlood => "syn_flood",
            AlertKind::TrafficFlood => "traffic_flood",
            AlertKind::ArpSpoofing => "arp_spoofing",
            AlertKind::AuthBruteForce => "auth_brute_force",
            AlertKind::UnexpectedInbound => "unexpected_inbound",
            AlertKind::NewListener => "new_listener",
            AlertKind::SuspiciousOutbound => "suspicious_outbound",
            AlertKind::ThreatIntelMatch => "threat_intel_match",
            AlertKind::DnsAnomaly => "dns_anomaly",
            AlertKind::SuspiciousTls => "suspicious_tls",
            AlertKind::SuspiciousProcessNetwork => "suspicious_process_network",
            AlertKind::AnomalousExfiltration => "anomalous_exfiltration",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SecurityAlert {
    pub id: String,
    pub device_id: String,
    pub device_name: String,
    pub kind: AlertKind,
    pub severity: AlertSeverity,
    pub title: String,
    pub description: String,
    pub source_ip: Option<String>,
    pub source_rdns: Option<String>,
    pub process_name: Option<String>,
    pub evidence: Value,
    pub event_count: u64,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    pub acknowledged: bool,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum IpReputationTier {
    #[default]
    Clean,
    Observed,
    Suspicious,
    Hostile,
    Banned,
}

impl IpReputationTier {
    pub fn as_str(&self) -> &'static str {
        match self {
            IpReputationTier::Clean => "clean",
            IpReputationTier::Observed => "observed",
            IpReputationTier::Suspicious => "suspicious",
            IpReputationTier::Hostile => "hostile",
            IpReputationTier::Banned => "banned",
        }
    }

    /// Parses a tier name as produced by [`IpReputationTier::as_str`].
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "clean" => Some(IpReputationTier::Clean),
            "observed" => Some(IpReputationTier::Observed),
            "suspicious" => Some(IpReputationTier::Suspicious),
            "hostile" => Some(IpReputationTier::Hostile),
            "banned" => Some(IpReputationTier::Banned),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IpReputationEntry {
    pub ip: String,
    pub score: u32,
    pub tier: IpReputationTier,
    pub total_alerts: u64,
    pub distinct_devices: Vec<String>,
    pub recent_kinds: Vec<AlertKind>,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    pub allowlisted: bool,
    pub notes: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IpReputationEvent {
    pub id: i64,
    pub ip: String,
    pub device_id: String,
    pub alert_id: String,
    pub kind: AlertKind,
    pub severity: AlertSeverity,
    pub score_delta: u32,
    pub timestamp: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ConnectionHistoryEntry {
    pub id: i64,
    pub device_id: String,
    pub connection_id: String,
    pub event_type: String,
    pub protocol: String,
    pub local_addr: String,
    pub remote_addr: String,
    pub process_name: Option<String>,
    pub display_name: Option<String>,
    pub category: String,
    pub peer_hint: String,
    pub timestamp: DateTime<Utc>,
}
