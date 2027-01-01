use crate::config::{EnforcementMode, NodeExposure};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;
use std::net::IpAddr;

pub fn canonicalize_cidr(cidr: &str) -> Result<String, String> {
    let mut parts = cidr.trim().split('/');
    let (Some(ip_part), Some(prefix_part), None) = (parts.next(), parts.next(), parts.next())
    else {
        return Err(format!("CIDR inválido: {cidr}"));
    };
    let ip: IpAddr = ip_part
        .parse()
        .map_err(|_| format!("CIDR inválido: {cidr}"))?;
    if prefix_part.is_empty() || !prefix_part.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("CIDR inválido: {cidr}"));
    }
    let prefix: u32 = prefix_part
        .parse()
        .map_err(|_| format!("CIDR inválido: {cidr}"))?;
    match ip {
        IpAddr::V4(ip) if prefix <= 32 => {
            let mask = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - prefix)
            };
            Ok(format!(
                "{}/{}",
                std::net::Ipv4Addr::from(u32::from(ip) & mask),
                prefix
            ))
        }
        IpAddr::V6(ip) if prefix <= 128 => {
            let mask = if prefix == 0 {
                0
            } else {
                u128::MAX << (128 - prefix)
            };
            Ok(format!(
                "{}/{}",
                std::net::Ipv6Addr::from(u128::from(ip) & mask),
                prefix
            ))
        }
        _ => Err(format!("CIDR inválido: {cidr}")),
    }
}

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

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum BanScope {
    PublicNodes,
    AllNodes,
    LanSubnet(String),
}

impl BanScope {
    pub fn as_str(&self) -> String {
        match self {
            BanScope::PublicNodes => "public_nodes".to_string(),
            BanScope::AllNodes => "all_nodes".to_string(),
            BanScope::LanSubnet(cidr) => format!("lan:{cidr}"),
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        match trimmed {
            "public_nodes" => Ok(BanScope::PublicNodes),
            "all_nodes" => Ok(BanScope::AllNodes),
            other => {
                let Some(cidr) = other.strip_prefix("lan:") else {
                    return Err(format!("escopo de ban inválido: {other}"));
                };
                Ok(BanScope::LanSubnet(canonicalize_cidr(cidr)?))
            }
        }
    }

    pub fn applies_to(&self, exposure: NodeExposure, subnets: &[String]) -> bool {
        match self {
            BanScope::AllNodes => true,
            BanScope::PublicNodes => exposure == NodeExposure::Public,
            BanScope::LanSubnet(cidr) => canonicalize_cidr(cidr).ok().is_some_and(|wanted| {
                subnets
                    .iter()
                    .any(|subnet| canonicalize_cidr(subnet).ok().as_deref() == Some(&wanted))
            }),
        }
    }
}

impl std::fmt::Display for BanScope {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.as_str())
    }
}

impl Serialize for BanScope {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.as_str())
    }
}

impl<'de> Deserialize<'de> for BanScope {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        BanScope::parse(&raw).map_err(serde::de::Error::custom)
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum BanSource {
    Auto,
    Manual,
    NodeLocal,
}

impl BanSource {
    pub fn as_str(&self) -> &'static str {
        match self {
            BanSource::Auto => "auto",
            BanSource::Manual => "manual",
            BanSource::NodeLocal => "node_local",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "auto" => Some(BanSource::Auto),
            "manual" => Some(BanSource::Manual),
            "node_local" => Some(BanSource::NodeLocal),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NetworkBan {
    pub ip: String,
    pub scope: BanScope,
    pub source: BanSource,
    pub reason: String,
    pub offense_count: u32,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub expires_at: Option<DateTime<Utc>>,
    pub active: bool,
    pub version: u64,
    pub origin_device_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BanSyncDelta {
    pub version: u64,
    pub bans: Vec<NetworkBan>,
    pub revoked_ips: Vec<String>,
    #[serde(default)]
    pub full_sync: bool,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ban_scope_parse_display_serde_and_applies_to() {
        for (raw, expected) in [
            ("public_nodes", BanScope::PublicNodes),
            ("all_nodes", BanScope::AllNodes),
            (
                "lan:192.168.1.0/24",
                BanScope::LanSubnet("192.168.1.0/24".into()),
            ),
            (
                "lan:2001:db8::/32",
                BanScope::LanSubnet("2001:db8::/32".into()),
            ),
        ] {
            let parsed = BanScope::parse(raw).unwrap();
            assert_eq!(parsed, expected);
            assert_eq!(parsed.as_str(), raw);
            assert_eq!(parsed.to_string(), raw);
            let json = serde_json::to_string(&parsed).unwrap();
            assert_eq!(json, format!("\"{raw}\""));
            assert_eq!(serde_json::from_str::<BanScope>(&json).unwrap(), expected);
        }
        for raw in [
            "",
            "nope",
            "lan:",
            "lan:192.168.1.0",
            "lan:192.168.1.0/33",
            "lan:not-an-ip/24",
            "lan:192.168.1.0/-1",
            "lan:2001:db8::/129",
        ] {
            assert!(BanScope::parse(raw).is_err(), "raw={raw}");
        }

        let subnets = vec!["192.168.1.0/24".to_string()];
        assert!(BanScope::AllNodes.applies_to(NodeExposure::Private, &[]));
        assert!(BanScope::PublicNodes.applies_to(NodeExposure::Public, &[]));
        assert!(!BanScope::PublicNodes.applies_to(NodeExposure::Private, &[]));
        assert!(BanScope::LanSubnet("192.168.1.0/24".into())
            .applies_to(NodeExposure::Private, &subnets));
        assert!(!BanScope::LanSubnet("192.168.2.0/24".into())
            .applies_to(NodeExposure::Private, &subnets));
    }

    #[test]
    fn ban_source_serde_and_parse() {
        for (source, raw) in [
            (BanSource::Auto, "auto"),
            (BanSource::Manual, "manual"),
            (BanSource::NodeLocal, "node_local"),
        ] {
            assert_eq!(source.as_str(), raw);
            assert_eq!(BanSource::parse(raw), Some(source));
            let json = serde_json::to_string(&source).unwrap();
            assert_eq!(json, format!("\"{raw}\""));
            assert_eq!(serde_json::from_str::<BanSource>(&json).unwrap(), source);
        }
        assert_eq!(BanSource::parse("bogus"), None);
    }

    #[test]
    fn ban_scope_canonicalizes_host_bits_and_matches_non_canonical_subnets() {
        let ipv4 = BanScope::parse("lan:192.168.1.10/24").unwrap();
        assert_eq!(ipv4, BanScope::LanSubnet("192.168.1.0/24".into()));
        assert_eq!(ipv4.as_str(), "lan:192.168.1.0/24");
        assert!(ipv4.applies_to(NodeExposure::Private, &["192.168.1.0/24".into()]));

        let ipv6 = BanScope::parse("lan:2001:0db8::1/32").unwrap();
        assert_eq!(ipv6, BanScope::LanSubnet("2001:db8::/32".into()));
        assert!(ipv6.applies_to(NodeExposure::Private, &["2001:0db8:0000::5/32".into()]));

        assert!(BanScope::LanSubnet("192.168.1.0/24".into())
            .applies_to(NodeExposure::Private, &["192.168.1.77/24".into()]));
    }
}
