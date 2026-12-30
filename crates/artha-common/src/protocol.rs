use crate::models::{ActiveConnection, DeviceInfo, LanSubnetMap, SecurityAlert, TelemetryBatch};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct HubStats {
    pub devices_online: usize,
    pub total_devices: usize,
    pub active_connections: usize,
    pub external_connections: usize,
    pub game_connections: usize,
    pub peer_candidates: usize,
    pub listening_ports: usize,
    pub active_alerts: usize,
    pub critical_alerts: usize,
    pub high_alerts: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", content = "data", rename_all = "snake_case")]
pub enum AgentMessage {
    Register(DeviceInfo),
    Telemetry(TelemetryBatch),
    Heartbeat {
        device_id: String,
        timestamp: DateTime<Utc>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", content = "data", rename_all = "snake_case")]
pub enum DashboardEvent {
    Snapshot {
        devices: Vec<DeviceInfo>,
        connections: Vec<ActiveConnection>,
        alerts: Vec<SecurityAlert>,
        stats: HubStats,
        #[serde(default)]
        lan_map: Vec<LanSubnetMap>,
    },
    ConnectionsUpdate {
        device_id: String,
        connections: Vec<ActiveConnection>,
        opened: Vec<ActiveConnection>,
        closed: Vec<ActiveConnection>,
    },
    AlertUpsert(SecurityAlert),
    DeviceUpdate(DeviceInfo),
    StatsUpdate(HubStats),
    LanMapUpdate(Vec<LanSubnetMap>),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_events_from_before_lan_metadata() {
        let register = serde_json::json!({
            "type": "register",
            "data": {
                "id": "legacy", "hostname": "host", "os": "linux", "arch": "x86_64",
                "local_ips": [], "capabilities": crate::DeviceCapabilities::default(),
                "agent_version": "0.1.0", "connected_at": Utc::now(),
                "last_seen": Utc::now(), "online": true
            }
        });
        let AgentMessage::Register(device) = serde_json::from_value(register).unwrap() else {
            panic!("expected register");
        };
        assert_eq!(device.exposure, crate::config::NodeExposure::Auto);
        assert_eq!(device.enforcement, crate::config::EnforcementMode::Passive);
        assert!(device.tags.is_empty() && device.subnets.is_empty());
        assert!(device.gateway_ip.is_none() && device.gateway_mac.is_none());

        let snapshot = serde_json::json!({
            "type": "snapshot",
            "data": { "devices": [device], "connections": [], "alerts": [], "stats": HubStats::default() }
        });
        assert!(matches!(serde_json::from_value(snapshot).unwrap(),
            DashboardEvent::Snapshot { lan_map, .. } if lan_map.is_empty()));
    }
}
