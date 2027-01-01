use crate::models::{
    ActiveConnection, BanSyncDelta, DeviceInfo, LanSubnetMap, NetworkBan, SecurityAlert,
    TelemetryBatch,
};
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
    BanSyncRequest {
        device_id: String,
        since_version: u64,
    },
    LocalBlockReport {
        device_id: String,
        ip: String,
        duration_secs: u64,
        reason: String,
        timestamp: DateTime<Utc>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", content = "data", rename_all = "snake_case")]
pub enum HubMessage {
    BanSync(BanSyncDelta),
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
        #[serde(default)]
        bans: Vec<NetworkBan>,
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
    BanUpsert(NetworkBan),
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
            DashboardEvent::Snapshot { lan_map, bans, .. } if lan_map.is_empty() && bans.is_empty()));
    }

    #[test]
    fn ban_messages_roundtrip_serde() {
        use crate::models::{BanScope, BanSource, NetworkBan};

        let request = AgentMessage::BanSyncRequest {
            device_id: "dev-1".into(),
            since_version: 3,
        };
        let json = serde_json::to_value(&request).unwrap();
        assert_eq!(json["type"], "ban_sync_request");
        assert_eq!(json["data"]["since_version"], 3);
        assert!(matches!(
            serde_json::from_value::<AgentMessage>(json).unwrap(),
            AgentMessage::BanSyncRequest { device_id, since_version: 3 } if device_id == "dev-1"
        ));

        let report = AgentMessage::LocalBlockReport {
            device_id: "dev-1".into(),
            ip: "203.0.113.9".into(),
            duration_secs: 300,
            reason: "scan".into(),
            timestamp: Utc::now(),
        };
        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(json["type"], "local_block_report");
        assert!(matches!(
            serde_json::from_value::<AgentMessage>(json).unwrap(),
            AgentMessage::LocalBlockReport { ip, duration_secs: 300, .. } if ip == "203.0.113.9"
        ));

        let now = Utc::now();
        let ban = NetworkBan {
            ip: "203.0.113.9".into(),
            scope: BanScope::PublicNodes,
            source: BanSource::Manual,
            reason: "scan".into(),
            offense_count: 1,
            created_at: now,
            updated_at: now,
            expires_at: None,
            active: true,
            version: 1,
            origin_device_id: None,
        };
        let msg = HubMessage::BanSync(BanSyncDelta {
            version: 1,
            bans: vec![ban.clone()],
            revoked_ips: vec!["198.51.100.1".into()],
            full_sync: true,
        });
        let json = serde_json::to_value(&msg).unwrap();
        assert_eq!(json["type"], "ban_sync");
        let decoded: HubMessage = serde_json::from_value(json).unwrap();
        match decoded {
            HubMessage::BanSync(delta) => {
                assert_eq!(delta.version, 1);
                assert_eq!(delta.bans, vec![ban.clone()]);
                assert_eq!(delta.revoked_ips, vec!["198.51.100.1".to_string()]);
                assert!(delta.full_sync);
            }
        }

        let legacy: BanSyncDelta = serde_json::from_value(serde_json::json!({
            "version": 1, "bans": [], "revoked_ips": []
        }))
        .unwrap();
        assert!(!legacy.full_sync);

        let event = DashboardEvent::BanUpsert(ban);
        let json = serde_json::to_value(&event).unwrap();
        assert_eq!(json["type"], "ban_upsert");
    }
}
