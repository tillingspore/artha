use anyhow::Result;
use artha_common::config::{EnforcementMode, NodeExposure};
use artha_common::{
    ActiveConnection, AlertKind, AlertSeverity, ConnectionHistoryEntry, DeviceCapabilities,
    DeviceInfo, IpReputationEntry, IpReputationEvent, IpReputationTier, SecurityAlert,
};
use chrono::{DateTime, Utc};
use rusqlite::{params, Connection};
use serde::Deserialize;
use std::sync::Mutex;

const MAX_CONNECTION_EVENTS: i64 = 10_000;
const MAX_IP_REPUTATION_EVENTS: i64 = 10_000;

pub struct Storage {
    conn: Mutex<Connection>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct DeviceMetadata {
    exposure: NodeExposure,
    enforcement: EnforcementMode,
    tags: Vec<String>,
    subnets: Vec<String>,
    gateway_ip: Option<String>,
    gateway_mac: Option<String>,
}

impl Storage {
    pub fn open(path: &str) -> Result<Self> {
        let conn = Connection::open(path)?;
        let storage = Self {
            conn: Mutex::new(conn),
        };
        storage.init_schema(true)?;
        Ok(storage)
    }

    #[cfg(test)]
    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        let storage = Self {
            conn: Mutex::new(conn),
        };
        storage.init_schema(false)?;
        Ok(storage)
    }

    fn init_schema(&self, enable_wal: bool) -> Result<()> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        if enable_wal {
            let _ = conn.pragma_update(None, "journal_mode", "WAL");
        }
        let _ = conn.pragma_update(None, "synchronous", "NORMAL");

        conn.execute_batch(
            "
            CREATE TABLE IF NOT EXISTS devices (
                id TEXT PRIMARY KEY,
                hostname TEXT NOT NULL,
                os TEXT NOT NULL,
                arch TEXT NOT NULL,
                local_ips_json TEXT NOT NULL,
                capabilities_json TEXT NOT NULL,
                agent_version TEXT NOT NULL DEFAULT '0.1.0',
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS alerts (
                id TEXT PRIMARY KEY,
                device_id TEXT NOT NULL,
                device_name TEXT NOT NULL,
                kind TEXT NOT NULL,
                severity TEXT NOT NULL,
                title TEXT NOT NULL,
                description TEXT NOT NULL,
                source_ip TEXT,
                source_rdns TEXT,
                process_name TEXT,
                evidence_json TEXT NOT NULL,
                event_count INTEGER NOT NULL,
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                acknowledged INTEGER NOT NULL DEFAULT 0
            );

            CREATE INDEX IF NOT EXISTS idx_alerts_last_seen ON alerts(last_seen DESC);

            CREATE TABLE IF NOT EXISTS connection_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                device_id TEXT NOT NULL,
                connection_id TEXT NOT NULL,
                event_type TEXT NOT NULL,
                protocol TEXT NOT NULL,
                local_addr TEXT NOT NULL,
                remote_addr TEXT NOT NULL,
                process_name TEXT,
                display_name TEXT,
                category TEXT NOT NULL,
                peer_hint TEXT NOT NULL,
                timestamp TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_conn_events_ts ON connection_events(id DESC);

            CREATE TABLE IF NOT EXISTS ip_reputation (
                ip TEXT PRIMARY KEY,
                score INTEGER NOT NULL,
                tier TEXT NOT NULL,
                total_alerts INTEGER NOT NULL,
                distinct_devices_json TEXT NOT NULL,
                recent_kinds_json TEXT NOT NULL,
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                allowlisted INTEGER NOT NULL DEFAULT 0,
                notes TEXT
            );

            CREATE TABLE IF NOT EXISTS ip_reputation_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip TEXT NOT NULL,
                device_id TEXT NOT NULL,
                alert_id TEXT NOT NULL,
                kind TEXT NOT NULL,
                severity TEXT NOT NULL,
                score_delta INTEGER NOT NULL,
                timestamp TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_ip_reputation_events_ip ON ip_reputation_events(ip, id DESC);
            ",
        )?;
        if let Err(error) = conn.execute(
            "ALTER TABLE devices ADD COLUMN meta_json TEXT NOT NULL DEFAULT '{}'",
            [],
        ) {
            let exists: bool = conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM pragma_table_info('devices') WHERE name = 'meta_json')",
                [], |row| row.get(0),
            )?;
            if !exists {
                return Err(error.into());
            }
        }
        Ok(())
    }

    pub fn upsert_device(&self, device: &DeviceInfo) -> Result<()> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let ips_json = serde_json::to_string(&device.local_ips)?;
        let caps_json = serde_json::to_string(&device.capabilities)?;
        let meta_json = serde_json::json!({
            "exposure": device.exposure,
            "enforcement": device.enforcement,
            "tags": device.tags,
            "subnets": device.subnets,
            "gateway_ip": device.gateway_ip,
            "gateway_mac": device.gateway_mac,
        })
        .to_string();
        conn.execute(
            "
            INSERT INTO devices (id, hostname, os, arch, local_ips_json, capabilities_json, agent_version, first_seen, last_seen, meta_json)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
            ON CONFLICT(id) DO UPDATE SET
                hostname = excluded.hostname,
                os = excluded.os,
                arch = excluded.arch,
                local_ips_json = excluded.local_ips_json,
                capabilities_json = excluded.capabilities_json,
                agent_version = excluded.agent_version,
                last_seen = excluded.last_seen,
                meta_json = excluded.meta_json
            ",
            params![
                device.id,
                device.hostname,
                device.os,
                device.arch,
                ips_json,
                caps_json,
                device.agent_version,
                device.connected_at.to_rfc3339(),
                device.last_seen.to_rfc3339(),
                meta_json,
            ],
        )?;
        Ok(())
    }

    pub fn load_devices(&self) -> Result<Vec<DeviceInfo>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn.prepare(
            "SELECT id, hostname, os, arch, local_ips_json, capabilities_json, agent_version, first_seen, last_seen, meta_json FROM devices ORDER BY last_seen DESC",
        )?;
        let rows = stmt.query_map([], |row| {
            let ips_json: String = row.get(4)?;
            let caps_json: String = row.get(5)?;
            let first_seen_str: String = row.get(7)?;
            let last_seen_str: String = row.get(8)?;
            let local_ips: Vec<String> = serde_json::from_str(&ips_json).unwrap_or_default();
            let capabilities: DeviceCapabilities =
                serde_json::from_str(&caps_json).unwrap_or_default();
            let connected_at = parse_ts(&first_seen_str);
            let last_seen = parse_ts(&last_seen_str);
            let metadata: DeviceMetadata =
                serde_json::from_str(row.get_ref(9)?.as_str().unwrap_or("{}")).unwrap_or_default();
            Ok(DeviceInfo {
                id: row.get(0)?,
                hostname: row.get(1)?,
                os: row.get(2)?,
                arch: row.get(3)?,
                local_ips,
                capabilities,
                agent_version: row.get(6)?,
                connected_at,
                last_seen,
                online: false,
                exposure: metadata.exposure,
                enforcement: metadata.enforcement,
                tags: metadata.tags,
                subnets: metadata.subnets,
                gateway_ip: metadata.gateway_ip,
                gateway_mac: metadata.gateway_mac,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn upsert_alert(&self, alert: &SecurityAlert) -> Result<()> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let evidence_json = serde_json::to_string(&alert.evidence)?;
        conn.execute(
            "
            INSERT INTO alerts (id, device_id, device_name, kind, severity, title, description, source_ip, source_rdns, process_name, evidence_json, event_count, first_seen, last_seen, acknowledged)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)
            ON CONFLICT(id) DO UPDATE SET
                device_name = excluded.device_name,
                severity = excluded.severity,
                title = excluded.title,
                description = excluded.description,
                source_rdns = COALESCE(excluded.source_rdns, alerts.source_rdns),
                evidence_json = excluded.evidence_json,
                event_count = excluded.event_count,
                last_seen = excluded.last_seen,
                acknowledged = excluded.acknowledged
            ",
            params![
                alert.id,
                alert.device_id,
                alert.device_name,
                serde_json::to_string(&alert.kind)?,
                serde_json::to_string(&alert.severity)?,
                alert.title,
                alert.description,
                alert.source_ip,
                alert.source_rdns,
                alert.process_name,
                evidence_json,
                alert.event_count as i64,
                alert.first_seen.to_rfc3339(),
                alert.last_seen.to_rfc3339(),
                if alert.acknowledged { 1 } else { 0 },
            ],
        )?;
        Ok(())
    }

    pub fn acknowledge_alert(&self, alert_id: &str) -> Result<bool> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let updated = conn.execute(
            "UPDATE alerts SET acknowledged = 1 WHERE id = ?1",
            params![alert_id],
        )?;
        Ok(updated > 0)
    }

    pub fn load_alerts(&self, limit: usize) -> Result<Vec<SecurityAlert>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn.prepare(
            "SELECT id, device_id, device_name, kind, severity, title, description, source_ip, source_rdns, process_name, evidence_json, event_count, first_seen, last_seen, acknowledged
             FROM alerts ORDER BY last_seen DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit as i64], |row| {
            let kind_str: String = row.get(3)?;
            let sev_str: String = row.get(4)?;
            let evidence_str: String = row.get(10)?;
            let first_seen_str: String = row.get(12)?;
            let last_seen_str: String = row.get(13)?;
            let ack_int: i64 = row.get(14)?;

            let kind: AlertKind =
                serde_json::from_str(&kind_str).unwrap_or(AlertKind::SuspiciousOutbound);
            let severity: AlertSeverity =
                serde_json::from_str(&sev_str).unwrap_or(AlertSeverity::Low);
            let evidence: serde_json::Value =
                serde_json::from_str(&evidence_str).unwrap_or(serde_json::json!({}));

            Ok(SecurityAlert {
                id: row.get(0)?,
                device_id: row.get(1)?,
                device_name: row.get(2)?,
                kind,
                severity,
                title: row.get(5)?,
                description: row.get(6)?,
                source_ip: row.get(7)?,
                source_rdns: row.get(8)?,
                process_name: row.get(9)?,
                evidence,
                event_count: row.get::<_, i64>(11)? as u64,
                first_seen: parse_ts(&first_seen_str),
                last_seen: parse_ts(&last_seen_str),
                acknowledged: ack_int != 0,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn record_connection_events(
        &self,
        opened: &[ActiveConnection],
        closed: &[ActiveConnection],
    ) -> Result<()> {
        if opened.is_empty() && closed.is_empty() {
            return Ok(());
        }
        let mut conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let tx = conn.transaction()?;
        {
            let mut stmt = tx.prepare(
                "INSERT INTO connection_events (device_id, connection_id, event_type, protocol, local_addr, remote_addr, process_name, display_name, category, peer_hint, timestamp)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            )?;
            for c in opened {
                if c.remote_ip == "0.0.0.0" || c.remote_ip == "::" {
                    continue;
                }
                let local_addr = format!("{}:{}", c.local_ip, c.local_port);
                let remote_addr = format!("{}:{}", c.remote_ip, c.remote_port);
                let cat = serde_json::to_string(&c.category)
                    .unwrap_or_else(|_| "\"other\"".into())
                    .trim_matches('"')
                    .to_string();
                let hint = serde_json::to_string(&c.peer_hint)
                    .unwrap_or_else(|_| "\"unknown\"".into())
                    .trim_matches('"')
                    .to_string();
                stmt.execute(params![
                    c.device_id,
                    c.id,
                    "opened",
                    c.protocol.as_str(),
                    local_addr,
                    remote_addr,
                    c.process_name,
                    c.display_name,
                    cat,
                    hint,
                    c.first_seen.to_rfc3339(),
                ])?;
            }
            for c in closed {
                if c.remote_ip == "0.0.0.0" || c.remote_ip == "::" {
                    continue;
                }
                let local_addr = format!("{}:{}", c.local_ip, c.local_port);
                let remote_addr = format!("{}:{}", c.remote_ip, c.remote_port);
                let cat = serde_json::to_string(&c.category)
                    .unwrap_or_else(|_| "\"other\"".into())
                    .trim_matches('"')
                    .to_string();
                let hint = serde_json::to_string(&c.peer_hint)
                    .unwrap_or_else(|_| "\"unknown\"".into())
                    .trim_matches('"')
                    .to_string();
                stmt.execute(params![
                    c.device_id,
                    c.id,
                    "closed",
                    c.protocol.as_str(),
                    local_addr,
                    remote_addr,
                    c.process_name,
                    c.display_name,
                    cat,
                    hint,
                    c.last_seen.to_rfc3339(),
                ])?;
            }
        }
        tx.execute(
            "DELETE FROM connection_events WHERE id NOT IN (SELECT id FROM connection_events ORDER BY id DESC LIMIT ?1)",
            params![MAX_CONNECTION_EVENTS],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn load_connection_history(
        &self,
        device_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<ConnectionHistoryEntry>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut out = Vec::new();
        if let Some(dev_id) = device_id {
            let mut stmt = conn.prepare(
                "SELECT id, device_id, connection_id, event_type, protocol, local_addr, remote_addr, process_name, display_name, category, peer_hint, timestamp
                 FROM connection_events WHERE device_id = ?1 ORDER BY id DESC LIMIT ?2",
            )?;
            let rows = stmt.query_map(params![dev_id, limit as i64], map_history_row)?;
            for row in rows {
                out.push(row?);
            }
        } else {
            let mut stmt = conn.prepare(
                "SELECT id, device_id, connection_id, event_type, protocol, local_addr, remote_addr, process_name, display_name, category, peer_hint, timestamp
                 FROM connection_events ORDER BY id DESC LIMIT ?1",
            )?;
            let rows = stmt.query_map(params![limit as i64], map_history_row)?;
            for row in rows {
                out.push(row?);
            }
        }
        Ok(out)
    }

    pub fn upsert_ip_reputation(&self, entry: &IpReputationEntry) -> Result<()> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let devices_json = serde_json::to_string(&entry.distinct_devices)?;
        let kinds_json = serde_json::to_string(&entry.recent_kinds)?;
        conn.execute(
            "
            INSERT INTO ip_reputation (ip, score, tier, total_alerts, distinct_devices_json, recent_kinds_json, first_seen, last_seen, allowlisted, notes)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
            ON CONFLICT(ip) DO UPDATE SET
                score = excluded.score,
                tier = excluded.tier,
                total_alerts = excluded.total_alerts,
                distinct_devices_json = excluded.distinct_devices_json,
                recent_kinds_json = excluded.recent_kinds_json,
                first_seen = excluded.first_seen,
                last_seen = excluded.last_seen,
                allowlisted = excluded.allowlisted,
                notes = excluded.notes
            ",
            params![
                entry.ip,
                i64::from(entry.score),
                entry.tier.as_str(),
                entry.total_alerts as i64,
                devices_json,
                kinds_json,
                entry.first_seen.to_rfc3339(),
                entry.last_seen.to_rfc3339(),
                if entry.allowlisted { 1 } else { 0 },
                entry.notes,
            ],
        )?;
        Ok(())
    }

    pub fn load_ip_reputations(&self) -> Result<Vec<IpReputationEntry>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn.prepare(
            "SELECT ip, score, tier, total_alerts, distinct_devices_json, recent_kinds_json, first_seen, last_seen, allowlisted, notes
             FROM ip_reputation ORDER BY ip",
        )?;
        let rows = stmt.query_map([], |row| {
            let score: i64 = row.get(1)?;
            let tier_str: String = row.get(2)?;
            let total: i64 = row.get(3)?;
            let devices_json: String = row.get(4)?;
            let kinds_json: String = row.get(5)?;
            let first_seen_str: String = row.get(6)?;
            let last_seen_str: String = row.get(7)?;
            let allowlisted: i64 = row.get(8)?;
            Ok(IpReputationEntry {
                ip: row.get(0)?,
                score: u32::try_from(score).unwrap_or(u32::MAX),
                tier: IpReputationTier::parse(&tier_str).unwrap_or_default(),
                total_alerts: u64::try_from(total).unwrap_or(0),
                distinct_devices: serde_json::from_str(&devices_json).unwrap_or_default(),
                recent_kinds: serde_json::from_str(&kinds_json).unwrap_or_default(),
                first_seen: parse_ts(&first_seen_str),
                last_seen: parse_ts(&last_seen_str),
                allowlisted: allowlisted != 0,
                notes: row.get(9)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn append_ip_reputation_event(&self, event: &IpReputationEvent) -> Result<i64> {
        self.append_ip_reputation_event_capped(event, MAX_IP_REPUTATION_EVENTS)
    }

    fn append_ip_reputation_event_capped(
        &self,
        event: &IpReputationEvent,
        max_events: i64,
    ) -> Result<i64> {
        let mut conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let tx = conn.transaction()?;
        tx.execute(
            "INSERT INTO ip_reputation_events (ip, device_id, alert_id, kind, severity, score_delta, timestamp)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                event.ip,
                event.device_id,
                event.alert_id,
                serde_json::to_string(&event.kind)?,
                serde_json::to_string(&event.severity)?,
                i64::from(event.score_delta),
                event.timestamp.to_rfc3339(),
            ],
        )?;
        let id = tx.last_insert_rowid();
        // Remove tudo que está além dos `max_events` mais recentes (indexado pela chave).
        tx.execute(
            "DELETE FROM ip_reputation_events WHERE id <= (SELECT id FROM ip_reputation_events ORDER BY id DESC LIMIT 1 OFFSET ?1)",
            params![max_events],
        )?;
        tx.commit()?;
        Ok(id)
    }

    pub fn list_ip_reputation_events(
        &self,
        ip: &str,
        limit: usize,
    ) -> Result<Vec<IpReputationEvent>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn.prepare(
            "SELECT id, ip, device_id, alert_id, kind, severity, score_delta, timestamp
             FROM ip_reputation_events WHERE ip = ?1 ORDER BY id DESC LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![ip, limit as i64], |row| {
            let kind_str: String = row.get(4)?;
            let sev_str: String = row.get(5)?;
            let delta: i64 = row.get(6)?;
            let ts_str: String = row.get(7)?;
            Ok(IpReputationEvent {
                id: row.get(0)?,
                ip: row.get(1)?,
                device_id: row.get(2)?,
                alert_id: row.get(3)?,
                kind: serde_json::from_str(&kind_str).unwrap_or(AlertKind::SuspiciousOutbound),
                severity: serde_json::from_str(&sev_str).unwrap_or(AlertSeverity::Low),
                score_delta: u32::try_from(delta).unwrap_or(0),
                timestamp: parse_ts(&ts_str),
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }
}

fn map_history_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<ConnectionHistoryEntry> {
    let ts_str: String = row.get(11)?;
    Ok(ConnectionHistoryEntry {
        id: row.get(0)?,
        device_id: row.get(1)?,
        connection_id: row.get(2)?,
        event_type: row.get(3)?,
        protocol: row.get(4)?,
        local_addr: row.get(5)?,
        remote_addr: row.get(6)?,
        process_name: row.get(7)?,
        display_name: row.get(8)?,
        category: row.get(9)?,
        peer_hint: row.get(10)?,
        timestamp: parse_ts(&ts_str),
    })
}

fn parse_ts(s: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(s)
        .map(|dt| dt.with_timezone(&Utc))
        .unwrap_or_else(|_| Utc::now())
}

#[cfg(test)]
mod tests {
    use super::*;
    use artha_common::{
        ConnectionSource, FlowDirection, IpScope, PeerHint, ProcessCategory, Protocol,
    };
    use serde_json::json;

    #[test]
    fn migrates_existing_devices_and_roundtrips_metadata() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "
            CREATE TABLE devices (
                id TEXT PRIMARY KEY, hostname TEXT NOT NULL, os TEXT NOT NULL,
                arch TEXT NOT NULL, local_ips_json TEXT NOT NULL, capabilities_json TEXT NOT NULL,
                agent_version TEXT NOT NULL, first_seen TEXT NOT NULL, last_seen TEXT NOT NULL
            );
            INSERT INTO devices VALUES (
                'legacy', 'old-host', 'linux', 'x86_64', '[]', '{}', '0.1.0',
                '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z'
            );
        ",
        )
        .unwrap();
        let storage = Storage {
            conn: Mutex::new(conn),
        };
        storage.init_schema(false).unwrap();
        storage.init_schema(false).unwrap();
        let mut device = storage.load_devices().unwrap().remove(0);
        assert_eq!(device.exposure, NodeExposure::Auto);
        assert!(device.subnets.is_empty());
        device.exposure = NodeExposure::Private;
        device.enforcement = EnforcementMode::Manual;
        device.tags = vec!["casa".into()];
        device.subnets = vec!["192.168.0.0/24".into()];
        device.gateway_ip = Some("192.168.0.1".into());
        device.gateway_mac = Some("00:11:22:33:44:55".into());
        storage.upsert_device(&device).unwrap();
        assert_eq!(storage.load_devices().unwrap(), vec![device]);
    }

    #[test]
    fn ip_reputation_roundtrip_and_events() {
        let storage = Storage::open_in_memory().unwrap();
        let now = Utc::now();
        let entry = IpReputationEntry {
            ip: "198.51.100.9".into(),
            score: 95,
            tier: IpReputationTier::Hostile,
            total_alerts: 4,
            distinct_devices: vec!["dev-1".into(), "dev-2".into()],
            recent_kinds: vec![AlertKind::PortScan, AlertKind::SynFlood],
            first_seen: now,
            last_seen: now,
            allowlisted: true,
            notes: Some("scanner interno de teste".into()),
        };
        storage.upsert_ip_reputation(&entry).unwrap();
        let mut other = entry.clone();
        other.ip = "192.0.2.10".into();
        other.notes = None;
        other.allowlisted = false;
        other.score = 5;
        other.tier = IpReputationTier::Observed;
        storage.upsert_ip_reputation(&other).unwrap();

        let loaded = storage.load_ip_reputations().unwrap();
        assert_eq!(loaded.len(), 2);
        assert!(loaded.contains(&entry));
        assert!(loaded.contains(&other));

        // Upsert atualiza a linha existente.
        let mut updated = entry.clone();
        updated.allowlisted = false;
        updated.notes = None;
        updated.tier = IpReputationTier::Banned;
        storage.upsert_ip_reputation(&updated).unwrap();
        let loaded = storage.load_ip_reputations().unwrap();
        assert_eq!(loaded.len(), 2);
        assert!(loaded.contains(&updated));

        let event = IpReputationEvent {
            id: 0,
            ip: "198.51.100.9".into(),
            device_id: "dev-2".into(),
            alert_id: "alert-rep-1".into(),
            kind: AlertKind::SynFlood,
            severity: AlertSeverity::Critical,
            score_delta: 70,
            timestamp: now,
        };
        let first_id = storage.append_ip_reputation_event(&event).unwrap();
        let second_id = storage.append_ip_reputation_event(&event).unwrap();
        assert!(second_id > first_id);
        let mut other_event = event.clone();
        other_event.ip = "192.0.2.10".into();
        storage.append_ip_reputation_event(&other_event).unwrap();

        let events = storage
            .list_ip_reputation_events("198.51.100.9", 10)
            .unwrap();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].id, second_id);
        assert_eq!(
            events[0],
            IpReputationEvent {
                id: second_id,
                ..event.clone()
            }
        );
        assert_eq!(events[1].id, first_id);
        assert_eq!(
            storage
                .list_ip_reputation_events("198.51.100.9", 1)
                .unwrap()
                .len(),
            1
        );
        assert!(storage
            .list_ip_reputation_events("203.0.113.200", 10)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn ip_reputation_events_are_capped() {
        let storage = Storage::open_in_memory().unwrap();
        let event = IpReputationEvent {
            id: 0,
            ip: "198.51.100.11".into(),
            device_id: "dev-1".into(),
            alert_id: "alert-cap".into(),
            kind: AlertKind::PortScan,
            severity: AlertSeverity::Low,
            score_delta: 5,
            timestamp: Utc::now(),
        };
        const CAP: i64 = 5;
        let mut last = 0;
        for _ in 0..(CAP + 3) {
            last = storage
                .append_ip_reputation_event_capped(&event, CAP)
                .unwrap();
        }
        let kept = storage
            .list_ip_reputation_events("198.51.100.11", 20_000)
            .unwrap();
        assert_eq!(kept.len(), CAP as usize);
        assert_eq!(kept[0].id, last);
        assert_eq!(kept[kept.len() - 1].id, last - CAP + 1);
    }

    #[test]
    fn test_storage_devices_alerts_and_history() {
        let storage = Storage::open_in_memory().unwrap();
        let now = Utc::now();

        let dev = DeviceInfo {
            id: "dev-1".into(),
            hostname: "workstation".into(),
            os: "linux".into(),
            arch: "x86_64".into(),
            local_ips: vec!["192.168.1.10".into()],
            capabilities: DeviceCapabilities {
                proc_sockets: true,
                deep_packet: false,
                arp_monitor: true,
                auth_logs: false,
            },
            agent_version: "0.1.0".into(),
            connected_at: now,
            last_seen: now,
            online: true,
            ..DeviceInfo::default()
        };
        storage.upsert_device(&dev).unwrap();
        let loaded_devs = storage.load_devices().unwrap();
        assert_eq!(loaded_devs.len(), 1);
        assert_eq!(loaded_devs[0].hostname, "workstation");

        let alert = SecurityAlert {
            id: "alert-1".into(),
            device_id: "dev-1".into(),
            device_name: "workstation".into(),
            kind: AlertKind::PortScan,
            severity: AlertSeverity::High,
            title: "Port scan".into(),
            description: "desc".into(),
            source_ip: Some("203.0.113.5".into()),
            source_rdns: None,
            process_name: None,
            evidence: json!({"ports": [22, 80]}),
            event_count: 1,
            first_seen: now,
            last_seen: now,
            acknowledged: false,
        };
        storage.upsert_alert(&alert).unwrap();
        assert!(storage.acknowledge_alert("alert-1").unwrap());
        let loaded_alerts = storage.load_alerts(10).unwrap();
        assert_eq!(loaded_alerts.len(), 1);
        assert!(loaded_alerts[0].acknowledged);

        // A reopened (acknowledged=false) alert must persist that state on upsert.
        let mut reopened = alert.clone();
        reopened.acknowledged = false;
        reopened.event_count = 2;
        storage.upsert_alert(&reopened).unwrap();
        let loaded_after_reopen = storage.load_alerts(10).unwrap();
        assert_eq!(loaded_after_reopen.len(), 1);
        assert!(
            !loaded_after_reopen[0].acknowledged,
            "upsert must persist acknowledged=false after reopen"
        );

        let conn = ActiveConnection {
            id: "c-1".into(),
            device_id: "dev-1".into(),
            device_name: "workstation".into(),
            protocol: Protocol::Udp,
            local_ip: "192.168.1.10".into(),
            local_port: 3659,
            remote_ip: "187.10.20.30".into(),
            remote_port: 55555,
            state: "ACTIVE_FLOW".into(),
            direction: FlowDirection::Outbound,
            source: ConnectionSource::FlowCorrelated,
            pid: Some(123),
            process_name: Some("wine64-preloader".into()),
            display_name: Some("Elden Ring".into()),
            cmdline: None,
            category: ProcessCategory::Game,
            ip_scope: IpScope::Public,
            peer_hint: PeerHint::DirectPeerCandidate,
            remote_rdns: None,
            bytes_tx: 500,
            bytes_rx: 800,
            packets_tx: 5,
            packets_rx: 8,
            first_seen: now,
            last_seen: now,
            active: true,
            remote_domain: None,
            exe_path: None,
            exe_deleted: false,
            threat_match: None,
        };
        storage.record_connection_events(&[conn], &[]).unwrap();
        let hist = storage.load_connection_history(Some("dev-1"), 10).unwrap();
        assert_eq!(hist.len(), 1);
        assert_eq!(hist[0].display_name.as_deref(), Some("Elden Ring"));
    }
}
