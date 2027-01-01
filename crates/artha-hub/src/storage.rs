use crate::reputation::{normalize_source_ip, tier_for};
use anyhow::Result;
use artha_common::config::{EnforcementMode, NodeExposure};
use artha_common::{
    ActiveConnection, AlertKind, AlertSeverity, BanScope, BanSource, ConnectionHistoryEntry,
    DeviceCapabilities, DeviceInfo, IpReputationEntry, IpReputationEvent, IpReputationTier,
    NetworkBan, SecurityAlert,
};
use chrono::{DateTime, Utc};
use rusqlite::{params, Connection};
use serde::Deserialize;
use std::sync::Mutex;
use tracing::warn;

const MAX_CONNECTION_EVENTS: i64 = 10_000;
pub const MAX_IP_REPUTATION_EVENTS: i64 = 10_000;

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

            CREATE TABLE IF NOT EXISTS ip_reputation_dedup (
                alert_id TEXT PRIMARY KEY,
                event_count INTEGER NOT NULL,
                touched INTEGER NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_ip_reputation_dedup_touched ON ip_reputation_dedup(touched DESC);

            CREATE TABLE IF NOT EXISTS network_bans (
                ip TEXT PRIMARY KEY,
                scope TEXT NOT NULL,
                source TEXT NOT NULL,
                reason TEXT NOT NULL,
                offense_count INTEGER NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                expires_at TEXT,
                active INTEGER NOT NULL,
                version INTEGER NOT NULL,
                origin_device_id TEXT
            );

            CREATE INDEX IF NOT EXISTS idx_network_bans_version ON network_bans(version DESC);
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

    /// Grava atomicamente a entrada de reputação, o evento, o mapa de deduplicação e o
    /// despejo de um IP. Tudo acontece em uma única transação SQLite.
    pub fn record_ip_reputation_update(
        &self,
        entry: &IpReputationEntry,
        event: &IpReputationEvent,
        dedup: (&str, u64, u64),
        evicted_ip: Option<&str>,
        max_events: i64,
        max_dedup: i64,
    ) -> Result<i64> {
        let mut conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let tx = conn.transaction()?;
        Self::upsert_reputation_row(&tx, entry)?;
        if let Some(ip) = evicted_ip {
            Self::delete_evicted_ip(&tx, ip)?;
        }
        let event_id = Self::insert_reputation_event(&tx, event, max_events)?;
        Self::upsert_dedup_row(&tx, dedup.0, dedup.1, dedup.2, max_dedup)?;
        tx.commit()?;
        Ok(event_id)
    }

    /// Persiste uma alteração de allowlist junto com o IP despejado, se houver, em uma
    /// única transação.
    #[cfg(test)]
    pub fn upsert_ip_reputation_with_eviction(
        &self,
        entry: &IpReputationEntry,
        evicted_ip: Option<&str>,
    ) -> Result<()> {
        let mut conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let tx = conn.transaction()?;
        Self::upsert_reputation_row(&tx, entry)?;
        if let Some(ip) = evicted_ip {
            Self::delete_evicted_ip(&tx, ip)?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn delete_evicted_ips(&self, ips: &[String]) -> Result<()> {
        if ips.is_empty() {
            return Ok(());
        }
        let mut conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let tx = conn.transaction()?;
        for ip in ips {
            Self::delete_evicted_ip(&tx, ip)?;
        }
        tx.commit()?;
        Ok(())
    }

    fn upsert_reputation_row(conn: &Connection, entry: &IpReputationEntry) -> Result<()> {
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
                saturating_i64(entry.total_alerts),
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

    /// Remove o agregado e os eventos de um IP despejado. Feito na mesma transação da
    /// gravação, para que um retorno futuro do IP não herde eventos órfãos.
    fn delete_evicted_ip(conn: &Connection, ip: &str) -> Result<()> {
        conn.execute("DELETE FROM ip_reputation WHERE ip = ?1", params![ip])?;
        conn.execute(
            "DELETE FROM ip_reputation_events WHERE ip = ?1",
            params![ip],
        )?;
        Ok(())
    }

    fn insert_reputation_event(
        conn: &Connection,
        event: &IpReputationEvent,
        max_events: i64,
    ) -> Result<i64> {
        conn.execute(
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
        let id = conn.last_insert_rowid();
        // Remove tudo que está além dos `max_events` mais recentes (indexado pela chave).
        conn.execute(
            "DELETE FROM ip_reputation_events WHERE id <= (SELECT id FROM ip_reputation_events ORDER BY id DESC LIMIT 1 OFFSET ?1)",
            params![max_events],
        )?;
        Ok(id)
    }

    fn upsert_dedup_row(
        conn: &Connection,
        alert_id: &str,
        event_count: u64,
        touched: u64,
        max_dedup: i64,
    ) -> Result<()> {
        conn.execute(
            "INSERT INTO ip_reputation_dedup (alert_id, event_count, touched) VALUES (?1, ?2, ?3)
             ON CONFLICT(alert_id) DO UPDATE SET
                event_count = excluded.event_count,
                touched = excluded.touched",
            params![
                alert_id,
                saturating_i64(event_count),
                saturating_i64(touched)
            ],
        )?;
        conn.execute(
            "DELETE FROM ip_reputation_dedup WHERE alert_id NOT IN (SELECT alert_id FROM ip_reputation_dedup ORDER BY touched DESC, alert_id DESC LIMIT ?1)",
            params![max_dedup.max(0)],
        )?;
        Ok(())
    }

    /// Carrega o mapa de deduplicação `(alert_id, event_count, touched)`. Linhas inválidas
    /// são ignoradas com aviso.
    pub fn load_ip_reputation_dedup(&self) -> Result<Vec<(String, u64, u64)>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn.prepare(
            "SELECT alert_id, event_count, touched FROM ip_reputation_dedup ORDER BY touched",
        )?;
        let rows = stmt.query_map([], |row| Ok(Self::parse_dedup_row(row)))?;
        let mut out = Vec::new();
        for row in rows {
            match row? {
                Ok(item) => out.push(item),
                Err(reason) => warn!("linha de deduplicação de reputação ignorada: {reason}"),
            }
        }
        Ok(out)
    }

    fn parse_dedup_row(row: &rusqlite::Row<'_>) -> std::result::Result<(String, u64, u64), String> {
        let alert_id: String = row.get(0).map_err(|e| e.to_string())?;
        if alert_id.is_empty() {
            return Err("alert_id vazio".into());
        }
        let count: i64 = row.get(1).map_err(|e| e.to_string())?;
        let touched: i64 = row.get(2).map_err(|e| e.to_string())?;
        let count = u64::try_from(count).map_err(|_| "event_count negativo".to_string())?;
        let touched = u64::try_from(touched).map_err(|_| "touched negativo".to_string())?;
        Ok((alert_id, count, touched))
    }

    /// Carrega as entradas válidas. Linhas corrompidas são ignoradas com aviso; erros do
    /// próprio SQLite são propagados.
    pub fn load_ip_reputations(&self) -> Result<Vec<IpReputationEntry>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn.prepare(
            "SELECT ip, score, tier, total_alerts, distinct_devices_json, recent_kinds_json, first_seen, last_seen, allowlisted, notes
             FROM ip_reputation ORDER BY ip",
        )?;
        let rows = stmt.query_map([], |row| Ok(Self::parse_reputation_row(row)))?;
        let mut out = Vec::new();
        for row in rows {
            match row? {
                Ok(entry) => out.push(entry),
                Err(reason) => warn!("linha de reputação de IP ignorada: {reason}"),
            }
        }
        Ok(out)
    }

    fn parse_reputation_row(
        row: &rusqlite::Row<'_>,
    ) -> std::result::Result<IpReputationEntry, String> {
        let text = |idx: usize| -> std::result::Result<String, String> {
            row.get(idx).map_err(|e| e.to_string())
        };
        let ip = text(0)?;
        if normalize_source_ip(&ip).as_deref() != Some(ip.as_str()) {
            return Err(format!("ip inválido ou não canônico: {ip}"));
        }
        let score: i64 = row.get(1).map_err(|e| e.to_string())?;
        let score = u32::try_from(score)
            .ok()
            .filter(|s| *s <= 1000)
            .ok_or_else(|| format!("score fora de 0..=1000: {score}"))?;
        let tier_str = text(2)?;
        let tier = IpReputationTier::parse(&tier_str)
            .ok_or_else(|| format!("tier inválido: {tier_str}"))?;
        let total: i64 = row.get(3).map_err(|e| e.to_string())?;
        let total_alerts = u64::try_from(total).map_err(|_| "total_alerts negativo".to_string())?;
        let devices_json = text(4)?;
        let distinct_devices: Vec<String> =
            serde_json::from_str(&devices_json).map_err(|e| format!("distinct_devices: {e}"))?;
        let kinds_json = text(5)?;
        let recent_kinds: Vec<AlertKind> =
            serde_json::from_str(&kinds_json).map_err(|e| format!("recent_kinds: {e}"))?;
        let first_seen = parse_ts_strict(&text(6)?)?;
        let last_seen = parse_ts_strict(&text(7)?)?;
        let allowlisted = match row.get::<_, i64>(8).map_err(|e| e.to_string())? {
            0 => false,
            1 => true,
            other => return Err(format!("allowlisted inválido: {other}")),
        };
        if tier != tier_for(score, allowlisted) {
            return Err(format!("tier {tier_str} incoerente com score {score}"));
        }
        let notes: Option<String> = row.get(9).map_err(|e| e.to_string())?;
        Ok(IpReputationEntry {
            ip,
            score,
            tier,
            total_alerts,
            distinct_devices,
            recent_kinds,
            first_seen,
            last_seen,
            allowlisted,
            notes,
        })
    }

    /// Lista eventos de um IP, do mais recente para o mais antigo. Linhas inválidas são
    /// ignoradas com aviso.
    pub fn list_ip_reputation_events(
        &self,
        ip: &str,
        limit: usize,
    ) -> Result<Vec<IpReputationEvent>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        // Sem LIMIT na SQL: linhas corrompidas não reduzem o número de eventos válidos.
        // A iteração é preguiçosa e para assim que `limit` eventos válidos forem coletados.
        let mut stmt = conn.prepare(
            "SELECT id, ip, device_id, alert_id, kind, severity, score_delta, timestamp
             FROM ip_reputation_events WHERE ip = ?1 ORDER BY id DESC",
        )?;
        let rows = stmt.query_map(params![ip], |row| Ok(Self::parse_event_row(row)))?;
        let mut out = Vec::new();
        for row in rows {
            match row? {
                Ok(event) => out.push(event),
                Err(reason) => warn!("evento de reputação de IP ignorado: {reason}"),
            }
            if out.len() == limit {
                break;
            }
        }
        Ok(out)
    }

    fn parse_event_row(row: &rusqlite::Row<'_>) -> std::result::Result<IpReputationEvent, String> {
        let kind_str: String = row.get(4).map_err(|e| e.to_string())?;
        let sev_str: String = row.get(5).map_err(|e| e.to_string())?;
        let delta: i64 = row.get(6).map_err(|e| e.to_string())?;
        let ts_str: String = row.get(7).map_err(|e| e.to_string())?;
        Ok(IpReputationEvent {
            id: row.get(0).map_err(|e| e.to_string())?,
            ip: row.get(1).map_err(|e| e.to_string())?,
            device_id: row.get(2).map_err(|e| e.to_string())?,
            alert_id: row.get(3).map_err(|e| e.to_string())?,
            kind: serde_json::from_str(&kind_str).map_err(|e| format!("kind: {e}"))?,
            severity: serde_json::from_str(&sev_str).map_err(|e| format!("severity: {e}"))?,
            score_delta: u32::try_from(delta).map_err(|_| "score_delta inválido".to_string())?,
            timestamp: parse_ts_strict(&ts_str)?,
        })
    }

    /// Grava ou atualiza um ban de rede. Inteiros são saturados em `i64`.
    #[cfg(test)]
    pub fn upsert_network_ban(&self, ban: &NetworkBan) -> Result<()> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        Self::upsert_network_ban_row(&conn, ban)
    }

    pub fn upsert_network_ban_with_eviction(
        &self,
        ban: &NetworkBan,
        evicted_ip: Option<&str>,
    ) -> Result<()> {
        let mut conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let tx = conn.transaction()?;
        if let Some(ip) = evicted_ip {
            tx.execute("DELETE FROM network_bans WHERE ip = ?1", params![ip])?;
        }
        Self::upsert_network_ban_row(&tx, ban)?;
        tx.commit()?;
        Ok(())
    }

    pub fn delete_network_ban(&self, ip: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute("DELETE FROM network_bans WHERE ip = ?1", [ip])?;
        Ok(())
    }

    /// Grava reputação (e despejo opcional) e revogação opcional de ban em uma única
    /// transação SQLite.
    pub fn upsert_ip_reputation_and_optional_ban(
        &self,
        entry: &IpReputationEntry,
        evicted_ip: Option<&str>,
        ban: Option<&NetworkBan>,
    ) -> Result<()> {
        let mut conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let tx = conn.transaction()?;
        Self::upsert_reputation_row(&tx, entry)?;
        if let Some(ip) = evicted_ip {
            Self::delete_evicted_ip(&tx, ip)?;
        }
        if let Some(ban) = ban {
            Self::upsert_network_ban_row(&tx, ban)?;
        }
        tx.commit()?;
        Ok(())
    }

    fn upsert_network_ban_row(conn: &Connection, ban: &NetworkBan) -> Result<()> {
        conn.execute(
            "
            INSERT INTO network_bans (ip, scope, source, reason, offense_count, created_at, updated_at, expires_at, active, version, origin_device_id)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
            ON CONFLICT(ip) DO UPDATE SET
                scope = excluded.scope,
                source = excluded.source,
                reason = excluded.reason,
                offense_count = excluded.offense_count,
                created_at = excluded.created_at,
                updated_at = excluded.updated_at,
                expires_at = excluded.expires_at,
                active = excluded.active,
                version = excluded.version,
                origin_device_id = excluded.origin_device_id
            ",
            params![
                ban.ip,
                ban.scope.as_str(),
                ban.source.as_str(),
                ban.reason,
                i64::from(ban.offense_count),
                ban.created_at.to_rfc3339(),
                ban.updated_at.to_rfc3339(),
                ban.expires_at.map(|ts| ts.to_rfc3339()),
                if ban.active { 1 } else { 0 },
                saturating_i64(ban.version),
                ban.origin_device_id,
            ],
        )?;
        Ok(())
    }

    /// Carrega bans válidos. Linhas corrompidas são ignoradas com aviso.
    #[cfg(test)]
    pub fn load_network_bans(&self) -> Result<Vec<NetworkBan>> {
        self.load_network_bans_with_max_version()
            .map(|(bans, _)| bans)
    }

    pub fn load_network_bans_with_max_version(&self) -> Result<(Vec<NetworkBan>, u64)> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let persisted_max: i64 = conn.query_row(
            "SELECT COALESCE(MAX(CASE WHEN typeof(version) = 'integer' AND version > 0 THEN version ELSE 0 END), 0) FROM network_bans",
            [],
            |row| row.get(0),
        )?;
        let persisted_max = u64::try_from(persisted_max).unwrap_or(0);
        let mut stmt = conn.prepare(
            "SELECT ip, scope, source, reason, offense_count, created_at, updated_at, expires_at, active, version, origin_device_id
             FROM network_bans ORDER BY version DESC, ip",
        )?;
        let rows = stmt.query_map([], |row| Ok(Self::parse_network_ban_row(row)))?;
        let mut out = Vec::new();
        for row in rows {
            match row? {
                Ok(ban) => out.push(ban),
                Err(reason) => warn!("linha de ban de rede ignorada: {reason}"),
            }
        }
        Ok((out, persisted_max))
    }

    fn parse_network_ban_row(row: &rusqlite::Row<'_>) -> std::result::Result<NetworkBan, String> {
        let text = |idx: usize| -> std::result::Result<String, String> {
            row.get(idx).map_err(|e| e.to_string())
        };
        let ip = text(0)?;
        if normalize_source_ip(&ip).as_deref() != Some(ip.as_str()) {
            return Err(format!("ip inválido ou não canônico: {ip}"));
        }
        let scope_str = text(1)?;
        let scope = BanScope::parse(&scope_str).map_err(|e| format!("scope: {e}"))?;
        let source_str = text(2)?;
        let source = BanSource::parse(&source_str)
            .ok_or_else(|| format!("source inválido: {source_str}"))?;
        let reason = text(3)?;
        let offense: i64 = row.get(4).map_err(|e| e.to_string())?;
        let offense_count =
            u32::try_from(offense).map_err(|_| format!("offense_count inválido: {offense}"))?;
        let created_at = parse_ts_strict(&text(5)?)?;
        let updated_at = parse_ts_strict(&text(6)?)?;
        let expires_at = match row.get::<_, Option<String>>(7).map_err(|e| e.to_string())? {
            Some(raw) => Some(parse_ts_strict(&raw)?),
            None => None,
        };
        let active = match row.get::<_, i64>(8).map_err(|e| e.to_string())? {
            0 => false,
            1 => true,
            other => return Err(format!("active inválido: {other}")),
        };
        let version_raw: i64 = row.get(9).map_err(|e| e.to_string())?;
        let version =
            u64::try_from(version_raw).map_err(|_| format!("version negativa: {version_raw}"))?;
        let origin_device_id: Option<String> = row.get(10).map_err(|e| e.to_string())?;
        Ok(NetworkBan {
            ip,
            scope,
            source,
            reason,
            offense_count,
            created_at,
            updated_at,
            expires_at,
            active,
            version,
            origin_device_id,
        })
    }

    /// Apaga uma tabela ou índice. Usado apenas para simular falhas de persistência.
    #[cfg(test)]
    pub fn execute_sql_for_test(&self, sql: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute_batch(sql)?;
        Ok(())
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

/// Versão estrita para a reputação: timestamp inválido invalida a linha em vez de virar `now`.
fn parse_ts_strict(s: &str) -> std::result::Result<DateTime<Utc>, String> {
    DateTime::parse_from_rfc3339(s)
        .map(|dt| dt.with_timezone(&Utc))
        .map_err(|e| format!("timestamp inválido {s:?}: {e}"))
}

/// Converte inteiros sem negativar ou dar wrap: valores acima de `i64::MAX` são saturados.
fn saturating_i64(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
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

    fn rep_entry(ip: &str, score: u32, total: u64) -> IpReputationEntry {
        let now = Utc::now();
        IpReputationEntry {
            ip: ip.into(),
            score,
            tier: IpReputationTier::Observed,
            total_alerts: total,
            distinct_devices: vec!["dev-1".into(), "dev-2".into()],
            recent_kinds: vec![AlertKind::PortScan, AlertKind::SynFlood],
            first_seen: now,
            last_seen: now,
            allowlisted: false,
            notes: None,
        }
    }

    fn rep_event(ip: &str, alert_id: &str) -> IpReputationEvent {
        IpReputationEvent {
            id: 0,
            ip: ip.into(),
            device_id: "dev-2".into(),
            alert_id: alert_id.into(),
            kind: AlertKind::SynFlood,
            severity: AlertSeverity::Critical,
            score_delta: 70,
            timestamp: Utc::now(),
        }
    }

    #[test]
    fn ip_reputation_roundtrip_and_events() {
        let storage = Storage::open_in_memory().unwrap();
        let mut entry = rep_entry("198.51.100.9", 95, 4);
        entry.tier = IpReputationTier::Clean;
        entry.allowlisted = true;
        entry.notes = Some("scanner interno de teste".into());
        storage
            .upsert_ip_reputation_with_eviction(&entry, None)
            .unwrap();

        let mut other = rep_entry("192.0.2.10", 5, 1);
        other.tier = IpReputationTier::Observed;
        storage
            .upsert_ip_reputation_with_eviction(&other, None)
            .unwrap();

        let loaded = storage.load_ip_reputations().unwrap();
        assert_eq!(loaded.len(), 2);
        assert!(loaded.contains(&entry));
        assert!(loaded.contains(&other));

        // Upsert atualiza a linha existente.
        let mut updated = entry.clone();
        updated.allowlisted = false;
        updated.notes = None;
        updated.tier = IpReputationTier::Hostile;
        storage
            .upsert_ip_reputation_with_eviction(&updated, None)
            .unwrap();
        let loaded = storage.load_ip_reputations().unwrap();
        assert_eq!(loaded.len(), 2);
        assert!(loaded.contains(&updated));

        let event = rep_event("198.51.100.9", "alert-rep-1");
        storage
            .record_ip_reputation_update(
                &updated,
                &event,
                ("alert-rep-1", 1, 1),
                None,
                10_000,
                10_000,
            )
            .unwrap();
        let second_id = storage
            .record_ip_reputation_update(
                &updated,
                &rep_event("198.51.100.9", "alert-rep-2"),
                ("alert-rep-2", 1, 2),
                None,
                10_000,
                10_000,
            )
            .unwrap();

        let events = storage
            .list_ip_reputation_events("198.51.100.9", 10)
            .unwrap();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].id, second_id);
        assert_eq!(events[0].alert_id, "alert-rep-2");
        assert_eq!(events[1].alert_id, "alert-rep-1");
        assert_eq!(events[1].kind, AlertKind::SynFlood);
        assert_eq!(events[1].severity, AlertSeverity::Critical);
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
        let entry = rep_entry("198.51.100.11", 5, 1);
        let event = rep_event("198.51.100.11", "alert-cap");
        const CAP: i64 = 5;
        let mut last = 0;
        for idx in 0..(CAP + 3) {
            last = storage
                .record_ip_reputation_update(
                    &entry,
                    &event,
                    (&format!("cap-{idx}"), 1, idx as u64 + 1),
                    None,
                    CAP,
                    10_000,
                )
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
    fn ip_reputation_dedup_is_capped_and_roundtrips() {
        let storage = Storage::open_in_memory().unwrap();
        let entry = rep_entry("198.51.100.12", 5, 1);
        let event = rep_event("198.51.100.12", "alert-dedup");
        for idx in 1..=3u64 {
            storage
                .record_ip_reputation_update(
                    &entry,
                    &event,
                    (&format!("dedup-{idx}"), idx + 1, idx),
                    None,
                    10_000,
                    2,
                )
                .unwrap();
        }
        let dedup = storage.load_ip_reputation_dedup().unwrap();
        assert_eq!(
            dedup,
            vec![("dedup-2".to_string(), 3, 2), ("dedup-3".to_string(), 4, 3)]
        );
    }

    #[test]
    fn ip_reputation_eviction_is_applied_in_the_same_transaction() {
        let storage = Storage::open_in_memory().unwrap();
        storage
            .upsert_ip_reputation_with_eviction(&rep_entry("198.51.100.20", 5, 1), None)
            .unwrap();
        storage
            .record_ip_reputation_update(
                &rep_entry("198.51.100.21", 5, 1),
                &rep_event("198.51.100.21", "alert-ev"),
                ("alert-ev", 1, 1),
                Some("198.51.100.20"),
                10_000,
                10_000,
            )
            .unwrap();
        let ips: Vec<String> = storage
            .load_ip_reputations()
            .unwrap()
            .into_iter()
            .map(|e| e.ip)
            .collect();
        assert_eq!(ips, vec!["198.51.100.21".to_string()]);
    }

    #[test]
    fn ip_reputation_total_alerts_saturates_instead_of_wrapping() {
        let storage = Storage::open_in_memory().unwrap();
        let entry = rep_entry("198.51.100.30", 5, u64::MAX);
        storage
            .upsert_ip_reputation_with_eviction(&entry, None)
            .unwrap();
        let loaded = storage.load_ip_reputations().unwrap();
        assert_eq!(loaded[0].total_alerts, i64::MAX as u64);
    }

    #[test]
    fn ip_reputation_event_limits_are_safe() {
        let storage = Storage::open_in_memory().unwrap();
        let entry = rep_entry("198.51.100.31", 5, 1);
        storage
            .record_ip_reputation_update(
                &entry,
                &rep_event("198.51.100.31", "alert-limit"),
                ("alert-limit", 1, 1),
                None,
                10_000,
                10_000,
            )
            .unwrap();
        assert_eq!(
            storage
                .list_ip_reputation_events("198.51.100.31", usize::MAX)
                .unwrap()
                .len(),
            1
        );
        assert!(storage
            .list_ip_reputation_events("198.51.100.31", 0)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn ip_reputation_skips_corrupt_rows_and_keeps_valid_ones() {
        let storage = Storage::open_in_memory().unwrap();
        let valid = rep_entry("198.51.100.93", 5, 1);
        storage
            .upsert_ip_reputation_with_eviction(&valid, None)
            .unwrap();
        let ts = "2026-01-01T00:00:00+00:00";
        storage
            .execute_sql_for_test(&format!(
                "INSERT INTO ip_reputation (ip, score, tier, total_alerts, distinct_devices_json, recent_kinds_json, first_seen, last_seen, allowlisted, notes)
                 VALUES ('198.51.100.90', 5, 'bogus', 1, '[]', '[]', '{ts}', '{ts}', 0, NULL);
                 INSERT INTO ip_reputation (ip, score, tier, total_alerts, distinct_devices_json, recent_kinds_json, first_seen, last_seen, allowlisted, notes)
                 VALUES ('198.51.100.91', 5, 'observed', 1, '{{not json', '[]', '{ts}', '{ts}', 0, NULL);"
            ))
            .unwrap();
        let loaded = storage.load_ip_reputations().unwrap();
        assert_eq!(loaded, vec![valid]);

        storage
            .record_ip_reputation_update(
                &rep_entry("198.51.100.93", 5, 1),
                &rep_event("198.51.100.93", "alert-ok"),
                ("alert-ok", 2, 1),
                None,
                10_000,
                10_000,
            )
            .unwrap();
        storage
            .execute_sql_for_test(&format!(
                "INSERT INTO ip_reputation_events (ip, device_id, alert_id, kind, severity, score_delta, timestamp)
                 VALUES ('198.51.100.93', 'dev-9', 'alert-bad', '\"not_a_kind\"', '\"low\"', 5, '{ts}');
                 INSERT INTO ip_reputation_dedup (alert_id, event_count, touched) VALUES ('alert-neg', -1, 1);"
            ))
            .unwrap();
        let events = storage
            .list_ip_reputation_events("198.51.100.93", 10)
            .unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].alert_id, "alert-ok");
        let dedup = storage.load_ip_reputation_dedup().unwrap();
        assert_eq!(dedup, vec![("alert-ok".to_string(), 2, 1)]);
    }

    #[test]
    fn dedup_pruning_keeps_exact_count_on_tied_touched() {
        let storage = Storage::open_in_memory().unwrap();
        let entry = rep_entry("198.51.100.40", 5, 1);
        let event = rep_event("198.51.100.40", "alert-tie");
        for alert_id in ["dedup-a", "dedup-b", "dedup-c"] {
            storage
                .record_ip_reputation_update(&entry, &event, (alert_id, 1, 5), None, 10_000, 1)
                .unwrap();
        }
        let dedup = storage.load_ip_reputation_dedup().unwrap();
        assert_eq!(dedup, vec![("dedup-c".to_string(), 1, 5)]);
    }

    #[test]
    fn ip_reputation_rejects_tier_inconsistent_with_score() {
        let storage = Storage::open_in_memory().unwrap();
        let mut valid = rep_entry("198.51.100.41", 0, 0);
        valid.tier = IpReputationTier::Clean;
        storage
            .upsert_ip_reputation_with_eviction(&valid, None)
            .unwrap();
        let ts = "2026-01-01T00:00:00+00:00";
        storage
            .execute_sql_for_test(&format!(
                "INSERT INTO ip_reputation (ip, score, tier, total_alerts, distinct_devices_json, recent_kinds_json, first_seen, last_seen, allowlisted, notes)
                 VALUES ('198.51.100.42', 0, 'banned', 1, '[]', '[]', '{ts}', '{ts}', 0, NULL);"
            ))
            .unwrap();
        let loaded = storage.load_ip_reputations().unwrap();
        assert_eq!(loaded, vec![valid]);
    }

    #[test]
    fn event_listing_skips_corrupt_newest_and_still_returns_limit() {
        let storage = Storage::open_in_memory().unwrap();
        let entry = rep_entry("198.51.100.43", 5, 1);
        for (idx, alert_id) in ["old-1", "old-2"].into_iter().enumerate() {
            storage
                .record_ip_reputation_update(
                    &entry,
                    &rep_event("198.51.100.43", alert_id),
                    (alert_id, 1, idx as u64 + 1),
                    None,
                    10_000,
                    10_000,
                )
                .unwrap();
        }
        let ts = "2026-01-01T00:00:00+00:00";
        storage
            .execute_sql_for_test(&format!(
                "INSERT INTO ip_reputation_events (ip, device_id, alert_id, kind, severity, score_delta, timestamp)
                 VALUES ('198.51.100.43', 'dev-9', 'newest-bad', '\"not_a_kind\"', '\"low\"', 5, '{ts}');"
            ))
            .unwrap();
        let events = storage
            .list_ip_reputation_events("198.51.100.43", 2)
            .unwrap();
        let ids: Vec<&str> = events.iter().map(|e| e.alert_id.as_str()).collect();
        assert_eq!(ids, vec!["old-2", "old-1"]);
        assert!(storage
            .list_ip_reputation_events("198.51.100.43", 0)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn eviction_removes_entry_and_its_events() {
        let storage = Storage::open_in_memory().unwrap();
        let old = rep_entry("198.51.100.50", 5, 1);
        storage
            .record_ip_reputation_update(
                &old,
                &rep_event("198.51.100.50", "evict-1"),
                ("evict-1", 1, 1),
                None,
                10_000,
                10_000,
            )
            .unwrap();
        storage
            .record_ip_reputation_update(
                &rep_entry("198.51.100.51", 5, 1),
                &rep_event("198.51.100.51", "evict-2"),
                ("evict-2", 1, 2),
                Some("198.51.100.50"),
                10_000,
                10_000,
            )
            .unwrap();
        assert!(storage
            .list_ip_reputation_events("198.51.100.50", 10)
            .unwrap()
            .is_empty());
        assert!(storage
            .load_ip_reputations()
            .unwrap()
            .iter()
            .all(|e| e.ip != "198.51.100.50"));

        // Caminho de allowlist também limpa eventos do IP despejado.
        storage
            .record_ip_reputation_update(
                &old,
                &rep_event("198.51.100.50", "evict-3"),
                ("evict-3", 1, 3),
                None,
                10_000,
                10_000,
            )
            .unwrap();
        storage
            .upsert_ip_reputation_with_eviction(
                &rep_entry("198.51.100.52", 0, 0),
                Some("198.51.100.50"),
            )
            .unwrap();
        assert!(storage
            .list_ip_reputation_events("198.51.100.50", 10)
            .unwrap()
            .is_empty());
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

    fn sample_ban(ip: &str) -> NetworkBan {
        let now = DateTime::parse_from_rfc3339("2026-01-01T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        NetworkBan {
            ip: ip.into(),
            scope: BanScope::LanSubnet("192.168.1.0/24".into()),
            source: BanSource::Auto,
            reason: "port scan".into(),
            offense_count: 2,
            created_at: now,
            updated_at: now,
            expires_at: Some(now + chrono::Duration::seconds(1_800)),
            active: true,
            version: 7,
            origin_device_id: Some("dev-1".into()),
        }
    }

    #[test]
    fn network_bans_roundtrip_update_and_skip_corrupt() {
        let storage = Storage::open_in_memory().unwrap();
        let ban = sample_ban("198.51.100.70");
        storage.upsert_network_ban(&ban).unwrap();
        assert_eq!(storage.load_network_bans().unwrap(), vec![ban.clone()]);

        let mut updated = ban.clone();
        updated.active = false;
        updated.version = 8;
        updated.updated_at = updated.created_at + chrono::Duration::seconds(10);
        updated.expires_at = Some(updated.updated_at);
        storage.upsert_network_ban(&updated).unwrap();
        let loaded = storage.load_network_bans().unwrap();
        assert_eq!(loaded, vec![updated]);

        // IP não canônico, escopo inválido, source inválido, active inválido,
        // version negativa e timestamp inválido são ignorados.
        let ts = "2026-01-01T00:00:00+00:00";
        storage
            .execute_sql_for_test(&format!(
                "INSERT INTO network_bans VALUES ('198.51.100.71', 'bogus', 'auto', 'r', 1, '{ts}', '{ts}', NULL, 1, 9, NULL);
                 INSERT INTO network_bans VALUES ('198.51.100.72', 'all_nodes', 'bogus', 'r', 1, '{ts}', '{ts}', NULL, 1, 10, NULL);
                 INSERT INTO network_bans VALUES ('198.51.100.73', 'all_nodes', 'auto', 'r', 1, '{ts}', '{ts}', NULL, 2, 11, NULL);
                 INSERT INTO network_bans VALUES ('198.51.100.74', 'all_nodes', 'auto', 'r', 1, '{ts}', '{ts}', NULL, 1, -1, NULL);
                 INSERT INTO network_bans VALUES ('198.51.100.75', 'all_nodes', 'auto', 'r', 1, 'not-a-ts', '{ts}', NULL, 1, 12, NULL);
                 INSERT INTO network_bans VALUES ('127.0.0.1', 'all_nodes', 'auto', 'r', 1, '{ts}', '{ts}', NULL, 1, 13, NULL);
                 INSERT INTO network_bans VALUES ('198.51.100.76', 'lan:192.168.1.0/24', 'manual', 'ok', 1, '{ts}', '{ts}', NULL, 1, 14, NULL);
                 INSERT INTO network_bans VALUES ('198.51.100.77', 'invalid', 'manual', 'bad', 1, '{ts}', '{ts}', NULL, 1, 99, NULL);
                 INSERT INTO network_bans VALUES ('198.51.100.78', 'all_nodes', 'manual', 'bad-ver', 1, '{ts}', '{ts}', NULL, 1, 'not-int', NULL);"
            ))
            .unwrap();
        let loaded = storage.load_network_bans().unwrap();
        assert_eq!(loaded.len(), 2);
        assert_eq!(loaded[0].version, 14);
        assert_eq!(loaded[0].ip, "198.51.100.76");
        assert_eq!(loaded[1].ip, "198.51.100.70");
        let (_, max_version) = storage.load_network_bans_with_max_version().unwrap();
        assert_eq!(max_version, 99);
    }

    #[test]
    fn network_ban_eviction_deletes_ban_without_touching_reputation() {
        let storage = Storage::open_in_memory().unwrap();
        let now = DateTime::parse_from_rfc3339("2026-01-01T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let rep = IpReputationEntry {
            ip: "198.51.100.80".into(),
            score: 40,
            tier: IpReputationTier::Suspicious,
            total_alerts: 1,
            distinct_devices: vec!["dev-1".into()],
            recent_kinds: vec![AlertKind::PortScan],
            first_seen: now,
            last_seen: now,
            allowlisted: false,
            notes: None,
        };
        storage
            .upsert_ip_reputation_and_optional_ban(&rep, None, None)
            .unwrap();
        storage
            .upsert_network_ban(&sample_ban("198.51.100.80"))
            .unwrap();

        storage
            .upsert_network_ban_with_eviction(&sample_ban("198.51.100.81"), Some("198.51.100.80"))
            .unwrap();

        let bans = storage.load_network_bans().unwrap();
        assert_eq!(bans.len(), 1);
        assert_eq!(bans[0].ip, "198.51.100.81");
        let reps = storage.load_ip_reputations().unwrap();
        assert_eq!(reps.len(), 1);
        assert_eq!(reps[0].ip, "198.51.100.80");
    }
}
