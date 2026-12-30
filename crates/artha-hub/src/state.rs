use crate::cloudflare::CloudflarePolicy;
use crate::enrichment::RdnsCache;
use crate::lan_map::{CrossNodeArpConflict, LanMapStore};
use crate::notifier::DesktopNotifier;
use crate::reputation::ReputationStore;
use crate::storage::Storage;
use artha_common::detector::DeviceEngine;
use artha_common::ThreatIntelDb;
use artha_common::{
    ActiveConnection, AlertKind, AlertSeverity, DashboardEvent, DeviceInfo, FlowDirection,
    HubStats, IpReputationEntry, IpReputationEvent, IpReputationTier, IpScope, LanSubnetMap,
    PeerHint, ProcessCategory, SecurityAlert, TelemetryBatch,
};
use chrono::Utc;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use tokio::sync::broadcast;
use tracing::warn;

const MAX_IN_MEMORY_ALERTS: usize = 500;

pub struct AppState {
    pub storage: Arc<Storage>,
    pub rdns: RdnsCache,
    pub tx: broadcast::Sender<DashboardEvent>,
    pub auth_token: Option<String>,
    pub static_dir: String,
    pub threat_intel: Arc<ThreatIntelDb>,
    pub notifier: DesktopNotifier,
    pub cloudflare: CloudflarePolicy,
    lan: Mutex<LanMapStore>,
    devices: RwLock<HashMap<String, DeviceInfo>>,
    engines: RwLock<HashMap<String, DeviceEngine>>,
    alerts: RwLock<HashMap<String, SecurityAlert>>,
    reputation: Mutex<ReputationStore>,
    active_sessions: RwLock<HashMap<String, u64>>,
    next_session_id: AtomicU64,
}

impl AppState {
    #[cfg(test)]
    pub fn new(
        storage: Storage,
        auth_token: Option<String>,
        static_dir: String,
        enable_rdns: bool,
        threat_intel: Arc<ThreatIntelDb>,
        enable_notify: bool,
    ) -> Arc<Self> {
        Self::new_with_cloudflare(
            storage,
            auth_token,
            static_dir,
            enable_rdns,
            threat_intel,
            enable_notify,
            CloudflarePolicy::default(),
        )
    }

    pub fn new_with_cloudflare(
        storage: Storage,
        auth_token: Option<String>,
        static_dir: String,
        enable_rdns: bool,
        threat_intel: Arc<ThreatIntelDb>,
        enable_notify: bool,
        cloudflare: CloudflarePolicy,
    ) -> Arc<Self> {
        let (tx, _) = broadcast::channel(512);
        let loaded_devices = storage.load_devices().unwrap_or_default();
        let loaded_alerts = storage
            .load_alerts(MAX_IN_MEMORY_ALERTS)
            .unwrap_or_default();

        let mut devices_map = HashMap::new();
        let mut lan = LanMapStore::default();
        for d in loaded_devices {
            lan.register(d.clone());
            devices_map.insert(d.id.clone(), d);
        }
        lan.refresh(Utc::now());
        let mut alerts_map = HashMap::new();
        for a in loaded_alerts {
            alerts_map.insert(a.id.clone(), a);
        }
        let reputation =
            ReputationStore::from_entries(storage.load_ip_reputations().unwrap_or_default());

        Arc::new(Self {
            storage: Arc::new(storage),
            rdns: RdnsCache::new(enable_rdns),
            tx,
            auth_token,
            static_dir,
            threat_intel,
            notifier: DesktopNotifier::new(enable_notify),
            cloudflare,
            lan: Mutex::new(lan),
            devices: RwLock::new(devices_map),
            engines: RwLock::new(HashMap::new()),
            alerts: RwLock::new(alerts_map),
            reputation: Mutex::new(reputation),
            active_sessions: RwLock::new(HashMap::new()),
            next_session_id: AtomicU64::new(0),
        })
    }

    pub fn verify_token(&self, provided: Option<&str>) -> bool {
        match &self.auth_token {
            None => true,
            Some(expected) => match provided {
                Some(p) => {
                    let a = expected.as_bytes();
                    let b = p.as_bytes();
                    let mut diff = a.len() ^ b.len();
                    let max_len = a.len().max(b.len());
                    for i in 0..max_len {
                        let x = a.get(i).copied().unwrap_or(0);
                        let y = b.get(i).copied().unwrap_or(0);
                        diff |= (x ^ y) as usize;
                    }
                    diff == 0
                }
                None => false,
            },
        }
    }

    pub fn register_device(&self, mut device: DeviceInfo) -> u64 {
        let session_id = self.next_session_id.fetch_add(1, Ordering::SeqCst) + 1;
        let now = Utc::now();
        device.online = true;
        device.last_seen = now;
        {
            let mut sessions = self
                .active_sessions
                .write()
                .unwrap_or_else(|e| e.into_inner());
            sessions.insert(device.id.clone(), session_id);
        }
        if let Err(e) = self.storage.upsert_device(&device) {
            warn!("Falha ao persistir dispositivo {}: {e}", device.id);
        }
        {
            let mut devs = self.devices.write().unwrap_or_else(|e| e.into_inner());
            devs.insert(device.id.clone(), device.clone());
        }
        {
            let mut engines = self.engines.write().unwrap_or_else(|e| e.into_inner());
            engines.entry(device.id.clone()).or_insert_with(|| {
                DeviceEngine::new_with_intel(device.id.clone(), Arc::clone(&self.threat_intel))
            });
        }
        let _ = self.tx.send(DashboardEvent::DeviceUpdate(device.clone()));
        {
            let mut lan = self.lan.lock().unwrap_or_else(|e| e.into_inner());
            lan.register(device);
            self.refresh_lan(&mut lan, now);
        }
        self.broadcast_stats();
        session_id
    }

    pub fn mark_device_offline(&self, device_id: &str, session_id: u64) {
        {
            let mut sessions = self
                .active_sessions
                .write()
                .unwrap_or_else(|e| e.into_inner());
            if sessions.get(device_id) != Some(&session_id) {
                return;
            }
            sessions.remove(device_id);
        }
        let updated = {
            let mut devs = self.devices.write().unwrap_or_else(|e| e.into_inner());
            devs.get_mut(device_id).map(|d| {
                d.online = false;
                d.last_seen = Utc::now();
                d.clone()
            })
        };
        if let Some(dev) = updated {
            let _ = self.tx.send(DashboardEvent::DeviceUpdate(dev));
        }
        self.broadcast_stats();
    }

    pub fn process_telemetry(self: &Arc<Self>, batch: TelemetryBatch) {
        let now = Utc::now();
        let device_id = batch.device_id.clone();
        {
            let mut lan = self.lan.lock().unwrap_or_else(|e| e.into_inner());
            lan.observe(&device_id, &batch.arp_table, now);
            self.refresh_lan(&mut lan, now);
        }

        let device_name = {
            let mut devs = self.devices.write().unwrap_or_else(|e| e.into_inner());
            if let Some(d) = devs.get_mut(&device_id) {
                d.last_seen = now;
                d.online = true;
                d.hostname.clone()
            } else {
                device_id.clone()
            }
        };

        let output = {
            let mut engines = self.engines.write().unwrap_or_else(|e| e.into_inner());
            let engine = engines.entry(device_id.clone()).or_insert_with(|| {
                DeviceEngine::new_with_intel(device_id.clone(), Arc::clone(&self.threat_intel))
            });
            engine.process_batch(batch, &device_name, now)
        };

        // Persist opened/closed connection history.
        if let Err(e) = self
            .storage
            .record_connection_events(&output.opened, &output.closed)
        {
            warn!("Falha ao salvar histórico de conexões: {e}");
        }

        // Schedule asynchronous PTR lookups for public remote IPs seen without rDNS.
        let mut ips_to_resolve = HashSet::new();
        for conn in &output.connections {
            if conn.ip_scope == IpScope::Public && conn.remote_rdns.is_none() {
                if let Some(cached) = self.rdns.get_cached(&conn.remote_ip) {
                    self.apply_rdns_update(&conn.remote_ip, cached);
                } else {
                    ips_to_resolve.insert(conn.remote_ip.clone());
                }
            }
        }
        for alert in &output.upserted_alerts {
            if let Some(ip) = &alert.source_ip {
                if alert.source_rdns.is_none() {
                    if let Some(cached) = self.rdns.get_cached(ip) {
                        self.apply_rdns_update(ip, cached);
                    } else {
                        ips_to_resolve.insert(ip.clone());
                    }
                }
            }
        }

        for ip in ips_to_resolve {
            let state_clone = Arc::clone(self);
            self.rdns.schedule_lookup(ip, move |resolved_ip, host| {
                state_clone.apply_rdns_update(&resolved_ip, host);
            });
        }

        for alert in output.upserted_alerts {
            self.upsert_alert(alert);
        }

        let _ = self.tx.send(DashboardEvent::ConnectionsUpdate {
            device_id,
            connections: output.connections,
            opened: output.opened,
            closed: output.closed,
        });
        self.broadcast_stats();
    }

    pub fn lan_map(&self) -> Vec<LanSubnetMap> {
        self.lan
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .maps()
            .to_vec()
    }

    pub fn expire_lan_observations(&self) {
        let mut lan = self.lan.lock().unwrap_or_else(|e| e.into_inner());
        self.refresh_lan(&mut lan, Utc::now());
    }

    fn refresh_lan(&self, lan: &mut LanMapStore, now: chrono::DateTime<Utc>) {
        let (changed, conflicts) = lan.refresh(now);
        for CrossNodeArpConflict {
            subnet,
            ip,
            observations,
        } in conflicts
        {
            let device_id = observations[0].0.clone();
            let device_name = self
                .devices
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .get(&device_id)
                .map_or_else(|| device_id.clone(), |device| device.hostname.clone());
            self.upsert_alert(SecurityAlert {
                id: uuid::Uuid::new_v4().to_string(),
                device_id,
                device_name,
                kind: AlertKind::ArpSpoofing,
                severity: AlertSeverity::Critical,
                title: "Conflito ARP entre nós Artha".into(),
                description: format!("Nós da sub-rede {subnet} observaram MACs diferentes para {ip} em até 120 segundos."),
                source_ip: Some(ip),
                source_rdns: None,
                process_name: None,
                evidence: serde_json::json!({ "subnet": subnet, "observations": observations }),
                event_count: 1,
                first_seen: now,
                last_seen: now,
                acknowledged: false,
            });
        }
        if changed {
            let _ = self
                .tx
                .send(DashboardEvent::LanMapUpdate(lan.maps().to_vec()));
        }
    }

    fn upsert_alert(&self, alert: SecurityAlert) {
        if !alert.acknowledged {
            self.notifier.notify(&alert);
        }
        if let Err(e) = self.storage.upsert_alert(&alert) {
            warn!("Falha ao persistir alerta {}: {e}", alert.id);
        }
        if alert.source_ip.is_some() {
            self.record_reputation(&alert);
        }
        {
            let mut alerts = self.alerts.write().unwrap_or_else(|e| e.into_inner());
            alerts.insert(alert.id.clone(), alert.clone());
            if alerts.len() > MAX_IN_MEMORY_ALERTS {
                let oldest = alerts
                    .values()
                    .min_by_key(|a| (!a.acknowledged, a.last_seen))
                    .map(|a| a.id.clone());
                if let Some(id) = oldest {
                    alerts.remove(&id);
                }
            }
        }
        let _ = self.tx.send(DashboardEvent::AlertUpsert(alert));
    }

    /// Atualiza a reputação do IP de origem do alerta e persiste a mudança. A trava do
    /// motor fica ativa durante a escrita para que um alerta concorrente não grave um
    /// snapshot antigo por cima de uma mudança de allowlist.
    fn record_reputation(&self, alert: &SecurityAlert) {
        let mut store = self.reputation.lock().unwrap_or_else(|e| e.into_inner());
        let Some((entry, event)) = store.record_alert(alert) else {
            return;
        };
        if let Err(e) = self.storage.upsert_ip_reputation(&entry) {
            warn!("Falha ao persistir reputação de {}: {e}", entry.ip);
        }
        if let Err(e) = self.storage.append_ip_reputation_event(&event) {
            warn!("Falha ao salvar evento de reputação de {}: {e}", entry.ip);
        }
    }

    pub fn reputation_list(
        &self,
        tier: Option<IpReputationTier>,
        limit: Option<usize>,
    ) -> Vec<IpReputationEntry> {
        self.reputation
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .list(tier, limit)
    }

    pub fn reputation_detail(
        &self,
        ip: &str,
        limit: usize,
    ) -> Option<(IpReputationEntry, Vec<IpReputationEvent>)> {
        let entry = self
            .reputation
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(ip)?;
        let events = self
            .storage
            .list_ip_reputation_events(&entry.ip, limit)
            .unwrap_or_default();
        Some((entry, events))
    }

    /// Altera a allowlist de um IP e persiste o resultado. Erros de validação e de
    /// persistência voltam como `Err`.
    pub fn set_ip_allowlist(
        &self,
        ip: &str,
        allowlisted: bool,
        notes: Option<String>,
    ) -> Result<IpReputationEntry, String> {
        let mut store = self.reputation.lock().unwrap_or_else(|e| e.into_inner());
        let entry = store.set_allowlist(ip, allowlisted, notes, Utc::now())?;
        self.storage
            .upsert_ip_reputation(&entry)
            .map_err(|e| format!("falha ao persistir reputação: {e}"))?;
        Ok(entry)
    }

    fn apply_rdns_update(&self, ip: &str, rdns: String) {
        let mut updates = Vec::new();
        let mut alert_updates = Vec::new();
        {
            let mut engines = self.engines.write().unwrap_or_else(|e| e.into_inner());
            for (dev_id, engine) in engines.iter_mut() {
                let (changed_conns, changed_alerts) = engine.update_rdns(ip, rdns.clone());
                if !changed_conns.is_empty() {
                    updates.push((dev_id.clone(), engine.current_connections()));
                }
                alert_updates.extend(changed_alerts);
            }
        }
        for (device_id, connections) in updates {
            let _ = self.tx.send(DashboardEvent::ConnectionsUpdate {
                device_id,
                connections,
                opened: Vec::new(),
                closed: Vec::new(),
            });
        }
        for alert in alert_updates {
            let _ = self.storage.upsert_alert(&alert);
            {
                let mut map = self.alerts.write().unwrap_or_else(|e| e.into_inner());
                map.insert(alert.id.clone(), alert.clone());
            }
            let _ = self.tx.send(DashboardEvent::AlertUpsert(alert));
        }
    }

    pub fn acknowledge_alert(&self, alert_id: &str) -> Option<SecurityAlert> {
        let mut updated = None;
        {
            let mut alerts = self.alerts.write().unwrap_or_else(|e| e.into_inner());
            if let Some(a) = alerts.get_mut(alert_id) {
                a.acknowledged = true;
                updated = Some(a.clone());
            }
        }
        {
            let mut engines = self.engines.write().unwrap_or_else(|e| e.into_inner());
            for engine in engines.values_mut() {
                if let Some(a) = engine.acknowledge_alert(alert_id) {
                    if updated.is_none() {
                        updated = Some(a);
                    }
                }
            }
        }
        if let Some(alert) = updated {
            let _ = self.storage.acknowledge_alert(alert_id);
            let _ = self.tx.send(DashboardEvent::AlertUpsert(alert.clone()));
            self.broadcast_stats();
            return Some(alert);
        }
        if self.storage.acknowledge_alert(alert_id).unwrap_or(false) {
            self.broadcast_stats();
        }
        None
    }

    pub fn list_devices(&self) -> Vec<DeviceInfo> {
        let devs = self.devices.read().unwrap_or_else(|e| e.into_inner());
        let mut list: Vec<DeviceInfo> = devs.values().cloned().collect();
        list.sort_by(|a, b| {
            b.online
                .cmp(&a.online)
                .then_with(|| b.last_seen.cmp(&a.last_seen))
        });
        list
    }

    pub fn list_connections(&self, device_id: Option<&str>) -> Vec<ActiveConnection> {
        let engines = self.engines.read().unwrap_or_else(|e| e.into_inner());
        let mut out = Vec::new();
        for (id, engine) in engines.iter() {
            if let Some(filter) = device_id {
                if id != filter {
                    continue;
                }
            }
            out.extend(engine.current_connections());
        }
        out.sort_by_key(|a| std::cmp::Reverse(a.last_seen));
        out
    }

    pub fn list_alerts(&self, device_id: Option<&str>) -> Vec<SecurityAlert> {
        let alerts = self.alerts.read().unwrap_or_else(|e| e.into_inner());
        let mut list: Vec<SecurityAlert> = alerts
            .values()
            .filter(|a| device_id.map(|id| a.device_id == id).unwrap_or(true))
            .cloned()
            .collect();
        list.sort_by(|a, b| {
            a.acknowledged
                .cmp(&b.acknowledged)
                .then_with(|| b.severity.cmp(&a.severity))
                .then_with(|| b.last_seen.cmp(&a.last_seen))
        });
        list
    }

    pub fn compute_stats(&self) -> HubStats {
        let devices = self.list_devices();
        let connections = self.list_connections(None);
        let alerts = self.list_alerts(None);

        let devices_online = devices.iter().filter(|d| d.online).count();
        let external_connections = connections
            .iter()
            .filter(|c| c.ip_scope == IpScope::Public)
            .count();
        let game_connections = connections
            .iter()
            .filter(|c| c.category == ProcessCategory::Game)
            .count();
        let peer_candidates = connections
            .iter()
            .filter(|c| c.peer_hint == PeerHint::DirectPeerCandidate)
            .count();
        let listening_ports = connections
            .iter()
            .filter(|c| c.direction == FlowDirection::Listening)
            .count();
        let active_alerts = alerts.iter().filter(|a| !a.acknowledged).count();
        let critical_alerts = alerts
            .iter()
            .filter(|a| !a.acknowledged && a.severity == AlertSeverity::Critical)
            .count();
        let high_alerts = alerts
            .iter()
            .filter(|a| !a.acknowledged && a.severity == AlertSeverity::High)
            .count();

        HubStats {
            devices_online,
            total_devices: devices.len(),
            active_connections: connections.len(),
            external_connections,
            game_connections,
            peer_candidates,
            listening_ports,
            active_alerts,
            critical_alerts,
            high_alerts,
        }
    }

    pub fn snapshot(&self) -> DashboardEvent {
        DashboardEvent::Snapshot {
            devices: self.list_devices(),
            connections: self.list_connections(None),
            alerts: self.list_alerts(None),
            lan_map: self.lan_map(),
            stats: self.compute_stats(),
        }
    }

    fn broadcast_stats(&self) {
        let _ = self
            .tx
            .send(DashboardEvent::StatsUpdate(self.compute_stats()));
    }
}
