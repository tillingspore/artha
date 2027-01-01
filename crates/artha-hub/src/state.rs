use crate::bans::{BanError, BanStore};
use crate::cloudflare::CloudflarePolicy;
use crate::enrichment::RdnsCache;
use crate::lan_map::{CrossNodeArpConflict, LanMapStore};
use crate::notifier::DesktopNotifier;
use crate::reputation::{
    normalize_source_ip, AllowlistPreviewError, ReputationStore, MAX_REPUTATION_ENTRIES,
    MAX_TRACKED_ALERTS,
};
use crate::storage::{Storage, MAX_IP_REPUTATION_EVENTS};
use artha_common::config::NodeExposure;
use artha_common::detector::DeviceEngine;
use artha_common::ThreatIntelDb;
use artha_common::{
    ActiveConnection, AlertKind, AlertSeverity, BanScope, BanSource, BanSyncDelta, DashboardEvent,
    DeviceInfo, FlowDirection, HubStats, IpReputationEntry, IpReputationEvent, IpReputationTier,
    IpScope, LanSubnetMap, NetworkBan, PeerHint, ProcessCategory, SecurityAlert, TelemetryBatch,
};
use chrono::Utc;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock, Weak};
use tokio::sync::broadcast;
use tracing::{error, warn};

const MAX_IN_MEMORY_ALERTS: usize = 500;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SetAllowlistError {
    Invalid(String),
    CapacityFull(String),
    Storage(String),
}

fn reconcile_persisted_reputation(storage: &Storage, max_entries: usize) -> ReputationStore {
    let reputation_entries = storage.load_ip_reputations().unwrap_or_else(|e| {
        warn!("Falha ao carregar reputação de IPs: {e}");
        Vec::new()
    });
    let reputation_dedup = storage.load_ip_reputation_dedup().unwrap_or_else(|e| {
        warn!("Falha ao carregar deduplicação de reputação: {e}");
        Vec::new()
    });

    let (reputation, evicted_ips) = ReputationStore::from_persisted_with_max_and_evictions(
        reputation_entries,
        reputation_dedup,
        max_entries,
    );

    if !evicted_ips.is_empty() {
        if let Err(error) = storage.delete_evicted_ips(&evicted_ips) {
            warn!("Falha ao apagar IPs despejados da reputação persistida: {error}");
        }
    }
    reputation
}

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
    bans: Mutex<BanStore>,
    pub ban_tx: broadcast::Sender<NetworkBan>,
    /// Um lock por dispositivo: serializa `process_telemetry` do mesmo device para que a
    /// ordem de `event_count` entre lotes concorrentes não quebre a deduplicação.
    device_telemetry_locks: Mutex<HashMap<String, Weak<Mutex<()>>>>,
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
        let reputation = reconcile_persisted_reputation(&storage, MAX_REPUTATION_ENTRIES);
        let (persisted_bans, persisted_ban_version) =
            match storage.load_network_bans_with_max_version() {
                Ok(value) => value,
                Err(error) => {
                    error!("Falha ao carregar bans de rede: {error}");
                    (Vec::new(), 0)
                }
            };
        let (ban_store, evicted_bans) =
            BanStore::from_persisted_with_version(persisted_bans, persisted_ban_version);
        for ip in evicted_bans {
            if let Err(err) = storage.delete_network_ban(&ip) {
                warn!("Falha ao remover ban excedente {ip}: {err}");
            }
        }
        let (ban_tx, _) = broadcast::channel(256);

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
            bans: Mutex::new(ban_store),
            ban_tx,
            device_telemetry_locks: Mutex::new(HashMap::new()),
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

    /// Obtém o lock do dispositivo. O mapa guarda `Weak`, então a entrada some quando nenhum
    /// lote a está usando; entradas mortas são podadas ao criar uma nova.
    fn device_telemetry_lock(&self, device_id: &str) -> Arc<Mutex<()>> {
        let mut locks = self
            .device_telemetry_locks
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(live) = locks.get(device_id).and_then(Weak::upgrade) {
            return live;
        }
        locks.retain(|_, weak| weak.strong_count() > 0);
        let lock = Arc::new(Mutex::new(()));
        locks.insert(device_id.to_string(), Arc::downgrade(&lock));
        lock
    }

    pub fn process_telemetry(self: &Arc<Self>, batch: TelemetryBatch) {
        let device_id = batch.device_id.clone();
        let device_lock = self.device_telemetry_lock(&device_id);
        let _device_guard = device_lock.lock().unwrap_or_else(|e| e.into_inner());
        // O relógio é lido depois do lock: lotes que esperaram não usam timestamps antigos.
        let now = Utc::now();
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

    /// Atualiza a reputação do IP de origem do alerta. O cálculo é feito sem alterar o motor;
    /// a publicação em memória só acontece depois que o SQLite confirma a transação. O lock
    /// do motor fica ativo durante a escrita para que outra operação não grave um snapshot
    /// antigo por cima.
    fn record_reputation(&self, alert: &SecurityAlert) {
        // Hierarquia de locks: nunca segurar `devices` ao travar `reputation`/`bans`.
        let (origin_exposure, origin_subnets) = self
            .devices
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&alert.device_id)
            .map(|device| (device.exposure, device.subnets.clone()))
            .unwrap_or((NodeExposure::Auto, Vec::new()));
        let mut auto_ban_ip: Option<(String, IpReputationTier)> = None;
        {
            let mut store = self.reputation.lock().unwrap_or_else(|e| e.into_inner());
            let Some(update) = store.prepare_alert(alert) else {
                return;
            };
            let entry = update.entry.clone();
            let result = self.storage.record_ip_reputation_update(
                &update.entry,
                &update.event,
                (&update.alert_id, update.event_count, update.touched),
                update.evicted_ip.as_deref(),
                MAX_IP_REPUTATION_EVENTS,
                MAX_TRACKED_ALERTS as i64,
            );
            match result {
                Ok(_) => {
                    store.apply_update(update);
                    if !entry.allowlisted
                        && matches!(
                            entry.tier,
                            IpReputationTier::Hostile | IpReputationTier::Banned
                        )
                    {
                        auto_ban_ip = Some((entry.ip, entry.tier));
                    }
                }
                Err(e) => warn!("Falha ao persistir reputação de {}: {e}", entry.ip),
            }
        }
        if let Some((ip, tier)) = auto_ban_ip {
            let reason = format!("reputação {} atingida", tier.as_str());
            if let Err(error) = self.escalate_progressive_ban(
                &ip,
                Some(alert.device_id.clone()),
                origin_exposure,
                &origin_subnets,
                BanSource::Auto,
                None,
                reason,
            ) {
                warn!("Falha ao aplicar ban automático para {ip}: {error}");
            }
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

    /// Retorna `Ok(None)` para IP sem reputação registrada e `Err` quando a leitura dos
    /// eventos falha. Entrada e eventos são lidos sob o mesmo lock do motor.
    pub fn reputation_detail(
        &self,
        ip: &str,
        limit: usize,
    ) -> Result<Option<(IpReputationEntry, Vec<IpReputationEvent>)>, String> {
        let store = self.reputation.lock().unwrap_or_else(|e| e.into_inner());
        let Some(entry) = store.get(ip) else {
            return Ok(None);
        };
        let events = self
            .storage
            .list_ip_reputation_events(&entry.ip, limit)
            .map_err(|e| format!("falha ao ler eventos de reputação: {e}"))?;
        Ok(Some((entry, events)))
    }

    /// Altera a allowlist de um IP. A alteração é persistida antes de ser publicada em
    /// memória: se o SQLite falhar, o estado em memória permanece o mesmo.
    pub fn set_ip_allowlist(
        &self,
        ip: &str,
        allowlisted: bool,
        notes: Option<String>,
    ) -> Result<IpReputationEntry, SetAllowlistError> {
        let mut store = self.reputation.lock().unwrap_or_else(|e| e.into_inner());
        let (entry, evicted_ip) = store
            .preview_allowlist(ip, allowlisted, notes, Utc::now())
            .map_err(|error| match error {
                AllowlistPreviewError::InvalidIp(message) => SetAllowlistError::Invalid(message),
                AllowlistPreviewError::CapacityFull(message) => {
                    SetAllowlistError::CapacityFull(message)
                }
            })?;
        let now = Utc::now();
        // Hierarquia: reputation -> bans -> storage.conn.
        let mut bans_guard = None;
        let mut pending_ban_revoke: Option<NetworkBan> = None;
        if allowlisted {
            let bans = self.bans.lock().unwrap_or_else(|e| e.into_inner());
            if bans.get(&entry.ip).is_some_and(|ban| ban.active) {
                pending_ban_revoke = Some(bans.preview_unban(&entry.ip, now).map_err(|error| {
                    SetAllowlistError::Storage(format!("falha ao revogar ban: {error}"))
                })?);
            }
            bans_guard = Some(bans);
        }
        self.storage
            .upsert_ip_reputation_and_optional_ban(
                &entry,
                evicted_ip.as_deref(),
                pending_ban_revoke.as_ref(),
            )
            .map_err(|e| {
                SetAllowlistError::Storage(format!("falha ao persistir reputação/ban: {e}"))
            })?;
        let mut revoked_ban = None;
        if let (Some(ban), Some(bans)) = (pending_ban_revoke, bans_guard.as_mut()) {
            bans.commit_ban(ban.clone());
            revoked_ban = Some(ban);
        }
        store.commit_entry(entry.clone(), evicted_ip);
        drop(bans_guard);
        drop(store);
        if let Some(ban) = revoked_ban {
            self.publish_ban(ban);
        }
        Ok(entry)
    }

    pub fn list_bans(
        &self,
        active_only: bool,
        scope: Option<&BanScope>,
        limit: Option<usize>,
    ) -> Vec<NetworkBan> {
        self.bans.lock().unwrap_or_else(|e| e.into_inner()).list(
            active_only,
            scope,
            limit,
            Utc::now(),
        )
    }

    pub fn ban_sync_for_device(&self, device_id: &str, since_version: u64) -> BanSyncDelta {
        let (exposure, subnets) = self
            .devices
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(device_id)
            .map(|device| (device.exposure, device.subnets.clone()))
            .unwrap_or((NodeExposure::Auto, Vec::new()));
        self.ban_sync_query(since_version, exposure, &subnets)
    }

    pub fn ban_sync_query(
        &self,
        since_version: u64,
        exposure: NodeExposure,
        subnets: &[String],
    ) -> BanSyncDelta {
        self.bans
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .sync_since(since_version, exposure, subnets, Utc::now())
    }

    fn publish_ban(&self, ban: NetworkBan) {
        let _ = self.ban_tx.send(ban.clone());
        let _ = self.tx.send(DashboardEvent::BanUpsert(ban));
    }

    pub fn create_manual_ban(
        &self,
        ip: &str,
        scope: BanScope,
        duration_secs: Option<u64>,
        reason: &str,
    ) -> Result<NetworkBan, BanError> {
        let normalized = normalize_source_ip(ip)
            .ok_or_else(|| BanError::InvalidInput(format!("IP inválido ou não suportado: {ip}")))?;
        let reputation = self.reputation.lock().unwrap_or_else(|e| e.into_inner());
        if reputation
            .get(&normalized)
            .is_some_and(|entry| entry.allowlisted)
        {
            return Err(BanError::Allowlisted(format!(
                "IP em allowlist não pode ser banido: {normalized}"
            )));
        }
        let mut bans = self.bans.lock().unwrap_or_else(|e| e.into_inner());
        let (ban, evicted_ip) =
            bans.preview_manual_ban(&normalized, scope, duration_secs, reason, Utc::now())?;
        self.storage
            .upsert_network_ban_with_eviction(&ban, evicted_ip.as_deref())
            .map_err(|e| BanError::Storage(format!("falha ao persistir ban: {e}")))?;
        bans.commit_ban_with_eviction(ban.clone(), evicted_ip);
        drop(bans);
        drop(reputation);
        self.publish_ban(ban.clone());
        Ok(ban)
    }

    pub fn unban_ip(&self, ip: &str) -> Result<NetworkBan, BanError> {
        let mut bans = self.bans.lock().unwrap_or_else(|e| e.into_inner());
        let ban = bans.preview_unban(ip, Utc::now())?;
        self.storage
            .upsert_network_ban_with_eviction(&ban, None)
            .map_err(|e| BanError::Storage(format!("falha ao persistir revogação: {e}")))?;
        bans.commit_ban(ban.clone());
        drop(bans);
        self.publish_ban(ban.clone());
        Ok(ban)
    }

    pub fn report_local_block(
        &self,
        device_id: &str,
        ip: &str,
        duration_secs: u64,
        reason: &str,
        _timestamp: chrono::DateTime<Utc>,
    ) -> Result<Option<NetworkBan>, BanError> {
        let normalized = normalize_source_ip(ip)
            .ok_or_else(|| BanError::InvalidInput(format!("IP inválido ou não suportado: {ip}")))?;
        let (exposure, subnets) = self
            .devices
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(device_id)
            .map(|device| (device.exposure, device.subnets.clone()))
            .unwrap_or((NodeExposure::Auto, Vec::new()));
        self.apply_progressive_ban(
            &normalized,
            Some(device_id.to_string()),
            exposure,
            &subnets,
            BanSource::NodeLocal,
            Some(duration_secs),
            reason.to_string(),
            Utc::now(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_progressive_ban(
        &self,
        ip: &str,
        origin_device_id: Option<String>,
        exposure: NodeExposure,
        subnets: &[String],
        source: BanSource,
        min_duration_secs: Option<u64>,
        reason: String,
        now: chrono::DateTime<Utc>,
    ) -> Result<Option<NetworkBan>, BanError> {
        let reputation = self.reputation.lock().unwrap_or_else(|e| e.into_inner());
        if reputation.get(ip).is_some_and(|entry| entry.allowlisted) {
            return Ok(None);
        }
        let mut bans = self.bans.lock().unwrap_or_else(|e| e.into_inner());
        let preview = bans.preview_progressive_ban(
            ip,
            origin_device_id,
            exposure,
            subnets,
            source,
            min_duration_secs,
            reason,
            now,
        )?;
        let Some((ban, evicted_ip)) = preview else {
            return Ok(None);
        };
        self.storage
            .upsert_network_ban_with_eviction(&ban, evicted_ip.as_deref())
            .map_err(|e| BanError::Storage(format!("falha ao persistir ban: {e}")))?;
        bans.commit_ban_with_eviction(ban.clone(), evicted_ip);
        drop(bans);
        drop(reputation);
        self.publish_ban(ban.clone());
        Ok(Some(ban))
    }

    #[allow(clippy::too_many_arguments)]
    fn escalate_progressive_ban(
        &self,
        ip: &str,
        origin_device_id: Option<String>,
        exposure: NodeExposure,
        subnets: &[String],
        source: BanSource,
        min_duration_secs: Option<u64>,
        reason: String,
    ) -> Result<Option<NetworkBan>, BanError> {
        self.apply_progressive_ban(
            ip,
            origin_device_id,
            exposure,
            subnets,
            source,
            min_duration_secs,
            reason,
            Utc::now(),
        )
    }

    #[cfg(test)]
    pub fn set_reputation_store_for_test(&self, max_entries: usize) {
        let mut store = self.reputation.lock().unwrap_or_else(|e| e.into_inner());
        *store = ReputationStore::with_max_entries(max_entries);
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
            bans: self.list_bans(true, None, None),
            stats: self.compute_stats(),
        }
    }

    fn broadcast_stats(&self) {
        let _ = self
            .tx
            .send(DashboardEvent::StatsUpdate(self.compute_stats()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use artha_common::{DeviceCapabilities, PacketAlertSample};
    use serde_json::json;

    const RECREATE_EVENTS_SQL: &str = "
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
    ";

    fn new_state(storage: Storage) -> Arc<AppState> {
        AppState::new(
            storage,
            None,
            "/nonexistent/web/dist".into(),
            false,
            Arc::new(ThreatIntelDb::empty()),
            false,
        )
    }

    #[test]
    fn reconcile_persisted_reputation_evicts_and_deletes_unprotected_entries() {
        let storage = Storage::open_in_memory().unwrap();
        let now = Utc::now();
        let ips = [
            ("198.51.100.111", false),
            ("198.51.100.112", false),
            ("198.51.100.113", true),
            ("198.51.100.114", true),
        ];
        for (index, (ip, allowlisted)) in ips.iter().enumerate() {
            let entry = IpReputationEntry {
                ip: (*ip).into(),
                score: index as u32 + 1,
                tier: if *allowlisted {
                    IpReputationTier::Clean
                } else {
                    IpReputationTier::Observed
                },
                total_alerts: 1,
                distinct_devices: vec!["dev-reconcile".into()],
                recent_kinds: vec![AlertKind::PortScan],
                first_seen: now,
                last_seen: now,
                allowlisted: *allowlisted,
                notes: None,
            };
            storage
                .upsert_ip_reputation_with_eviction(&entry, None)
                .unwrap();
            storage
                .execute_sql_for_test(&format!(
                    "INSERT INTO ip_reputation_events (ip, device_id, alert_id, kind, severity, score_delta, timestamp)
                     VALUES ('{ip}', 'dev-reconcile', 'alert-{index}', '\"port_scan\"', '\"low\"', 1, '{}')",
                    now.to_rfc3339()
                ))
                .unwrap();
        }

        let reconciled = reconcile_persisted_reputation(&storage, 2);
        assert!(reconciled.get("198.51.100.111").is_none());
        assert!(reconciled.get("198.51.100.112").is_none());
        assert!(reconciled.get("198.51.100.113").is_some());
        assert!(reconciled.get("198.51.100.114").is_some());

        let stored = storage.load_ip_reputations().unwrap();
        assert_eq!(stored.len(), 2);
        assert!(stored.iter().all(|entry| entry.allowlisted));
        let reloaded = reconcile_persisted_reputation(&storage, 2);
        assert!(reloaded.get("198.51.100.111").is_none());
        assert!(reloaded.get("198.51.100.112").is_none());
        for ip in ["198.51.100.111", "198.51.100.112"] {
            let events = storage.list_ip_reputation_events(ip, 10).unwrap();
            assert!(events.is_empty());
        }
    }

    fn rep_alert(id: &str, ip: &str, severity: AlertSeverity, event_count: u64) -> SecurityAlert {
        let now = Utc::now();
        SecurityAlert {
            id: id.into(),
            device_id: "rep-dev".into(),
            device_name: "rep-dev".into(),
            kind: AlertKind::PortScan,
            severity,
            title: "t".into(),
            description: "d".into(),
            source_ip: Some(ip.into()),
            source_rdns: None,
            process_name: None,
            evidence: json!({}),
            event_count,
            first_seen: now,
            last_seen: now,
            acknowledged: false,
        }
    }

    fn detail_entry(state: &AppState, ip: &str) -> Option<IpReputationEntry> {
        state
            .reputation_detail(ip, 10)
            .unwrap()
            .map(|(entry, _)| entry)
    }

    fn temp_db_path(tag: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "artha-rep-{tag}-{}-{nanos}.sqlite",
            std::process::id()
        ))
    }

    fn remove_db_files(path: &std::path::Path) {
        let base = path.to_string_lossy().to_string();
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{base}{suffix}"));
        }
    }

    fn port_scan_batch(device_id: &str) -> TelemetryBatch {
        let mut samples = Vec::new();
        for port in 100..110u16 {
            samples.push(PacketAlertSample::SynProbe {
                src_ip: "203.0.113.9".into(),
                dst_port: port,
                count: 1,
            });
        }
        TelemetryBatch {
            device_id: device_id.into(),
            timestamp: Utc::now(),
            sockets: vec![],
            flow_deltas: vec![],
            packet_samples: samples,
            arp_table: vec![],
            auth_events: vec![],
            dns_observations: vec![],
            tls_observations: vec![],
        }
    }

    fn device(id: &str) -> DeviceInfo {
        let now = Utc::now();
        DeviceInfo {
            id: id.into(),
            hostname: format!("host-{id}"),
            os: "linux".into(),
            arch: "x86_64".into(),
            local_ips: vec!["192.168.1.10".into()],
            capabilities: DeviceCapabilities {
                proc_sockets: true,
                deep_packet: true,
                arp_monitor: true,
                auth_logs: false,
            },
            agent_version: "0.1.0".into(),
            connected_at: now,
            last_seen: now,
            online: true,
            ..DeviceInfo::default()
        }
    }

    #[test]
    fn failed_allowlist_persist_leaves_memory_unchanged() {
        let state = new_state(Storage::open_in_memory().unwrap());
        let ip = "198.51.100.50";
        state.upsert_alert(rep_alert("r1-a", ip, AlertSeverity::High, 1));
        let before = detail_entry(&state, ip).unwrap();
        assert!(!before.allowlisted);

        state
            .storage
            .execute_sql_for_test("DROP TABLE ip_reputation")
            .unwrap();
        assert!(state
            .set_ip_allowlist(ip, true, Some("nota".into()))
            .is_err());
        assert_eq!(detail_entry(&state, ip), Some(before));

        // IP novo também não entra em memória quando a persistência falha.
        assert!(state.set_ip_allowlist("198.51.100.51", true, None).is_err());
        assert!(detail_entry(&state, "198.51.100.51").is_none());
    }

    #[test]
    fn failed_alert_persist_is_retried_without_double_counting() {
        let state = new_state(Storage::open_in_memory().unwrap());
        let ip = "198.51.100.52";
        let alert = rep_alert("r2-a", ip, AlertSeverity::Low, 1);

        state
            .storage
            .execute_sql_for_test("DROP TABLE ip_reputation_events")
            .unwrap();
        state.upsert_alert(alert.clone());
        // A transação falhou por inteiro: nem linha no SQLite nem entrada em memória.
        assert!(state.storage.load_ip_reputations().unwrap().is_empty());
        assert!(state.reputation_list(None, None).is_empty());

        state
            .storage
            .execute_sql_for_test(RECREATE_EVENTS_SQL)
            .unwrap();
        state.upsert_alert(alert);
        let stored = state.storage.load_ip_reputations().unwrap();
        assert_eq!(stored.len(), 1);
        assert_eq!(stored[0].score, 5);
        assert_eq!(stored[0].total_alerts, 1);
        assert_eq!(
            state
                .storage
                .list_ip_reputation_events(ip, 10)
                .unwrap()
                .len(),
            1
        );
        assert_eq!(detail_entry(&state, ip).unwrap().score, 5);
    }

    #[test]
    fn dedup_survives_restart_and_increments_count_once() {
        let path = temp_db_path("r3");
        let ip = "198.51.100.53";

        let first = new_state(Storage::open(path.to_str().unwrap()).unwrap());
        first.upsert_alert(rep_alert("r3-a", ip, AlertSeverity::Low, 1));
        drop(first);

        let second = new_state(Storage::open(path.to_str().unwrap()).unwrap());
        // Reemissão do mesmo (alert.id, event_count) após reabrir não soma.
        second.upsert_alert(rep_alert("r3-a", ip, AlertSeverity::Low, 1));
        let entry = detail_entry(&second, ip).unwrap();
        assert_eq!((entry.score, entry.total_alerts), (5, 1));

        // Incremento soma apenas uma vez.
        second.upsert_alert(rep_alert("r3-a", ip, AlertSeverity::Low, 2));
        let entry = detail_entry(&second, ip).unwrap();
        assert_eq!((entry.score, entry.total_alerts), (10, 2));
        drop(second);
        remove_db_files(&path);
    }

    #[test]
    fn concurrent_telemetry_for_one_device_matches_sequential_result() {
        const BATCHES: usize = 2;
        let sequential = new_state(Storage::open_in_memory().unwrap());
        sequential.register_device(device("rep-seq"));
        for _ in 0..BATCHES {
            sequential.process_telemetry(port_scan_batch("rep-seq"));
        }
        let expected = detail_entry(&sequential, "203.0.113.9").unwrap();
        assert!(
            expected.score > 0 && expected.score < 1000,
            "score={} total={}",
            expected.score,
            expected.total_alerts
        );

        let concurrent = new_state(Storage::open_in_memory().unwrap());
        concurrent.register_device(device("rep-par"));
        std::thread::scope(|scope| {
            for _ in 0..BATCHES {
                let state = Arc::clone(&concurrent);
                scope.spawn(move || state.process_telemetry(port_scan_batch("rep-par")));
            }
        });
        let actual = detail_entry(&concurrent, "203.0.113.9").unwrap();
        assert_eq!(actual.score, expected.score);
        assert_eq!(actual.total_alerts, expected.total_alerts);
    }

    #[test]
    fn device_lock_map_does_not_accumulate_dead_entries() {
        let state = new_state(Storage::open_in_memory().unwrap());
        for idx in 0..20 {
            let device_id = format!("rep-disposable-{idx}");
            state.register_device(device(&device_id));
            state.process_telemetry(port_scan_batch(&device_id));
        }
        let len = state
            .device_telemetry_locks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len();
        assert!(len <= 1, "dead device locks kept: {len}");

        // Um lock vivo é mantido no mapa e some quando solto.
        let held = state.device_telemetry_lock("rep-held");
        assert_eq!(
            state
                .device_telemetry_locks
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .len(),
            1
        );
        drop(held);
    }

    fn device_with_exposure(id: &str, exposure: NodeExposure, subnets: Vec<String>) -> DeviceInfo {
        let mut info = device(id);
        info.exposure = exposure;
        info.subnets = subnets;
        info
    }

    #[test]
    fn ban_persist_failure_leaves_memory_unchanged() {
        let state = new_state(Storage::open_in_memory().unwrap());
        let ip = "198.51.100.140";
        state
            .storage
            .execute_sql_for_test("DROP TABLE network_bans")
            .unwrap();
        let result = state.create_manual_ban(ip, BanScope::PublicNodes, Some(300), "manual");
        assert!(matches!(result, Err(BanError::Storage(_))));
        assert!(state.list_bans(false, None, None).is_empty());
        assert!(state.storage.load_network_bans().is_err());
    }

    #[test]
    fn unban_persist_failure_leaves_ban_active() {
        let state = new_state(Storage::open_in_memory().unwrap());
        let ip = "198.51.100.141";
        state
            .create_manual_ban(ip, BanScope::AllNodes, Some(300), "manual")
            .unwrap();
        state
            .storage
            .execute_sql_for_test("DROP TABLE network_bans")
            .unwrap();
        let result = state.unban_ip(ip);
        assert!(matches!(result, Err(BanError::Storage(_))));
        let bans = state.list_bans(false, None, None);
        assert_eq!(bans.len(), 1);
        assert!(bans[0].active);
    }

    #[test]
    fn allowlist_blocks_manual_ban_and_revokes_active_ban() {
        let state = new_state(Storage::open_in_memory().unwrap());
        let ip = "198.51.100.142";
        state.set_ip_allowlist(ip, true, None).unwrap();
        let blocked = state.create_manual_ban(ip, BanScope::AllNodes, None, "x");
        assert!(matches!(blocked, Err(BanError::Allowlisted(_))));
        assert!(state.list_bans(false, None, None).is_empty());

        let other = "198.51.100.143";
        let ban = state
            .create_manual_ban(other, BanScope::PublicNodes, Some(600), "x")
            .unwrap();
        assert!(ban.active);
        state.set_ip_allowlist(other, true, None).unwrap();
        let bans = state.list_bans(false, None, None);
        let revoked = bans.iter().find(|b| b.ip == other).unwrap();
        assert!(!revoked.active);
        assert!(state.list_bans(true, None, None).is_empty());
        let persisted = state.storage.load_network_bans().unwrap();
        assert!(persisted.iter().any(|b| b.ip == other && !b.active));
    }

    #[test]
    fn local_block_report_escalates_progressively() {
        let state = new_state(Storage::open_in_memory().unwrap());
        state.register_device(device_with_exposure(
            "local-pc",
            NodeExposure::Public,
            vec![],
        ));
        let ip = "203.0.113.150";
        let now = Utc::now();
        let before = Utc::now();
        let first = state
            .report_local_block("local-pc", ip, 60, "scan", now)
            .unwrap()
            .unwrap();
        let after = Utc::now();
        assert_eq!(first.offense_count, 1);
        assert_eq!(first.source, BanSource::NodeLocal);
        assert_eq!(first.scope, BanScope::PublicNodes);
        let first_exp = first.expires_at.unwrap();
        assert!(
            first_exp >= before + chrono::Duration::seconds(300)
                && first_exp <= after + chrono::Duration::seconds(300)
        );
        assert!(state
            .report_local_block("local-pc", ip, 60, "scan", now)
            .unwrap()
            .is_none());
        state.unban_ip(ip).unwrap();
        let before2 = Utc::now();
        let second = state
            .report_local_block("local-pc", ip, 60, "scan", now)
            .unwrap()
            .unwrap();
        let after2 = Utc::now();
        assert_eq!(second.offense_count, 2);
        let second_exp = second.expires_at.unwrap();
        assert!(
            second_exp >= before2 + chrono::Duration::seconds(1_800)
                && second_exp <= after2 + chrono::Duration::seconds(1_800)
        );
        assert_eq!(state.storage.load_network_bans().unwrap().len(), 1);

        // IP em allowlist é ignorado.
        let allowed = "203.0.113.151";
        state.set_ip_allowlist(allowed, true, None).unwrap();
        let ignored = state
            .report_local_block("local-pc", allowed, 60, "scan", now)
            .unwrap();
        assert!(ignored.is_none());
    }

    #[test]
    fn hostile_and_banned_reputation_create_scoped_auto_bans() {
        let state = new_state(Storage::open_in_memory().unwrap());
        state.register_device(device_with_exposure(
            "rep-dev",
            NodeExposure::Public,
            vec!["192.168.1.0/24".into()],
        ));
        let ip = "203.0.113.160";
        state.upsert_alert(rep_alert("auto-a1", ip, AlertSeverity::Critical, 1));
        assert!(state.list_bans(false, None, None).is_empty());
        state.upsert_alert(rep_alert("auto-a2", ip, AlertSeverity::Critical, 1));
        let bans = state.list_bans(true, None, None);
        assert_eq!(bans.len(), 1);
        assert_eq!(bans[0].source, BanSource::Auto);
        assert_eq!(bans[0].scope, BanScope::PublicNodes);
        assert_eq!(bans[0].offense_count, 1);
        assert_eq!(bans[0].origin_device_id.as_deref(), Some("rep-dev"));
        state.upsert_alert(rep_alert("auto-a3", ip, AlertSeverity::Critical, 1));
        let bans = state.list_bans(true, None, None);
        assert_eq!(bans.len(), 1);
        assert_eq!(bans[0].offense_count, 1);
    }

    #[test]
    fn allowlist_rolls_back_reputation_when_ban_revocation_persist_fails() {
        let state = new_state(Storage::open_in_memory().unwrap());
        let ip = "203.0.113.170";
        state
            .create_manual_ban(ip, BanScope::PublicNodes, Some(300), "scan")
            .unwrap();
        state
            .storage
            .execute_sql_for_test("DROP TABLE network_bans")
            .unwrap();

        let err = state.set_ip_allowlist(ip, true, Some("should rollback".into()));
        assert!(matches!(err, Err(SetAllowlistError::Storage(_))));
        assert!(state.reputation_detail(ip, 10).unwrap().is_none());
        assert!(state.storage.load_ip_reputations().unwrap().is_empty());
        assert!(state.list_bans(true, None, None).iter().any(|b| b.ip == ip));
    }

    #[test]
    fn repeated_updates_of_same_alert_do_not_escalate_active_ban() {
        let state = new_state(Storage::open_in_memory().unwrap());
        state.register_device(device_with_exposure(
            "rep-dev",
            NodeExposure::Public,
            vec![],
        ));
        let ip = "203.0.113.165";
        state.upsert_alert(rep_alert("same-alert", ip, AlertSeverity::Critical, 1));
        assert!(state.list_bans(false, None, None).is_empty());
        for count in 2..=6 {
            state.upsert_alert(rep_alert("same-alert", ip, AlertSeverity::Critical, count));
        }
        let bans = state.list_bans(true, None, None);
        assert_eq!(bans.len(), 1);
        assert_eq!(bans[0].offense_count, 1);
        assert!(bans[0].expires_at.is_some());
    }
}
