//! Motor determinístico de reputação de IPs de origem.
//!
//! Regras principais:
//! - Alertas sem `source_ip`, com IP inválido, loopback ou não especificado são ignorados.
//! - Um alerta contribui para o score somente quando o `event_count` observado é maior que
//!   o último `event_count` já contabilizado para o mesmo `alert.id`. Reemissões e updates
//!   (ex.: rDNS) com o mesmo contador não somam de novo.
//! - Cada contribuição soma `base(severidade)`. Soma também `+20` quando o dispositivo que
//!   reportou ainda não está em `distinct_devices`, a lista não está vazia e ainda há vaga em
//!   `distinct_devices` (o bônus só é dado quando o dispositivo é de fato adicionado).
//! - `total_alerts` cresce pelo número de novas ocorrências (`event_count - último_contado`).
//! - `score` satura em [`MAX_SCORE`]. O `score_delta` registrado no evento é o valor nominal
//!   da contribuição, mesmo quando o teto já foi atingido.
//! - IPs em allowlist continuam acumulando score, mas o tier fica sempre `Clean`.
//! - Ao atingir `max_entries`, um IP novo substitui a entrada não allowlisted de menor
//!   `(score, last_seen, ip)`. Se todas forem allowlisted, o IP novo não é inserido.
//!
//! O motor separa cálculo e publicação: [`ReputationStore::prepare_alert`] e
//! [`ReputationStore::preview_allowlist`] não mudam estado; só `apply_update` e
//! `commit_entry` publicam, depois que o SQLite confirmou a transação.

use artha_common::classifier::normalize_ip_str;
use artha_common::{
    AlertKind, AlertSeverity, IpReputationEntry, IpReputationEvent, IpReputationTier, SecurityAlert,
};
use chrono::{DateTime, Utc};
use std::collections::HashMap;
use std::net::IpAddr;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AllowlistPreviewError {
    InvalidIp(String),
    CapacityFull(String),
}

impl AllowlistPreviewError {
    pub fn message(&self) -> &str {
        match self {
            Self::InvalidIp(message) | Self::CapacityFull(message) => message,
        }
    }
}

impl std::fmt::Display for AllowlistPreviewError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.message())
    }
}

/// Limite de alertas acompanhados pelo mapa de deduplicação.
pub const MAX_TRACKED_ALERTS: usize = 10_000;
/// Limite de IPs mantidos em memória e no SQLite.
pub const MAX_REPUTATION_ENTRIES: usize = 50_000;
/// Limite de dispositivos distintos guardados por IP.
pub const MAX_DISTINCT_DEVICES: usize = 128;
const MAX_RECENT_KINDS: usize = 10;
const MAX_SCORE: u32 = 1000;
const CROSS_DEVICE_BONUS: u32 = 20;

#[derive(Debug, Clone, Copy)]
struct TrackedAlert {
    /// Último `event_count` já contabilizado para o alerta.
    count: u64,
    /// Sequência da última atualização, usada para remover o menos recente.
    touched: u64,
}

#[derive(Debug)]
pub struct ReputationStore {
    entries: HashMap<String, IpReputationEntry>,
    tracked_alerts: HashMap<String, TrackedAlert>,
    sequence: u64,
    max_entries: usize,
}

impl Default for ReputationStore {
    fn default() -> Self {
        Self {
            entries: HashMap::new(),
            tracked_alerts: HashMap::new(),
            sequence: 0,
            max_entries: MAX_REPUTATION_ENTRIES,
        }
    }
}

/// Resultado calculado de um alerta, pronto para ser persistido e depois aplicado.
#[derive(Debug, Clone)]
pub struct ReputationUpdate {
    pub entry: IpReputationEntry,
    pub event: IpReputationEvent,
    pub alert_id: String,
    pub event_count: u64,
    pub touched: u64,
    pub evicted_ip: Option<String>,
}

fn severity_base(severity: AlertSeverity) -> u32 {
    match severity {
        AlertSeverity::Low => 5,
        AlertSeverity::Medium => 15,
        AlertSeverity::High => 30,
        AlertSeverity::Critical => 50,
    }
}

/// Mapeia score para tier. Allowlist sempre resulta em `Clean`.
pub fn tier_for(score: u32, allowlisted: bool) -> IpReputationTier {
    if allowlisted {
        return IpReputationTier::Clean;
    }
    match score {
        0 => IpReputationTier::Clean,
        1..=25 => IpReputationTier::Observed,
        26..=69 => IpReputationTier::Suspicious,
        70..=149 => IpReputationTier::Hostile,
        _ => IpReputationTier::Banned,
    }
}

/// Normaliza um IP de origem e descarta valores inválidos, loopback e não especificados.
/// Retorna `None` quando o IP não deve gerar nem receber reputação.
pub fn normalize_source_ip(raw: &str) -> Option<String> {
    let normalized = normalize_ip_str(raw.trim());
    let ip: IpAddr = normalized.parse().ok()?;
    if ip.is_loopback() || ip.is_unspecified() {
        return None;
    }
    Some(normalized)
}

fn normalize_source(raw: Option<&str>) -> Option<String> {
    normalize_source_ip(raw?)
}

fn push_recent_kind(kinds: &mut Vec<AlertKind>, kind: AlertKind) {
    kinds.retain(|existing| *existing != kind);
    kinds.insert(0, kind);
    kinds.truncate(MAX_RECENT_KINDS);
}

fn blank_entry(
    ip: String,
    first_seen: DateTime<Utc>,
    last_seen: DateTime<Utc>,
) -> IpReputationEntry {
    IpReputationEntry {
        ip,
        score: 0,
        tier: IpReputationTier::Clean,
        total_alerts: 0,
        distinct_devices: Vec::new(),
        recent_kinds: Vec::new(),
        first_seen,
        last_seen,
        allowlisted: false,
        notes: None,
    }
}

impl ReputationStore {
    /// Restaura o motor a partir do estado persistido: entradas e mapa de deduplicação
    /// `(alert_id, event_count, touched)`. A sequência continua a partir do maior `touched`.
    #[cfg(test)]
    pub fn from_persisted(entries: Vec<IpReputationEntry>, dedup: Vec<(String, u64, u64)>) -> Self {
        Self::from_persisted_with_max_and_evictions(entries, dedup, MAX_REPUTATION_ENTRIES).0
    }

    /// Restauração com limite de entradas customizado, usada nos testes de despejo.
    #[cfg(test)]
    pub fn from_persisted_with_max(
        entries: Vec<IpReputationEntry>,
        dedup: Vec<(String, u64, u64)>,
        max_entries: usize,
    ) -> Self {
        Self::from_persisted_with_max_and_evictions(entries, dedup, max_entries).0
    }

    pub fn from_persisted_with_max_and_evictions(
        entries: Vec<IpReputationEntry>,
        dedup: Vec<(String, u64, u64)>,
        max_entries: usize,
    ) -> (Self, Vec<String>) {
        Self::restore(entries, dedup, max_entries)
    }

    /// Monta o motor respeitando os limites: trunca vetores por entrada e, se houver mais
    /// entradas que `max_entries`, despeja as não allowlisted de menor score. Entradas
    /// allowlisted nunca são despejadas.
    fn restore(
        entries: Vec<IpReputationEntry>,
        dedup: Vec<(String, u64, u64)>,
        max_entries: usize,
    ) -> (Self, Vec<String>) {
        let mut store = Self {
            max_entries,
            ..Self::default()
        };
        let mut evicted_ips = Vec::new();
        for mut entry in entries {
            entry.distinct_devices.truncate(MAX_DISTINCT_DEVICES);
            entry.recent_kinds.truncate(MAX_RECENT_KINDS);
            store.entries.insert(entry.ip.clone(), entry);
        }
        while store.entries.len() > store.max_entries {
            match store.eviction_victim() {
                Some(ip) => {
                    store.entries.remove(&ip);
                    evicted_ips.push(ip);
                }
                None => break,
            }
        }
        for (alert_id, count, touched) in dedup {
            store.sequence = store.sequence.max(touched.min(i64::MAX as u64));
            store
                .tracked_alerts
                .insert(alert_id, TrackedAlert { count, touched });
        }
        store.trim_tracked_alerts();
        (store, evicted_ips)
    }

    /// Versão com limite de entradas customizado, usada nos testes de despejo.
    #[cfg(test)]
    pub fn with_max_entries(max_entries: usize) -> Self {
        Self {
            max_entries,
            ..Self::default()
        }
    }

    /// Calcula o efeito de um alerta sem alterar o motor. Retorna `None` quando o alerta
    /// não contribui (sem IP utilizável, sem incremento de `event_count` ou sem espaço
    /// para um IP novo sem despejar allowlist).
    pub fn prepare_alert(&self, alert: &SecurityAlert) -> Option<ReputationUpdate> {
        let ip = normalize_source(alert.source_ip.as_deref())?;
        let last_count = self.tracked_alerts.get(&alert.id).map_or(0, |t| t.count);
        if alert.event_count <= last_count {
            return None;
        }
        let new_occurrences = alert.event_count - last_count;
        let touched = self.sequence.saturating_add(1).min(i64::MAX as u64);

        let existing = self.entries.get(&ip);
        let evicted_ip = if existing.is_none() && self.entries.len() >= self.max_entries {
            Some(self.eviction_victim()?)
        } else {
            None
        };
        let mut entry = existing
            .cloned()
            .unwrap_or_else(|| blank_entry(ip.clone(), alert.first_seen, alert.last_seen));

        let is_new_device = !entry.distinct_devices.contains(&alert.device_id);
        let has_room = entry.distinct_devices.len() < MAX_DISTINCT_DEVICES;
        let bonus = if is_new_device && has_room && !entry.distinct_devices.is_empty() {
            CROSS_DEVICE_BONUS
        } else {
            0
        };
        let score_delta = severity_base(alert.severity) + bonus;

        entry.score = entry.score.saturating_add(score_delta).min(MAX_SCORE);
        entry.total_alerts = entry.total_alerts.saturating_add(new_occurrences);
        if is_new_device && has_room {
            entry.distinct_devices.push(alert.device_id.clone());
        }
        push_recent_kind(&mut entry.recent_kinds, alert.kind);
        entry.first_seen = entry.first_seen.min(alert.first_seen);
        entry.last_seen = entry.last_seen.max(alert.last_seen);
        entry.tier = tier_for(entry.score, entry.allowlisted);

        let event = IpReputationEvent {
            id: 0,
            ip,
            device_id: alert.device_id.clone(),
            alert_id: alert.id.clone(),
            kind: alert.kind,
            severity: alert.severity,
            score_delta,
            timestamp: alert.last_seen,
        };
        Some(ReputationUpdate {
            entry,
            event,
            alert_id: alert.id.clone(),
            event_count: alert.event_count,
            touched,
            evicted_ip,
        })
    }

    /// Publica um update já confirmado pelo armazenamento.
    pub fn apply_update(&mut self, update: ReputationUpdate) {
        if let Some(ip) = &update.evicted_ip {
            self.entries.remove(ip);
        }
        self.entries.insert(update.entry.ip.clone(), update.entry);
        self.sequence = self.sequence.max(update.touched.min(i64::MAX as u64));
        self.tracked_alerts.insert(
            update.alert_id,
            TrackedAlert {
                count: update.event_count,
                touched: update.touched,
            },
        );
        self.trim_tracked_alerts();
    }

    /// Registra um alerta em memória (atalho de `prepare_alert` + `apply_update`).
    #[cfg(test)]
    pub fn record_alert(
        &mut self,
        alert: &SecurityAlert,
    ) -> Option<(IpReputationEntry, IpReputationEvent)> {
        let update = self.prepare_alert(alert)?;
        let out = (update.entry.clone(), update.event.clone());
        self.apply_update(update);
        Some(out)
    }

    /// Escolhe a entrada não allowlisted de menor `(score, last_seen, ip)`.
    fn eviction_victim(&self) -> Option<String> {
        self.entries
            .values()
            .filter(|entry| !entry.allowlisted)
            .min_by(|a, b| {
                a.score
                    .cmp(&b.score)
                    .then_with(|| a.last_seen.cmp(&b.last_seen))
                    .then_with(|| a.ip.cmp(&b.ip))
            })
            .map(|entry| entry.ip.clone())
    }

    fn trim_tracked_alerts(&mut self) {
        while self.tracked_alerts.len() > MAX_TRACKED_ALERTS {
            let oldest = self
                .tracked_alerts
                .iter()
                .min_by(|(id_a, a), (id_b, b)| {
                    a.touched.cmp(&b.touched).then_with(|| id_a.cmp(id_b))
                })
                .map(|(id, _)| id.clone());
            match oldest {
                Some(id) => {
                    self.tracked_alerts.remove(&id);
                }
                None => break,
            }
        }
    }

    /// Lista entradas filtradas por tier, ordenadas por `score DESC, last_seen DESC`.
    pub fn list(
        &self,
        tier: Option<IpReputationTier>,
        limit: Option<usize>,
    ) -> Vec<IpReputationEntry> {
        if limit == Some(0) {
            return Vec::new();
        }
        let mut out: Vec<IpReputationEntry> = self
            .entries
            .values()
            .filter(|entry| match tier {
                Some(wanted) => entry.tier == wanted,
                None => true,
            })
            .cloned()
            .collect();
        out.sort_by(|a, b| {
            b.score
                .cmp(&a.score)
                .then_with(|| b.last_seen.cmp(&a.last_seen))
                .then_with(|| a.ip.cmp(&b.ip))
        });
        if let Some(limit) = limit {
            out.truncate(limit);
        }
        out
    }

    pub fn get(&self, ip: &str) -> Option<IpReputationEntry> {
        let normalized = normalize_ip_str(ip.trim());
        self.entries.get(&normalized).cloned()
    }

    /// Calcula a alteração de allowlist sem publicá-la. Retorna a entrada resultante e o IP
    /// que deve ser despejado se a inserção de um IP novo ocupar o último espaço.
    /// Em `notes`, `None` preserva as notas existentes e `Some("")` (após trim) as remove.
    pub fn preview_allowlist(
        &self,
        ip: &str,
        allowlisted: bool,
        notes: Option<String>,
        now: DateTime<Utc>,
    ) -> Result<(IpReputationEntry, Option<String>), AllowlistPreviewError> {
        let trimmed = ip.trim();
        if trimmed.is_empty() {
            return Err(AllowlistPreviewError::InvalidIp("IP vazio".into()));
        }
        let normalized = normalize_source(Some(trimmed)).ok_or_else(|| {
            AllowlistPreviewError::InvalidIp(format!("IP inválido ou não suportado: {trimmed}"))
        })?;

        let (mut entry, evicted_ip) = match self.entries.get(&normalized) {
            Some(existing) => (existing.clone(), None),
            None => {
                let evicted_ip = if self.entries.len() >= self.max_entries {
                    Some(self.eviction_victim().ok_or_else(|| {
                        AllowlistPreviewError::CapacityFull(
                            "mapa de reputação cheio apenas com IPs em allowlist".to_string(),
                        )
                    })?)
                } else {
                    None
                };
                (blank_entry(normalized, now, now), evicted_ip)
            }
        };
        entry.allowlisted = allowlisted;
        if let Some(notes) = notes {
            let trimmed_notes = notes.trim();
            entry.notes = if trimmed_notes.is_empty() {
                None
            } else {
                Some(trimmed_notes.to_string())
            };
        }
        entry.tier = tier_for(entry.score, allowlisted);
        Ok((entry, evicted_ip))
    }

    /// Publica uma alteração de allowlist já confirmada pelo armazenamento.
    pub fn commit_entry(&mut self, entry: IpReputationEntry, evicted_ip: Option<String>) {
        if let Some(ip) = evicted_ip {
            self.entries.remove(&ip);
        }
        self.entries.insert(entry.ip.clone(), entry);
    }

    /// Atalho de `preview_allowlist` + `commit_entry`, usado apenas nos testes do motor.
    #[cfg(test)]
    pub fn set_allowlist(
        &mut self,
        ip: &str,
        allowlisted: bool,
        notes: Option<String>,
        now: DateTime<Utc>,
    ) -> Result<IpReputationEntry, String> {
        let (entry, evicted_ip) = self
            .preview_allowlist(ip, allowlisted, notes, now)
            .map_err(|error| error.message().to_string())?;
        self.commit_entry(entry.clone(), evicted_ip);
        Ok(entry)
    }

    /// Snapshot do mapa de deduplicação para persistência e testes.
    #[cfg(test)]
    pub fn tracked_count(&self) -> usize {
        self.tracked_alerts.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn alert(
        id: &str,
        device: &str,
        source_ip: Option<&str>,
        severity: AlertSeverity,
        kind: AlertKind,
        event_count: u64,
    ) -> SecurityAlert {
        let now = Utc::now();
        SecurityAlert {
            id: id.into(),
            device_id: device.into(),
            device_name: device.into(),
            kind,
            severity,
            title: "t".into(),
            description: "d".into(),
            source_ip: source_ip.map(str::to_string),
            source_rdns: None,
            process_name: None,
            evidence: json!({}),
            event_count,
            first_seen: now,
            last_seen: now,
            acknowledged: false,
        }
    }

    fn simple(id: &str, ip: &str, severity: AlertSeverity) -> SecurityAlert {
        alert(id, "dev-1", Some(ip), severity, AlertKind::PortScan, 1)
    }

    #[test]
    fn ignores_loopback_unspecified_missing_and_invalid_sources() {
        let mut store = ReputationStore::default();
        let cases: [Option<&str>; 8] = [
            None,
            Some("not-an-ip"),
            Some(""),
            Some("127.0.0.1"),
            Some("::1"),
            Some("::ffff:127.0.0.1"),
            Some("0.0.0.0"),
            Some("::"),
        ];
        for (idx, source) in cases.iter().enumerate() {
            let a = alert(
                &format!("a-{idx}"),
                "dev-1",
                *source,
                AlertSeverity::Critical,
                AlertKind::PortScan,
                1,
            );
            assert!(store.record_alert(&a).is_none(), "source {source:?}");
        }
        assert!(store.list(None, None).is_empty());
    }

    #[test]
    fn normalizes_ipv4_mapped_addresses() {
        let mut store = ReputationStore::default();
        let a = simple("a-1", "::ffff:198.51.100.7", AlertSeverity::Low);
        let (entry, _) = store.record_alert(&a).expect("recorded");
        assert_eq!(entry.ip, "198.51.100.7");
        assert!(store.get("198.51.100.7").is_some());
        assert!(store.get("::ffff:198.51.100.7").is_some());
    }

    #[test]
    fn score_progression_follows_severity_and_tier_thresholds() {
        let mut store = ReputationStore::default();
        let ip = "203.0.113.10";

        let (e, ev) = store
            .record_alert(&simple("m", ip, AlertSeverity::Medium))
            .unwrap();
        assert_eq!(
            (e.score, e.tier, ev.score_delta),
            (15, IpReputationTier::Observed, 15)
        );

        let (e, _) = store
            .record_alert(&simple("h", ip, AlertSeverity::High))
            .unwrap();
        assert_eq!((e.score, e.tier), (45, IpReputationTier::Suspicious));

        let (e, _) = store
            .record_alert(&simple("c1", ip, AlertSeverity::Critical))
            .unwrap();
        assert_eq!((e.score, e.tier), (95, IpReputationTier::Hostile));

        let (e, _) = store
            .record_alert(&simple("c2", ip, AlertSeverity::Critical))
            .unwrap();
        assert_eq!((e.score, e.tier), (145, IpReputationTier::Hostile));

        let (e, _) = store
            .record_alert(&simple("c3", ip, AlertSeverity::Critical))
            .unwrap();
        assert_eq!((e.score, e.tier), (195, IpReputationTier::Banned));
        assert_eq!(e.total_alerts, 5);
    }

    #[test]
    fn tier_thresholds_boundaries() {
        assert_eq!(tier_for(0, false), IpReputationTier::Clean);
        assert_eq!(tier_for(1, false), IpReputationTier::Observed);
        assert_eq!(tier_for(25, false), IpReputationTier::Observed);
        assert_eq!(tier_for(26, false), IpReputationTier::Suspicious);
        assert_eq!(tier_for(69, false), IpReputationTier::Suspicious);
        assert_eq!(tier_for(70, false), IpReputationTier::Hostile);
        assert_eq!(tier_for(149, false), IpReputationTier::Hostile);
        assert_eq!(tier_for(150, false), IpReputationTier::Banned);
        assert_eq!(tier_for(1000, false), IpReputationTier::Banned);
        assert_eq!(tier_for(1000, true), IpReputationTier::Clean);
    }

    #[test]
    fn score_is_capped_at_1000() {
        let mut store = ReputationStore::default();
        let ip = "198.51.100.20";
        let mut last = None;
        for idx in 0..30 {
            let a = simple(&format!("c-{idx}"), ip, AlertSeverity::Critical);
            last = store.record_alert(&a);
        }
        let (entry, _) = last.unwrap();
        assert_eq!(entry.score, 1000);
        assert_eq!(entry.tier, IpReputationTier::Banned);
    }

    #[test]
    fn cross_device_bonus_applies_from_second_distinct_device() {
        let mut store = ReputationStore::default();
        let ip = "192.0.2.50";

        let (e1, ev1) = store
            .record_alert(&alert(
                "a1",
                "dev-1",
                Some(ip),
                AlertSeverity::High,
                AlertKind::PortScan,
                1,
            ))
            .unwrap();
        assert_eq!((e1.score, ev1.score_delta), (30, 30));
        assert_eq!(e1.distinct_devices, vec!["dev-1".to_string()]);

        let (e2, ev2) = store
            .record_alert(&alert(
                "a2",
                "dev-2",
                Some(ip),
                AlertSeverity::Low,
                AlertKind::PortScan,
                1,
            ))
            .unwrap();
        assert_eq!(ev2.score_delta, 5 + CROSS_DEVICE_BONUS);
        assert_eq!(e2.score, 55);
        assert_eq!(
            e2.distinct_devices,
            vec!["dev-1".to_string(), "dev-2".to_string()]
        );

        // Dispositivo já conhecido não recebe bônus novamente.
        let (e3, ev3) = store
            .record_alert(&alert(
                "a3",
                "dev-1",
                Some(ip),
                AlertSeverity::Low,
                AlertKind::SynFlood,
                1,
            ))
            .unwrap();
        assert_eq!(ev3.score_delta, 5);
        assert_eq!(e3.score, 60);
        assert_eq!(
            e3.recent_kinds,
            vec![AlertKind::SynFlood, AlertKind::PortScan]
        );
    }

    #[test]
    fn distinct_devices_are_capped_and_bonus_only_when_added() {
        let mut store = ReputationStore::default();
        let ip = "192.0.2.51";
        let mut last = None;
        for idx in 0..(MAX_DISTINCT_DEVICES + 20) {
            let a = alert(
                &format!("dev-alert-{idx}"),
                &format!("dev-{idx}"),
                Some(ip),
                AlertSeverity::Low,
                AlertKind::PortScan,
                1,
            );
            last = store.record_alert(&a);
        }
        let (entry, ev) = last.unwrap();
        assert_eq!(entry.distinct_devices.len(), MAX_DISTINCT_DEVICES);
        // Após lotar a lista, dispositivos novos não entram e não recebem bônus.
        assert_eq!(ev.score_delta, 5);
        assert!(!entry
            .distinct_devices
            .contains(&format!("dev-{}", MAX_DISTINCT_DEVICES + 19)));
    }

    #[test]
    fn dedup_on_alert_id_and_event_count() {
        let mut store = ReputationStore::default();
        let ip = "198.51.100.30";

        let first = store.record_alert(&simple("same", ip, AlertSeverity::Low));
        assert_eq!(first.as_ref().map(|(e, _)| e.score), Some(5));

        // Reemissão com o mesmo event_count não soma.
        assert!(store
            .record_alert(&simple("same", ip, AlertSeverity::Low))
            .is_none());

        // Incremento soma apenas uma vez a base da severidade.
        let (entry, event) = store
            .record_alert(&alert(
                "same",
                "dev-1",
                Some(ip),
                AlertSeverity::Low,
                AlertKind::PortScan,
                2,
            ))
            .unwrap();
        assert_eq!(event.score_delta, 5);
        assert_eq!(entry.score, 10);
        assert_eq!(entry.total_alerts, 2);

        // Salto de contagem conta as ocorrências novas, mas a pontuação uma vez.
        let (entry, _) = store
            .record_alert(&alert(
                "same",
                "dev-1",
                Some(ip),
                AlertSeverity::Low,
                AlertKind::PortScan,
                5,
            ))
            .unwrap();
        assert_eq!(entry.score, 15);
        assert_eq!(entry.total_alerts, 5);
    }

    #[test]
    fn prepare_does_not_mutate_until_applied() {
        let mut store = ReputationStore::default();
        let a = simple("p-1", "198.51.100.35", AlertSeverity::High);
        let update = store.prepare_alert(&a).unwrap();
        assert_eq!(update.touched, 1);
        assert!(store.get("198.51.100.35").is_none());
        assert_eq!(store.tracked_count(), 0);
        // Sem aplicar, o mesmo alerta continua novo.
        assert!(store.prepare_alert(&a).is_some());
        store.apply_update(update);
        assert_eq!(store.get("198.51.100.35").unwrap().score, 30);
        assert!(store.prepare_alert(&a).is_none());
    }

    #[test]
    fn dedup_map_is_bounded() {
        let mut store = ReputationStore::default();
        for idx in 0..(MAX_TRACKED_ALERTS + 5) {
            let a = simple(&format!("id-{idx}"), "198.51.100.40", AlertSeverity::Low);
            store.record_alert(&a);
        }
        assert_eq!(store.tracked_count(), MAX_TRACKED_ALERTS);
        // O alerta mais antigo foi removido e uma reemissão volta a contar.
        assert!(!store.tracked_alerts.contains_key("id-0"));
    }

    #[test]
    fn dedup_tie_break_removes_smallest_alert_ids() {
        let dedup = (0..(MAX_TRACKED_ALERTS + 2))
            .map(|idx| (format!("alert-{idx:05}"), 1, 5))
            .collect();
        let (store, _) =
            ReputationStore::from_persisted_with_max_and_evictions(Vec::new(), dedup, 50_000);

        assert_eq!(store.tracked_alerts.len(), MAX_TRACKED_ALERTS);
        assert!(!store.tracked_alerts.contains_key("alert-00000"));
        assert!(!store.tracked_alerts.contains_key("alert-00001"));
        assert!(store.tracked_alerts.contains_key("alert-00002"));
        assert!(store.tracked_alerts.contains_key("alert-10001"));
    }

    #[test]
    fn eviction_removes_lowest_unprotected_entry() {
        let mut store = ReputationStore::with_max_entries(2);
        store.record_alert(&simple("e-1", "198.51.100.61", AlertSeverity::Low));
        store.record_alert(&simple("e-2", "198.51.100.62", AlertSeverity::High));

        // Cheio: IP novo despeja a entrada não allowlisted de menor score.
        let (_, ev) = store
            .record_alert(&simple("e-3", "198.51.100.63", AlertSeverity::Critical))
            .unwrap();
        assert_eq!(ev.ip, "198.51.100.63");
        assert!(store.get("198.51.100.61").is_none());
        assert!(store.get("198.51.100.62").is_some());
        assert!(store.get("198.51.100.63").is_some());

        // Allowlisted é protegido: o próximo despejo atinge a entrada não allowlisted.
        store
            .set_allowlist("198.51.100.62", true, None, Utc::now())
            .unwrap();
        store.record_alert(&simple("e-4", "198.51.100.64", AlertSeverity::Medium));
        assert!(store.get("198.51.100.62").is_some());
        assert!(store.get("198.51.100.63").is_none());
        assert!(store.get("198.51.100.64").is_some());
    }

    #[test]
    fn full_store_of_allowlisted_entries_rejects_new_ips() {
        let mut store = ReputationStore::with_max_entries(2);
        store
            .set_allowlist("198.51.100.71", true, None, Utc::now())
            .unwrap();
        store
            .set_allowlist("198.51.100.72", true, None, Utc::now())
            .unwrap();

        assert!(store
            .record_alert(&simple("f-1", "198.51.100.73", AlertSeverity::Critical))
            .is_none());
        assert!(store.get("198.51.100.73").is_none());
        let err = store
            .set_allowlist("198.51.100.74", true, None, Utc::now())
            .unwrap_err();
        assert!(err.contains("allowlist"), "{err}");
        assert!(store.get("198.51.100.71").is_some());
        assert!(store.get("198.51.100.72").is_some());
    }

    #[test]
    fn list_with_zero_limit_is_empty() {
        let mut store = ReputationStore::default();
        store.record_alert(&simple("z-1", "198.51.100.80", AlertSeverity::Critical));
        assert!(store.list(None, Some(0)).is_empty());
        assert_eq!(store.list(None, None).len(), 1);
    }

    #[test]
    fn allowlist_keeps_clean_tier_and_restores_on_removal() {
        let mut store = ReputationStore::default();
        let ip = "198.51.100.60";
        store.record_alert(&simple("h", ip, AlertSeverity::High));

        let allowed = store
            .set_allowlist(ip, true, Some("scanner interno".into()), Utc::now())
            .unwrap();
        assert_eq!(allowed.tier, IpReputationTier::Clean);
        assert_eq!(allowed.score, 30);
        assert_eq!(allowed.total_alerts, 1);
        assert!(allowed.allowlisted);

        // Continua acumulando score, mas o tier permanece Clean.
        let (entry, _) = store
            .record_alert(&simple("c", ip, AlertSeverity::Critical))
            .unwrap();
        assert_eq!((entry.score, entry.tier), (80, IpReputationTier::Clean));

        let removed = store.set_allowlist(ip, false, None, Utc::now()).unwrap();
        assert_eq!(removed.tier, IpReputationTier::Hostile);
        assert_eq!(removed.notes.as_deref(), Some("scanner interno"));

        let cleared = store
            .set_allowlist(ip, false, Some("   ".into()), Utc::now())
            .unwrap();
        assert_eq!(cleared.notes, None);
    }

    #[test]
    fn set_allowlist_creates_clean_entry_for_new_ip() {
        let mut store = ReputationStore::default();
        let now = Utc::now();
        let entry = store.set_allowlist("192.0.2.44", true, None, now).unwrap();
        assert_eq!(entry.score, 0);
        assert_eq!(entry.tier, IpReputationTier::Clean);
        assert!(entry.allowlisted);
        assert_eq!(entry.first_seen, now);
        assert_eq!(store.get("192.0.2.44"), Some(entry));
    }

    #[test]
    fn set_allowlist_rejects_invalid_empty_and_loopback() {
        let mut store = ReputationStore::default();
        assert!(store.set_allowlist("", true, None, Utc::now()).is_err());
        assert!(store.set_allowlist("   ", true, None, Utc::now()).is_err());
        assert!(store
            .set_allowlist("not-an-ip", true, None, Utc::now())
            .is_err());
        assert!(store
            .set_allowlist("127.0.0.1", true, None, Utc::now())
            .is_err());
        assert!(store.list(None, None).is_empty());
    }

    #[test]
    fn list_filters_orders_and_limits() {
        let mut store = ReputationStore::default();
        store.record_alert(&simple("a", "198.51.100.1", AlertSeverity::Low));
        store.record_alert(&simple("b", "198.51.100.2", AlertSeverity::Critical));
        store.record_alert(&simple("c", "198.51.100.3", AlertSeverity::Medium));

        let all = store.list(None, None);
        let ips: Vec<&str> = all.iter().map(|e| e.ip.as_str()).collect();
        assert_eq!(ips, vec!["198.51.100.2", "198.51.100.3", "198.51.100.1"]);

        let observed = store.list(Some(IpReputationTier::Observed), None);
        assert_eq!(observed.len(), 2);

        assert_eq!(store.list(None, Some(1)).len(), 1);
    }

    #[test]
    fn from_persisted_restores_entries_and_dedup_sequence() {
        let now = Utc::now();
        let entry = IpReputationEntry {
            ip: "203.0.113.77".into(),
            score: 40,
            tier: IpReputationTier::Suspicious,
            total_alerts: 3,
            distinct_devices: vec!["dev-1".into()],
            recent_kinds: vec![AlertKind::PortScan],
            first_seen: now,
            last_seen: now,
            allowlisted: false,
            notes: None,
        };
        let mut store =
            ReputationStore::from_persisted(vec![entry.clone()], vec![("old-alert".into(), 3, 7)]);
        assert_eq!(store.get("203.0.113.77"), Some(entry));
        assert_eq!(store.sequence, 7);
        // Alerta já contado antes do restart não soma de novo.
        let mut old = simple("old-alert", "203.0.113.77", AlertSeverity::Critical);
        old.event_count = 3;
        assert!(store.record_alert(&old).is_none());
    }

    fn persisted_entry(ip: &str, score: u32, allowlisted: bool) -> IpReputationEntry {
        let now = Utc::now();
        IpReputationEntry {
            ip: ip.into(),
            score,
            tier: tier_for(score, allowlisted),
            total_alerts: 1,
            distinct_devices: (0..(MAX_DISTINCT_DEVICES + 50))
                .map(|i| format!("dev-{i}"))
                .collect(),
            recent_kinds: vec![AlertKind::PortScan; MAX_RECENT_KINDS + 5],
            first_seen: now,
            last_seen: now,
            allowlisted,
            notes: None,
        }
    }

    #[test]
    fn from_persisted_with_max_truncates_and_evicts_unprotected_entries() {
        let entries = vec![
            persisted_entry("198.51.100.101", 5, false),
            persisted_entry("198.51.100.102", 10, false),
            persisted_entry("198.51.100.103", 20, false),
            persisted_entry("198.51.100.104", 1, true),
            persisted_entry("198.51.100.105", 2, true),
        ];
        let store = ReputationStore::from_persisted_with_max(entries, Vec::new(), 3);

        let kept: Vec<String> = store.list(None, None).into_iter().map(|e| e.ip).collect();
        assert_eq!(kept.len(), 3);
        // Os dois de menor score não allowlisted saíram; os allowlisted ficaram.
        assert!(store.get("198.51.100.101").is_none());
        assert!(store.get("198.51.100.102").is_none());
        assert!(store.get("198.51.100.103").is_some());
        assert!(store.get("198.51.100.104").is_some());
        assert!(store.get("198.51.100.105").is_some());

        let survivor = store.get("198.51.100.103").unwrap();
        assert_eq!(survivor.distinct_devices.len(), MAX_DISTINCT_DEVICES);
        assert_eq!(survivor.recent_kinds.len(), MAX_RECENT_KINDS);
    }

    #[test]
    fn from_persisted_with_max_stops_when_only_allowlisted_remain() {
        let entries = vec![
            persisted_entry("198.51.100.111", 1, true),
            persisted_entry("198.51.100.112", 2, true),
        ];
        let store = ReputationStore::from_persisted_with_max(entries, Vec::new(), 1);
        assert_eq!(store.list(None, None).len(), 2);
    }
}
