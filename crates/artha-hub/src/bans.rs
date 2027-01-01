//! Motor de bloqueio progressivo de IPs de rede.
//!
//! Regras principais:
//! - O TTL cresce com o número de ofensas: 5m, 30m, 2h, 24h e depois indefinido
//!   (até unban manual).
//! - O escopo do ban é derivado da origem: IP de LAN em sub-rede conhecida recebe
//!   `LanSubnet`, origem pública recebe `PublicNodes` e o resto recebe `AllNodes`.
//! - O escopo é ampliado para `AllNodes` quando o IP aparece em perfis de exposição
//!   distintos ou atinge 5 ofensas, exceto para `LanSubnet` de LAN local.
//! - Um registro de ban existente (ativo, expirado ou revogado) tem o
//!   `offense_count` incrementado na próxima ofensa. Assim uma reincidência após o
//!   fim do ban sobe o degrau da escada em vez de reiniciar.
//! - `preview_*` calcula sem alterar o store; `commit_ban` publica depois que o
//!   SQLite confirmou a gravação.

use crate::reputation::normalize_source_ip;
use artha_common::classifier::classify_ip;
use artha_common::config::NodeExposure;
use artha_common::models::{
    canonicalize_cidr, BanScope, BanSource, BanSyncDelta, IpScope, NetworkBan,
};
use chrono::{DateTime, Duration, Utc};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

pub const MAX_BANS: usize = 50_000;
pub const MAX_BAN_REASON_LEN: usize = 512;
const MAX_VERSION: u64 = i64::MAX as u64;
const MAX_BAN_DURATION_SECS: u64 = 365 * 86_400 * 10;

fn compute_expires_at(now: DateTime<Utc>, secs: u64) -> Result<DateTime<Utc>, BanError> {
    if secs == 0 || secs > MAX_BAN_DURATION_SECS {
        return Err(BanError::InvalidInput(format!(
            "duração fora de 1..={MAX_BAN_DURATION_SECS}s: {secs}"
        )));
    }
    let delta = Duration::try_seconds(secs as i64)
        .ok_or_else(|| BanError::InvalidInput(format!("duração inválida: {secs}")))?;
    now.checked_add_signed(delta)
        .ok_or_else(|| BanError::InvalidInput(format!("duração excede limite temporal: {secs}")))
}

pub fn is_ban_active(ban: &NetworkBan, now: DateTime<Utc>) -> bool {
    ban.active && ban.expires_at.is_none_or(|expires_at| expires_at > now)
}

fn sanitize_reason(raw: &str) -> String {
    raw.trim().chars().take(MAX_BAN_REASON_LEN).collect()
}

fn validate_floor(floor: Option<u64>) -> Result<Option<u64>, BanError> {
    match floor {
        None | Some(0) => Ok(None),
        Some(secs) if secs > MAX_BAN_DURATION_SECS => Err(BanError::InvalidInput(format!(
            "duração fora de 0..={MAX_BAN_DURATION_SECS}s: {secs}"
        ))),
        Some(secs) => Ok(Some(secs)),
    }
}

fn merge_active_scope(existing: &BanScope, incoming: &BanScope) -> BanScope {
    match (existing, incoming) {
        (BanScope::AllNodes, _) => BanScope::AllNodes,
        (BanScope::PublicNodes, BanScope::PublicNodes) => BanScope::PublicNodes,
        (BanScope::LanSubnet(a), BanScope::LanSubnet(b)) if a == b => {
            BanScope::LanSubnet(a.clone())
        }
        _ => BanScope::AllNodes,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BanError {
    InvalidInput(String),
    Allowlisted(String),
    NotFound(String),
    CapacityFull(String),
    Storage(String),
}

impl BanError {
    pub fn message(&self) -> &str {
        match self {
            BanError::InvalidInput(message)
            | BanError::Allowlisted(message)
            | BanError::NotFound(message)
            | BanError::CapacityFull(message)
            | BanError::Storage(message) => message,
        }
    }
}

impl std::fmt::Display for BanError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.message())
    }
}

/// Duração do bloqueio progressivo por número de ofensas.
/// `0` e `1` recebem 5 minutos; `>= 5` retorna `None` (indefinido até unban manual).
pub fn progressive_duration_secs(offense_count: u32) -> Option<u64> {
    match offense_count {
        0 | 1 => Some(300),
        2 => Some(1_800),
        3 => Some(7_200),
        4 => Some(86_400),
        _ => None,
    }
}

fn parse_cidr(cidr: &str) -> Option<(IpAddr, u8)> {
    let mut parts = cidr.split('/');
    let ip: IpAddr = parts.next()?.trim().parse().ok()?;
    let prefix_part = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    if !prefix_part.bytes().all(|b| b.is_ascii_digit()) || prefix_part.is_empty() {
        return None;
    }
    let prefix: u32 = prefix_part.parse().ok()?;
    let max_prefix = if ip.is_ipv4() { 32 } else { 128 };
    if prefix > max_prefix {
        return None;
    }
    Some((ip, prefix as u8))
}

fn cidr_contains(cidr: &str, ip: IpAddr) -> bool {
    let Some((network, prefix)) = parse_cidr(cidr) else {
        return false;
    };
    match (network, ip) {
        (IpAddr::V4(net), IpAddr::V4(addr)) => {
            let mask = if prefix == 0 {
                0u32
            } else {
                u32::MAX << (32 - prefix)
            };
            (u32::from(net) & mask) == (u32::from(addr) & mask)
        }
        (IpAddr::V6(net), IpAddr::V6(addr)) => {
            let mask = if prefix == 0 {
                0u128
            } else {
                u128::MAX << (128 - prefix)
            };
            (u128::from(net) & mask) == (u128::from(addr) & mask)
        }
        _ => false,
    }
}

/// Escolhe o escopo inicial de um ban a partir da origem da ofensa.
pub fn scope_for_origin(exposure: NodeExposure, subnets: &[String], remote_ip: &str) -> BanScope {
    let normalized = normalize_source_ip(remote_ip);
    if let Some(ip_str) = normalized {
        if let Ok(ip) = ip_str.parse::<IpAddr>() {
            if classify_ip(ip) == IpScope::Lan {
                if let Some(matching) = subnets.iter().find(|subnet| cidr_contains(subnet, ip)) {
                    if let Ok(cidr) = canonicalize_cidr(matching) {
                        return BanScope::LanSubnet(cidr);
                    }
                }
            }
        }
    }
    if exposure == NodeExposure::Public {
        BanScope::PublicNodes
    } else {
        BanScope::AllNodes
    }
}

#[derive(Debug)]
pub struct BanStore {
    bans: HashMap<String, NetworkBan>,
    version: u64,
    max_bans: usize,
}

impl Default for BanStore {
    fn default() -> Self {
        Self {
            bans: HashMap::new(),
            version: 0,
            max_bans: MAX_BANS,
        }
    }
}

impl BanStore {
    pub fn from_persisted_with_version(
        bans: Vec<NetworkBan>,
        persisted_max_version: u64,
    ) -> (Self, Vec<String>) {
        let version = bans
            .iter()
            .map(|ban| ban.version)
            .max()
            .unwrap_or(0)
            .max(persisted_max_version)
            .min(MAX_VERSION);
        let mut map: HashMap<String, NetworkBan> =
            bans.into_iter().map(|ban| (ban.ip.clone(), ban)).collect();
        let mut evicted = Vec::new();
        if map.len() > MAX_BANS {
            let mut inactive: Vec<_> = map
                .values()
                .filter(|ban| !is_ban_active(ban, Utc::now()))
                .cloned()
                .collect();
            inactive.sort_by(|a, b| {
                a.updated_at
                    .cmp(&b.updated_at)
                    .then(a.version.cmp(&b.version))
                    .then(a.ip.cmp(&b.ip))
            });
            for ban in inactive.into_iter().take(map.len() - MAX_BANS) {
                map.remove(&ban.ip);
                evicted.push(ban.ip);
            }
        }
        (
            Self {
                bans: map,
                version,
                max_bans: MAX_BANS,
            },
            evicted,
        )
    }

    #[cfg(test)]
    pub fn with_max_bans(max_bans: usize) -> Self {
        Self {
            max_bans,
            ..Self::default()
        }
    }

    pub fn get(&self, ip: &str) -> Option<NetworkBan> {
        let normalized = normalize_source_ip(ip)?;
        self.bans.get(&normalized).cloned()
    }

    fn next_version(&self) -> u64 {
        self.version.saturating_add(1).min(MAX_VERSION)
    }

    fn validate_ip(&self, raw: &str) -> Result<String, BanError> {
        normalize_source_ip(raw)
            .ok_or_else(|| BanError::InvalidInput(format!("IP inválido ou não suportado: {raw}")))
    }

    fn eviction_candidate(&self, ip: &str, now: DateTime<Utc>) -> Result<Option<String>, BanError> {
        if self.bans.contains_key(ip) || self.bans.len() < self.max_bans {
            return Ok(None);
        }
        self.bans
            .values()
            .filter(|ban| !is_ban_active(ban, now))
            .min_by(|a, b| {
                a.updated_at
                    .cmp(&b.updated_at)
                    .then(a.version.cmp(&b.version))
                    .then(a.ip.cmp(&b.ip))
            })
            .map(|ban| Some(ban.ip.clone()))
            .ok_or_else(|| BanError::CapacityFull("capacidade máxima de bans atingida".to_string()))
    }

    /// Calcula um ban manual sem publicar. Um registro existente para o IP
    /// incrementa `offense_count`; um IP novo começa com 1.
    pub fn preview_manual_ban(
        &self,
        ip: &str,
        scope: BanScope,
        duration_secs: Option<u64>,
        reason: &str,
        now: DateTime<Utc>,
    ) -> Result<(NetworkBan, Option<String>), BanError> {
        let normalized = self.validate_ip(ip)?;
        let evicted = self.eviction_candidate(&normalized, now)?;
        let existing = self.bans.get(&normalized);
        let offense_count = existing
            .map(|ban| ban.offense_count.saturating_add(1).max(1))
            .unwrap_or(1);
        let expires_at = match duration_secs {
            Some(secs) => Some(compute_expires_at(now, secs)?),
            None => None,
        };
        Ok((
            NetworkBan {
                ip: normalized,
                scope,
                source: BanSource::Manual,
                reason: sanitize_reason(reason),
                offense_count,
                created_at: existing.map(|ban| ban.created_at).unwrap_or(now),
                updated_at: now,
                expires_at,
                active: true,
                version: self.next_version(),
                origin_device_id: None,
            },
            evicted,
        ))
    }

    /// Calcula um ban progressivo sem publicar. `min_duration_secs` funciona como
    /// piso para o TTL calculado pela escada progressiva.
    #[allow(clippy::too_many_arguments)]
    pub fn preview_progressive_ban(
        &self,
        ip: &str,
        origin_device_id: Option<String>,
        origin_exposure: NodeExposure,
        origin_subnets: &[String],
        source: BanSource,
        min_duration_secs: Option<u64>,
        reason: String,
        now: DateTime<Utc>,
    ) -> Result<Option<(NetworkBan, Option<String>)>, BanError> {
        let normalized = self.validate_ip(ip)?;
        let existing = self.bans.get(&normalized);
        let active = existing.is_some_and(|ban| is_ban_active(ban, now));
        let offense_count = existing
            .map(|ban| {
                if active {
                    ban.offense_count
                } else {
                    ban.offense_count.saturating_add(1).max(1)
                }
            })
            .unwrap_or(1);
        let base_scope = scope_for_origin(origin_exposure, origin_subnets, &normalized);
        let floor_secs = validate_floor(min_duration_secs)?;
        let scope = if !active && matches!(base_scope, BanScope::LanSubnet(_)) {
            if existing.is_some_and(|ban| ban.scope == BanScope::AllNodes) {
                BanScope::AllNodes
            } else {
                base_scope
            }
        } else if !active
            && (existing.is_some_and(|ban| ban.scope != base_scope) || offense_count >= 5)
        {
            BanScope::AllNodes
        } else {
            base_scope
        };
        let progressive = progressive_duration_secs(offense_count);
        let duration_secs = match (progressive, floor_secs) {
            (None, _) => None,
            (Some(progressive_secs), Some(min)) => Some(progressive_secs.max(min)),
            (Some(progressive_secs), None) => Some(progressive_secs),
        };
        let computed_expiry = match duration_secs {
            Some(secs) => Some(compute_expires_at(now, secs)?),
            None => None,
        };
        if active {
            let existing = existing.expect("active ban exists");
            let scope = merge_active_scope(&existing.scope, &scope);
            let expires_at = match existing.expires_at {
                None => None,
                Some(existing_exp) => {
                    let extend = floor_secs.is_some_and(|floor| {
                        compute_expires_at(existing.updated_at, floor)
                            .is_ok_and(|at| at > existing_exp)
                    });
                    if extend {
                        Some(existing_exp.max(compute_expires_at(now, floor_secs.unwrap())?))
                    } else {
                        Some(existing_exp)
                    }
                }
            };
            if scope == existing.scope && expires_at == existing.expires_at {
                return Ok(None);
            }
            let manual = existing.source == BanSource::Manual;
            let updated = NetworkBan {
                scope,
                expires_at,
                updated_at: now,
                version: self.next_version(),
                source: if manual { BanSource::Manual } else { source },
                reason: if manual {
                    existing.reason.clone()
                } else {
                    sanitize_reason(&reason)
                },
                origin_device_id: if manual {
                    existing.origin_device_id.clone()
                } else {
                    origin_device_id
                },
                ..existing.clone()
            };
            return Ok(Some((updated, None)));
        }
        let evicted = self.eviction_candidate(&normalized, now)?;
        Ok(Some((
            NetworkBan {
                ip: normalized,
                scope,
                source,
                reason: sanitize_reason(&reason),
                offense_count,
                created_at: existing.map(|ban| ban.created_at).unwrap_or(now),
                updated_at: now,
                expires_at: computed_expiry,
                active: true,
                version: self.next_version(),
                origin_device_id,
            },
            evicted,
        )))
    }

    /// Calcula a revogação de um ban sem publicar. Retorna `NotFound` se o IP
    /// não tem registro de ban.
    pub fn preview_unban(&self, ip: &str, now: DateTime<Utc>) -> Result<NetworkBan, BanError> {
        let normalized = self.validate_ip(ip)?;
        let Some(existing) = self.bans.get(&normalized) else {
            return Err(BanError::NotFound(format!(
                "nenhum ban encontrado para o IP {normalized}"
            )));
        };
        let mut updated = existing.clone();
        updated.active = false;
        updated.expires_at = Some(now);
        updated.updated_at = now;
        updated.version = self.next_version();
        Ok(updated)
    }

    /// Publica um ban já confirmado pelo SQLite e avança a versão monotônica.
    pub fn commit_ban(&mut self, ban: NetworkBan) {
        self.commit_ban_with_eviction(ban, None);
    }

    pub fn commit_ban_with_eviction(&mut self, ban: NetworkBan, evicted_ip: Option<String>) {
        if let Some(ip) = evicted_ip {
            self.bans.remove(&ip);
        }
        self.version = self.version.max(ban.version).min(MAX_VERSION);
        self.bans.insert(ban.ip.clone(), ban);
    }

    /// Lista bans com filtro opcional de ativos, escopo e limite.
    pub fn list(
        &self,
        active_only: bool,
        scope: Option<&BanScope>,
        limit: Option<usize>,
        now: DateTime<Utc>,
    ) -> Vec<NetworkBan> {
        if limit == Some(0) {
            return Vec::new();
        }
        let mut out: Vec<NetworkBan> = self
            .bans
            .values()
            .filter(|ban| {
                let is_active =
                    ban.active && ban.expires_at.is_none_or(|expires_at| expires_at > now);
                (!active_only || is_active) && scope.is_none_or(|wanted| &ban.scope == wanted)
            })
            .cloned()
            .collect();
        out.sort_by(|a, b| b.version.cmp(&a.version).then_with(|| a.ip.cmp(&b.ip)));
        if let Some(limit) = limit {
            out.truncate(limit);
        }
        out
    }

    /// Calcula o delta de sincronização para um agente com determinada exposição.
    pub fn sync_since(
        &self,
        since_version: u64,
        exposure: NodeExposure,
        subnets: &[String],
        now: DateTime<Utc>,
    ) -> BanSyncDelta {
        let mut bans = Vec::new();
        let mut revoked: HashSet<String> = HashSet::new();
        let full_sync = since_version == 0 || since_version > self.version;
        let effective_since = if full_sync { 0 } else { since_version };
        for ban in self.bans.values() {
            if ban.version <= effective_since {
                continue;
            }
            let expired = ban.expires_at.is_some_and(|expires_at| expires_at <= now);
            if ban.active && !expired {
                if ban.scope.applies_to(exposure, subnets) {
                    bans.push(ban.clone());
                } else if effective_since > 0 {
                    revoked.insert(ban.ip.clone());
                }
            } else {
                revoked.insert(ban.ip.clone());
            }
        }
        bans.sort_by(|a, b| a.version.cmp(&b.version).then_with(|| a.ip.cmp(&b.ip)));
        let mut revoked_ips: Vec<String> = revoked.into_iter().collect();
        revoked_ips.sort();
        BanSyncDelta {
            version: self.version,
            bans,
            revoked_ips,
            full_sync,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn subnets() -> Vec<String> {
        vec!["192.168.1.0/24".to_string()]
    }

    fn progressive(
        store: &BanStore,
        ip: &str,
        exposure: NodeExposure,
        subnets: &[String],
        min_duration_secs: Option<u64>,
        now: DateTime<Utc>,
    ) -> NetworkBan {
        store
            .preview_progressive_ban(
                ip,
                Some("dev-1".into()),
                exposure,
                subnets,
                BanSource::Auto,
                min_duration_secs,
                "teste".into(),
                now,
            )
            .unwrap()
            .unwrap()
            .0
    }

    #[test]
    fn progressive_ttl_ladder_is_300_1800_7200_86400_then_indefinite() {
        assert_eq!(progressive_duration_secs(0), Some(300));
        assert_eq!(progressive_duration_secs(1), Some(300));
        assert_eq!(progressive_duration_secs(2), Some(1_800));
        assert_eq!(progressive_duration_secs(3), Some(7_200));
        assert_eq!(progressive_duration_secs(4), Some(86_400));
        assert_eq!(progressive_duration_secs(5), None);
        assert_eq!(progressive_duration_secs(10), None);

        let mut now = Utc::now();
        let mut store = BanStore::default();
        let ip = "203.0.113.7";
        for (expected_offense, expected_secs) in [
            (1u32, Some(300u64)),
            (2, Some(1_800)),
            (3, Some(7_200)),
            (4, Some(86_400)),
            (5, None),
        ] {
            let ban = progressive(&store, ip, NodeExposure::Public, &[], None, now);
            assert_eq!(ban.offense_count, expected_offense);
            assert_eq!(
                ban.expires_at,
                expected_secs.map(|s| now + Duration::seconds(s as i64))
            );
            now = ban
                .expires_at
                .map(|exp| exp + Duration::seconds(1))
                .unwrap_or(now);
            store.commit_ban(ban);
        }
    }

    #[test]
    fn progressive_respects_min_duration_floor() {
        let now = Utc::now();
        let store = BanStore::default();
        let ban = progressive(
            &store,
            "203.0.113.8",
            NodeExposure::Public,
            &[],
            Some(3_600),
            now,
        );
        assert_eq!(ban.expires_at, Some(now + Duration::seconds(3_600)));
    }

    #[test]
    fn expired_bans_are_filtered_and_revoked_in_sync() {
        let now = Utc::now();
        let mut store = BanStore::default();
        let expired = store
            .preview_manual_ban(
                "203.0.113.20",
                BanScope::PublicNodes,
                Some(60),
                "curto",
                now - Duration::seconds(120),
            )
            .unwrap()
            .0;
        assert_eq!(expired.version, 1);
        store.commit_ban(expired);
        let active = store
            .preview_manual_ban(
                "203.0.113.21",
                BanScope::PublicNodes,
                Some(600),
                "ativo",
                now,
            )
            .unwrap()
            .0;
        assert_eq!(active.version, 2);
        store.commit_ban(active);
        let active = store.get("203.0.113.21").unwrap();
        assert_eq!(active.version, 2);

        let active_list = store.list(true, None, None, now);
        assert_eq!(active_list.len(), 1);
        assert_eq!(active_list[0].ip, "203.0.113.21");
        assert_eq!(store.list(false, None, None, now).len(), 2);
        assert!(store.list(true, None, Some(0), now).is_empty());

        let delta = store.sync_since(0, NodeExposure::Public, &[], now);
        assert_eq!(delta.version, 2);
        assert_eq!(delta.bans.len(), 1);
        assert_eq!(delta.bans[0].ip, "203.0.113.21");
        assert_eq!(delta.revoked_ips, vec!["203.0.113.20".to_string()]);

        let delta_after = store.sync_since(2, NodeExposure::Public, &[], now);
        assert!(delta_after.bans.is_empty());
        assert!(delta_after.revoked_ips.is_empty());
        assert_eq!(delta_after.version, 2);
    }

    #[test]
    fn unban_marks_inactive_and_advances_version() {
        let now = Utc::now();
        let mut store = BanStore::default();
        let ban = store
            .preview_manual_ban("203.0.113.30", BanScope::AllNodes, None, "x", now)
            .unwrap()
            .0;
        store.commit_ban(ban);
        let revoked = store.preview_unban("203.0.113.30", now).unwrap();
        assert!(!revoked.active);
        assert_eq!(revoked.expires_at, Some(now));
        assert_eq!(revoked.version, 2);
        store.commit_ban(revoked);
        assert!(store.list(true, None, None, now).is_empty());
        let delta = store.sync_since(1, NodeExposure::Private, &[], now);
        assert_eq!(delta.revoked_ips, vec!["203.0.113.30".to_string()]);
        assert!(matches!(
            store.preview_unban("203.0.113.31", now),
            Err(BanError::NotFound(_))
        ));
        assert!(matches!(
            store.preview_manual_ban("127.0.0.1", BanScope::AllNodes, None, "x", now),
            Err(BanError::InvalidInput(_))
        ));
    }

    #[test]
    fn scope_selection_follows_origin() {
        assert_eq!(
            scope_for_origin(NodeExposure::Public, &[], "203.0.113.40"),
            BanScope::PublicNodes
        );
        assert_eq!(
            scope_for_origin(NodeExposure::Private, &[], "203.0.113.40"),
            BanScope::AllNodes
        );
        assert_eq!(
            scope_for_origin(NodeExposure::Overlay, &[], "203.0.113.40"),
            BanScope::AllNodes
        );
        assert_eq!(
            scope_for_origin(NodeExposure::Private, &subnets(), "192.168.1.42"),
            BanScope::LanSubnet("192.168.1.0/24".into())
        );
        // LAN fora da sub-rede conhecida não vira LanSubnet.
        assert_eq!(
            scope_for_origin(NodeExposure::Public, &subnets(), "192.168.2.42"),
            BanScope::PublicNodes
        );
        assert_eq!(
            scope_for_origin(NodeExposure::Private, &["fd00::/8".into()], "fd00::5"),
            BanScope::LanSubnet("fd00::/8".into())
        );
    }

    #[test]
    fn scope_escalates_on_distinct_exposures_and_five_offenses() {
        let now = Utc::now();
        let mut store = BanStore::default();
        let ip = "203.0.113.50";
        let first = progressive(&store, ip, NodeExposure::Public, &[], None, now);
        assert_eq!(first.scope, BanScope::PublicNodes);
        store.commit_ban(first);

        // Reincidência após expiração amplia escopo e avança o degrau.
        let second = progressive(
            &store,
            ip,
            NodeExposure::Private,
            &[],
            None,
            now + Duration::days(1),
        );
        assert_eq!(second.scope, BanScope::AllNodes);
        store.commit_ban(second);

        // Origem pública depois de AllNodes também permanece AllNodes.
        let third = progressive(
            &store,
            ip,
            NodeExposure::Public,
            &[],
            None,
            now + Duration::days(2),
        );
        assert_eq!(third.scope, BanScope::AllNodes);
        store.commit_ban(third);

        // Cinco ofensas forçam AllNodes mesmo sem troca de exposição.
        let lan_ip = "192.168.1.60";
        let mut at = now;
        for offense in 1..=5u32 {
            let ban = progressive(&store, lan_ip, NodeExposure::Private, &subnets(), None, at);
            assert_eq!(ban.offense_count, offense);
            assert_eq!(ban.scope, BanScope::LanSubnet("192.168.1.0/24".into()));
            at = ban
                .expires_at
                .map(|exp| exp + Duration::seconds(1))
                .unwrap_or(at);
            store.commit_ban(ban);
        }

        let mut other = BanStore::default();
        let other_ip = "203.0.113.61";
        let mut at = now;
        for offense in 1..=5u32 {
            let ban = progressive(&other, other_ip, NodeExposure::Public, &[], None, at);
            assert_eq!(ban.offense_count, offense);
            if offense >= 5 {
                assert_eq!(ban.scope, BanScope::AllNodes);
            }
            at = ban
                .expires_at
                .map(|exp| exp + Duration::seconds(1))
                .unwrap_or(at);
            other.commit_ban(ban);
        }
    }

    #[test]
    fn sync_filters_by_scope() {
        let now = Utc::now();
        let mut store = BanStore::default();
        let public = store
            .preview_manual_ban("203.0.113.70", BanScope::PublicNodes, None, "p", now)
            .unwrap()
            .0;
        store.commit_ban(public);
        let all = store
            .preview_manual_ban("203.0.113.71", BanScope::AllNodes, None, "a", now)
            .unwrap()
            .0;
        store.commit_ban(all);
        let lan = store
            .preview_manual_ban(
                "192.168.1.72",
                BanScope::LanSubnet("192.168.1.0/24".into()),
                None,
                "l",
                now,
            )
            .unwrap()
            .0;
        store.commit_ban(lan);

        let public_delta = store.sync_since(0, NodeExposure::Public, &[], now);
        assert_eq!(public_delta.bans.len(), 2);
        assert!(public_delta.bans.iter().all(|b| b.ip != "192.168.1.72"));

        let private_delta = store.sync_since(0, NodeExposure::Private, &subnets(), now);
        let ips: Vec<&str> = private_delta.bans.iter().map(|b| b.ip.as_str()).collect();
        assert_eq!(ips, vec!["203.0.113.71", "192.168.1.72"]);
    }

    #[test]
    fn sync_since_future_version_is_full_and_scope_narrowing_revokes() {
        let now = Utc::now();
        let mut store = BanStore::default();
        let first = store
            .preview_manual_ban("203.0.113.90", BanScope::AllNodes, None, "x", now)
            .unwrap()
            .0;
        store.commit_ban(first);
        assert_eq!(
            store
                .sync_since(0, NodeExposure::Private, &[], now)
                .bans
                .len(),
            1
        );
        let narrowed = store
            .preview_manual_ban("203.0.113.90", BanScope::PublicNodes, None, "x", now)
            .unwrap()
            .0;
        store.commit_ban(narrowed);
        let delta = store.sync_since(1, NodeExposure::Private, &[], now);
        assert_eq!(delta.revoked_ips, vec!["203.0.113.90"]);
        let future = store.sync_since(50, NodeExposure::Public, &[], now);
        assert!(future.full_sync);
        assert_eq!(future.bans.len(), 1);
        assert_eq!(future.bans[0].scope, BanScope::PublicNodes);
    }

    #[test]
    fn active_progressive_replay_is_noop_and_preserves_manual_ban() {
        let now = Utc::now();
        let mut store = BanStore::default();
        let manual = store
            .preview_manual_ban(
                "203.0.113.91",
                BanScope::AllNodes,
                None,
                "manual reason",
                now,
            )
            .unwrap()
            .0;
        store.commit_ban(manual.clone());
        assert!(store
            .preview_progressive_ban(
                "203.0.113.91",
                None,
                NodeExposure::Private,
                &[],
                BanSource::NodeLocal,
                Some(60),
                "report".into(),
                now
            )
            .unwrap()
            .is_none());
        let expanded = store
            .preview_progressive_ban(
                "203.0.113.91",
                None,
                NodeExposure::Public,
                &[],
                BanSource::Auto,
                Some(60),
                "report".into(),
                now,
            )
            .unwrap();
        assert!(expanded.is_none());
        let stored = store.get("203.0.113.91").unwrap();
        assert_eq!(stored.offense_count, 1);
        assert_eq!(stored.expires_at, None);
        assert_eq!(stored.source, BanSource::Manual);
        assert_eq!(stored.reason, "manual reason");
        assert_eq!(stored.scope, BanScope::AllNodes);
    }

    #[test]
    fn reason_is_sanitized_at_512_unicode_chars() {
        let store = BanStore::default();
        let ban = store
            .preview_manual_ban(
                "203.0.113.92",
                BanScope::AllNodes,
                None,
                &"é".repeat(600),
                Utc::now(),
            )
            .unwrap()
            .0;
        assert_eq!(ban.reason.chars().count(), MAX_BAN_REASON_LEN);
    }

    #[test]
    fn full_store_evicts_oldest_inactive_and_rejects_all_active() {
        let now = Utc::now();
        let mut store = BanStore::with_max_bans(1);
        let expired = store
            .preview_manual_ban(
                "203.0.113.93",
                BanScope::AllNodes,
                Some(60),
                "old",
                now - Duration::minutes(5),
            )
            .unwrap()
            .0;
        store.commit_ban(expired);
        let (new_ban, evicted) = store
            .preview_manual_ban("203.0.113.94", BanScope::AllNodes, None, "new", now)
            .unwrap();
        assert_eq!(evicted.as_deref(), Some("203.0.113.93"));
        store.commit_ban_with_eviction(new_ban, evicted);
        assert!(store.get("203.0.113.93").is_none());
        assert!(matches!(
            store.preview_manual_ban("203.0.113.95", BanScope::AllNodes, None, "full", now),
            Err(BanError::CapacityFull(_))
        ));
    }

    #[test]
    fn active_manual_ban_never_narrows_lan_or_shortens_finite_ttl() {
        let now = Utc::now();
        let mut store = BanStore::default();

        let lan_manual = store
            .preview_manual_ban("192.168.1.50", BanScope::AllNodes, None, "manual lan", now)
            .unwrap()
            .0;
        store.commit_ban(lan_manual);
        assert!(store
            .preview_progressive_ban(
                "192.168.1.50",
                Some("local-pc".into()),
                NodeExposure::Private,
                &subnets(),
                BanSource::NodeLocal,
                Some(60),
                "local".into(),
                now + Duration::seconds(10),
            )
            .unwrap()
            .is_none());

        let finite_manual = store
            .preview_manual_ban(
                "203.0.113.96",
                BanScope::AllNodes,
                Some(7_200),
                "manual finite",
                now,
            )
            .unwrap()
            .0;
        store.commit_ban(finite_manual);
        assert!(store
            .preview_progressive_ban(
                "203.0.113.96",
                Some("public-pc".into()),
                NodeExposure::Public,
                &[],
                BanSource::NodeLocal,
                Some(60),
                "local".into(),
                now + Duration::seconds(10),
            )
            .unwrap()
            .is_none());

        let pub_prog = progressive(&store, "203.0.113.97", NodeExposure::Public, &[], None, now);
        assert_eq!(pub_prog.scope, BanScope::PublicNodes);
        assert_eq!(pub_prog.offense_count, 1);
        assert_eq!(pub_prog.expires_at, Some(now + Duration::seconds(300)));
        store.commit_ban(pub_prog);

        let (widened, evicted) = store
            .preview_progressive_ban(
                "203.0.113.97",
                Some("priv-pc".into()),
                NodeExposure::Private,
                &[],
                BanSource::Auto,
                None,
                "cross exposure".into(),
                now + Duration::seconds(10),
            )
            .unwrap()
            .unwrap();
        assert!(evicted.is_none());
        assert_eq!(widened.scope, BanScope::AllNodes);
        assert_eq!(widened.offense_count, 1);
        assert_eq!(widened.expires_at, Some(now + Duration::seconds(300)));
    }

    #[test]
    fn from_persisted_with_version_preserves_high_water_mark() {
        let now = Utc::now();
        let store = BanStore::default();
        let mut ban_v14 = store
            .preview_manual_ban("203.0.113.98", BanScope::PublicNodes, None, "old", now)
            .unwrap()
            .0;
        ban_v14.version = 14;
        let (reloaded, evicted) = BanStore::from_persisted_with_version(vec![ban_v14], 99);
        assert!(evicted.is_empty());
        let (next, _) = reloaded
            .preview_manual_ban("203.0.113.99", BanScope::PublicNodes, None, "next", now)
            .unwrap();
        assert_eq!(next.version, 100);
    }

    #[test]
    fn manual_ban_rejects_zero_and_extreme_durations_without_panicking() {
        let now = Utc::now();
        let store = BanStore::default();
        assert!(matches!(
            store.preview_manual_ban("203.0.113.80", BanScope::AllNodes, Some(0), "bad", now),
            Err(BanError::InvalidInput(_))
        ));
        assert!(matches!(
            store.preview_manual_ban(
                "203.0.113.80",
                BanScope::AllNodes,
                Some(u64::MAX),
                "bad",
                now,
            ),
            Err(BanError::InvalidInput(_))
        ));
        assert!(matches!(
            store.preview_progressive_ban(
                "203.0.113.80",
                None,
                NodeExposure::Public,
                &[],
                BanSource::NodeLocal,
                Some(u64::MAX),
                "bad".into(),
                now,
            ),
            Err(BanError::InvalidInput(_))
        ));
    }
}
