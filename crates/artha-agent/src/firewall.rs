use anyhow::{bail, Context, Result};
use artha_common::config::{EnforcementMode, NodeExposure};
use artha_common::{BanSource, BanSyncDelta};
use chrono::{DateTime, Utc};
use std::collections::BTreeMap;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::process::{Command, Stdio};

pub const MAX_NFT_TIMEOUT_SECS: i64 = 4_000_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IpPrefix {
    pub ip: IpAddr,
    pub prefix: u8,
}

impl IpPrefix {
    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        match (self.ip, ip) {
            (IpAddr::V4(network), IpAddr::V4(ip)) => {
                if self.prefix == 0 {
                    true
                } else {
                    let mask = u32::MAX << (32 - self.prefix);
                    u32::from(network) & mask == u32::from(ip) & mask
                }
            }
            (IpAddr::V6(network), IpAddr::V6(ip)) => {
                if self.prefix == 0 {
                    true
                } else {
                    let mask = u128::MAX << (128 - self.prefix);
                    u128::from(network) & mask == u128::from(ip) & mask
                }
            }
            _ => false,
        }
    }

    #[allow(clippy::wrong_self_convention)]
    pub fn to_cidr_string(&self) -> String {
        format!("{}/{}", self.ip, self.prefix)
    }
}

pub fn parse_ip_or_cidr(raw: &str) -> Result<IpPrefix> {
    let raw = raw.trim();
    if raw.is_empty() {
        bail!("entrada IP/CIDR vazia");
    }
    let mut parts = raw.split('/');
    let ip_text = parts.next().unwrap_or_default();
    let prefix_text = parts.next();
    if parts.next().is_some() {
        bail!("CIDR inválido: {raw}");
    }

    let parsed: IpAddr = ip_text
        .parse()
        .map_err(|_| anyhow::anyhow!("CIDR inválido: {raw}"))?;
    let canonical = parsed.to_canonical();

    let prefix = match (parsed, prefix_text) {
        (IpAddr::V4(_), None) => 32,
        (IpAddr::V6(_), None) => 128,
        (_, Some(text)) => {
            if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
                bail!("CIDR inválido: {raw}");
            }
            text.parse::<u16>()
                .map_err(|_| anyhow::anyhow!("CIDR inválido: {raw}"))?
        }
    } as u32;

    match (parsed, canonical) {
        (IpAddr::V6(_), IpAddr::V4(v4)) => {
            if !(96..=128).contains(&prefix) {
                bail!("prefixo IPv6 mapeado deve estar entre 96 e 128: {raw}");
            }
            let new_prefix = (prefix - 96) as u8;
            let value = u32::from(v4);
            let mask = if new_prefix == 0 {
                0
            } else {
                u32::MAX << (32 - new_prefix)
            };
            Ok(IpPrefix {
                ip: IpAddr::V4(Ipv4Addr::from(value & mask)),
                prefix: new_prefix,
            })
        }
        (IpAddr::V4(ip), _) => {
            if prefix > 32 {
                bail!("prefixo IPv4 inválido: {raw}");
            }
            let prefix = prefix as u8;
            let mask = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - prefix)
            };
            Ok(IpPrefix {
                ip: IpAddr::V4(Ipv4Addr::from(u32::from(ip) & mask)),
                prefix,
            })
        }
        (IpAddr::V6(ip), _) => {
            if prefix > 128 {
                bail!("prefixo IPv6 inválido: {raw}");
            }
            let prefix = prefix as u8;
            let mask = if prefix == 0 {
                0
            } else {
                u128::MAX << (128 - prefix)
            };
            Ok(IpPrefix {
                ip: IpAddr::V6(Ipv6Addr::from(u128::from(ip) & mask)),
                prefix,
            })
        }
    }
}

pub fn parse_resolv_conf_nameservers(contents: &str) -> Vec<IpAddr> {
    let mut result = Vec::new();
    for line in contents.lines() {
        let line = line.split(['#', ';']).next().unwrap_or_default();
        let mut fields = line.split_whitespace();
        if fields.next() != Some("nameserver") {
            continue;
        }
        let Some(raw) = fields.next() else {
            continue;
        };
        let raw = raw.split('%').next().unwrap_or(raw);
        if let Ok(mut ip) = raw.parse::<IpAddr>() {
            ip = ip.to_canonical();
            if !result.contains(&ip) {
                result.push(ip);
            }
        }
    }
    result
}

#[derive(Debug, Clone)]
pub struct AntiLockoutAllowlist {
    prefixes: Vec<IpPrefix>,
}

impl AntiLockoutAllowlist {
    pub fn from_resolv(
        local_ips: &[IpAddr],
        gateway_ip: Option<IpAddr>,
        resolv_contents: &str,
        hub_ips: &[IpAddr],
        user_allowlist: &[String],
    ) -> Result<Self> {
        let dns = parse_resolv_conf_nameservers(resolv_contents);
        Self::with_resolv(local_ips, gateway_ip, &dns, hub_ips, user_allowlist)
    }

    pub fn with_resolv(
        local_ips: &[IpAddr],
        gateway_ip: Option<IpAddr>,
        dns_ips: &[IpAddr],
        hub_ips: &[IpAddr],
        user_allowlist: &[String],
    ) -> Result<Self> {
        let mut prefixes = Vec::new();
        for raw in [
            "127.0.0.0/8",
            "::1/128",
            "0.0.0.0/32",
            "::/128",
            "169.254.0.0/16",
            "fe80::/10",
            "224.0.0.0/4",
            "ff00::/8",
            "100.64.0.0/10",
            "fd7a:115c:a1e0::/48",
            "173.245.48.0/20",
            "103.21.244.0/22",
            "103.22.200.0/22",
            "103.31.4.0/22",
            "141.101.64.0/18",
            "108.162.192.0/18",
            "190.93.240.0/20",
            "188.114.96.0/20",
            "197.234.240.0/22",
            "198.41.128.0/17",
            "162.158.0.0/15",
            "104.16.0.0/13",
            "104.24.0.0/14",
            "172.64.0.0/13",
            "131.0.72.0/22",
            "2400:cb00::/32",
            "2606:4700::/32",
            "2803:f800::/32",
            "2405:b500::/32",
            "2405:8100::/32",
            "2a06:98c0::/29",
            "2c0f:f248::/32",
        ] {
            prefixes.push(parse_ip_or_cidr(raw)?);
        }
        for ip in local_ips
            .iter()
            .chain(gateway_ip.iter())
            .chain(dns_ips)
            .chain(hub_ips)
        {
            let ip = ip.to_canonical();
            let prefix = match ip {
                IpAddr::V4(_) => 32,
                IpAddr::V6(_) => 128,
            };
            prefixes.push(IpPrefix { ip, prefix });
        }
        for raw in user_allowlist {
            prefixes.push(parse_ip_or_cidr(raw).with_context(|| {
                format!("entrada inválida na allowlist configurada pelo usuário: {raw}")
            })?);
        }
        prefixes.sort();
        prefixes.dedup();
        Ok(Self { prefixes })
    }

    pub fn is_protected(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        self.prefixes.iter().any(|prefix| prefix.contains(ip))
    }

    fn minimal(&self, v6: bool) -> Vec<String> {
        let mut result: Vec<IpPrefix> = self
            .prefixes
            .iter()
            .copied()
            .filter(|prefix| matches!(prefix.ip, IpAddr::V6(_)) == v6)
            .collect();
        result.sort();
        result.dedup();
        result.sort_by_key(|prefix| (prefix.prefix, prefix.ip));
        let mut minimal = Vec::new();
        for prefix in result {
            if !minimal
                .iter()
                .any(|wide: &IpPrefix| wide.contains(prefix.ip))
            {
                minimal.push(prefix);
            }
        }
        minimal.sort();
        minimal
            .into_iter()
            .map(|prefix| prefix.to_cidr_string())
            .collect()
    }

    pub fn minimal_v4_cidrs(&self) -> Vec<String> {
        self.minimal(false)
    }

    pub fn minimal_v6_cidrs(&self) -> Vec<String> {
        self.minimal(true)
    }
}

pub trait NftRunner: Send {
    fn run_script(&self, script: &str) -> Result<()>;
}

pub struct SystemNftRunner;

impl NftRunner for SystemNftRunner {
    fn run_script(&self, script: &str) -> Result<()> {
        let mut child = Command::new("nft")
            .arg("-f")
            .arg("-")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .context("falha ao executar nft")?;
        let write_result = if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(script.as_bytes())
                .context("falha ao enviar script para nft")
        } else {
            Err(anyhow::anyhow!("falha ao abrir stdin de nft"))
        };
        let output = child.wait_with_output().context("falha ao aguardar nft")?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            bail!("nft falhou: {}", stderr.trim());
        }
        write_result
    }
}

fn remaining_timeout_secs(exp: DateTime<Utc>, now: DateTime<Utc>) -> Option<i64> {
    let remaining = (exp - now).num_seconds();
    if remaining > 0 {
        Some(remaining.min(MAX_NFT_TIMEOUT_SECS))
    } else {
        None
    }
}

fn parse_single_host_ip(raw: &str) -> Result<IpAddr> {
    raw.trim()
        .parse::<IpAddr>()
        .map(|ip| ip.to_canonical())
        .map_err(|_| anyhow::anyhow!("IP inválido: {raw}"))
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EnforcementReport {
    pub applied: u64,
    pub removed: u64,
    pub skipped_allowlisted: u64,
    pub skipped_scope: u64,
    pub skipped_mode: u64,
    pub skipped_invalid: u64,
    pub ran_nft: bool,
}

pub trait BanEnforcer: Send {
    fn mode(&self) -> EnforcementMode;
    fn apply_delta(
        &mut self,
        delta: &BanSyncDelta,
        now: DateTime<Utc>,
    ) -> Result<EnforcementReport>;
    fn teardown(&mut self) -> Result<()>;
}

#[derive(Debug, Default)]
pub struct NoopEnforcer;

impl BanEnforcer for NoopEnforcer {
    fn mode(&self) -> EnforcementMode {
        EnforcementMode::Passive
    }
    fn apply_delta(
        &mut self,
        _delta: &BanSyncDelta,
        _now: DateTime<Utc>,
    ) -> Result<EnforcementReport> {
        Ok(EnforcementReport::default())
    }
    fn teardown(&mut self) -> Result<()> {
        Ok(())
    }
}

pub struct NftablesEnforcer<R: NftRunner> {
    mode: EnforcementMode,
    exposure: NodeExposure,
    subnets: Vec<String>,
    allowlist: AntiLockoutAllowlist,
    runner: R,
    enforced: BTreeMap<IpAddr, Option<DateTime<Utc>>>,
    initialized: bool,
}

impl<R: NftRunner> NftablesEnforcer<R> {
    pub fn new(
        mode: EnforcementMode,
        exposure: NodeExposure,
        subnets: Vec<String>,
        allowlist: AntiLockoutAllowlist,
        runner: R,
    ) -> Result<Self> {
        if mode == EnforcementMode::Passive {
            bail!("NftablesEnforcer rejeita modo passive");
        }
        let mut enforcer = Self {
            mode,
            exposure,
            subnets,
            allowlist,
            runner,
            enforced: BTreeMap::new(),
            initialized: false,
        };
        enforcer.bootstrap()?;
        Ok(enforcer)
    }

    fn bootstrap(&mut self) -> Result<()> {
        let mut script = String::from(
            "add table inet artha\n\
add set inet artha allowlist_v4 { type ipv4_addr; flags interval; auto-merge; }\n\
add set inet artha allowlist_v6 { type ipv6_addr; flags interval; auto-merge; }\n\
add set inet artha blocked_v4 { type ipv4_addr; flags timeout; }\n\
add set inet artha blocked_v6 { type ipv6_addr; flags timeout; }\n\
flush set inet artha blocked_v4\n\
flush set inet artha blocked_v6\n\
add chain inet artha input { type filter hook input priority -10; policy accept; }\n\
flush chain inet artha input\n\
add rule inet artha input iifname \"lo\" accept\n\
add rule inet artha input ip saddr @allowlist_v4 accept\n\
add rule inet artha input ip6 saddr @allowlist_v6 accept\n\
add rule inet artha input ip saddr @blocked_v4 drop\n\
add rule inet artha input ip6 saddr @blocked_v6 drop\n",
        );
        append_flush_and_elements(
            &mut script,
            "allowlist_v4",
            &self.allowlist.minimal_v4_cidrs(),
        );
        append_flush_and_elements(
            &mut script,
            "allowlist_v6",
            &self.allowlist.minimal_v6_cidrs(),
        );
        self.runner.run_script(&script)?;
        self.initialized = true;
        Ok(())
    }
}

fn append_flush_and_elements(script: &mut String, set_name: &str, cidrs: &[String]) {
    if cidrs.is_empty() {
        return;
    }
    script.push_str(&format!("flush set inet artha {set_name}\n"));
    for chunk in cidrs.chunks(256) {
        script.push_str(&format!(
            "add element inet artha {set_name} {{ {} }}\n",
            chunk.join(", ")
        ));
    }
}

impl<R: NftRunner> BanEnforcer for NftablesEnforcer<R> {
    fn mode(&self) -> EnforcementMode {
        self.mode
    }

    fn apply_delta(
        &mut self,
        delta: &BanSyncDelta,
        now: DateTime<Utc>,
    ) -> Result<EnforcementReport> {
        let mut report = EnforcementReport::default();
        let mut candidate = if delta.full_sync {
            BTreeMap::new()
        } else {
            self.enforced.clone()
        };

        if !delta.full_sync {
            candidate.retain(|_, expires| {
                expires.is_none_or(|exp| remaining_timeout_secs(exp, now).is_some())
            });
        }
        for raw in &delta.revoked_ips {
            if let Ok(ip) = parse_single_host_ip(raw) {
                candidate.remove(&ip);
            }
        }

        for ban in &delta.bans {
            let ip = match parse_single_host_ip(&ban.ip) {
                Ok(ip) => ip,
                Err(_) => {
                    tracing::warn!("BanSync com IP inválido ignorado: {}", ban.ip);
                    report.skipped_invalid += 1;
                    continue;
                }
            };
            if !ban.active
                || ban
                    .expires_at
                    .is_some_and(|exp| remaining_timeout_secs(exp, now).is_none())
            {
                candidate.remove(&ip);
                continue;
            }
            if !ban.scope.applies_to(self.exposure, &self.subnets) {
                candidate.remove(&ip);
                report.skipped_scope += 1;
                continue;
            }
            if self.mode == EnforcementMode::Manual && ban.source != BanSource::Manual {
                candidate.remove(&ip);
                report.skipped_mode += 1;
                continue;
            }
            if self.allowlist.is_protected(ip) {
                tracing::warn!("BanSync ignorou IP protegido pela allowlist: {ip}");
                candidate.remove(&ip);
                report.skipped_allowlisted += 1;
                continue;
            }
            candidate.insert(ip, ban.expires_at);
        }

        candidate.retain(|_, expires| {
            expires.is_none_or(|exp| remaining_timeout_secs(exp, now).is_some())
        });
        if candidate == self.enforced {
            return Ok(report);
        }

        let mut script =
            String::from("flush set inet artha blocked_v4\nflush set inet artha blocked_v6\n");
        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        for (ip, exp) in &candidate {
            let element = match exp {
                Some(exp) => {
                    let Some(remaining) = remaining_timeout_secs(*exp, now) else {
                        continue;
                    };
                    format!("{ip} timeout {remaining}s")
                }
                None => ip.to_string(),
            };
            match ip {
                IpAddr::V4(_) => v4.push(element),
                IpAddr::V6(_) => v6.push(element),
            }
        }
        for (set_name, elements) in [("blocked_v4", v4), ("blocked_v6", v6)] {
            for chunk in elements.chunks(256) {
                script.push_str(&format!(
                    "add element inet artha {set_name} {{ {} }}\n",
                    chunk.join(", ")
                ));
            }
        }

        self.runner.run_script(&script)?;
        report.ran_nft = true;
        report.applied = candidate.len() as u64;
        report.removed = self
            .enforced
            .keys()
            .filter(|ip| !candidate.contains_key(*ip))
            .count() as u64;
        self.enforced = candidate;
        Ok(report)
    }

    fn teardown(&mut self) -> Result<()> {
        if self.initialized {
            self.runner.run_script("delete table inet artha\n")?;
            self.initialized = false;
        }
        self.enforced.clear();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use artha_common::{BanScope, BanSyncDelta, NetworkBan};
    use std::sync::{Arc, Mutex};

    #[derive(Clone, Default)]
    struct MockRunner {
        scripts: Arc<Mutex<Vec<String>>>,
        fail: Arc<Mutex<bool>>,
    }

    impl NftRunner for MockRunner {
        fn run_script(&self, script: &str) -> Result<()> {
            self.scripts.lock().unwrap().push(script.to_string());
            if *self.fail.lock().unwrap() {
                bail!("nft mock failure");
            }
            Ok(())
        }
    }

    fn ban(
        ip: &str,
        source: BanSource,
        scope: BanScope,
        expires_at: Option<DateTime<Utc>>,
    ) -> NetworkBan {
        NetworkBan {
            ip: ip.to_string(),
            scope,
            source,
            reason: "test".into(),
            offense_count: 1,
            created_at: Utc::now(),
            updated_at: Utc::now(),
            expires_at,
            active: true,
            version: 1,
            origin_device_id: None,
        }
    }

    #[test]
    fn allowlist_protects_system_ranges_and_mapped_ipv6() {
        let allow = AntiLockoutAllowlist::from_resolv(
            &["192.168.1.8".parse().unwrap()],
            Some("192.168.1.1".parse().unwrap()),
            "nameserver 1.1.1.1\nnameserver 2001:4860:4860::8888%lan",
            &["203.0.113.53".parse().unwrap()],
            &[
                "10.20.0.0/16".to_string(),
                "::ffff:127.0.0.1/128".to_string(),
            ],
        )
        .unwrap();
        for raw in [
            "127.0.0.1",
            "0.0.0.0",
            "169.254.1.1",
            "224.0.0.1",
            "ff02::1",
            "::1",
            "192.168.1.8",
            "192.168.1.1",
            "1.1.1.1",
            "100.64.0.1",
            "fd7a:115c:a1e0::1",
            "104.16.1.1",
            "2400:cb00::1",
            "203.0.113.53",
            "10.20.30.40",
            "::ffff:127.0.0.1",
            "::ffff:100.64.0.1",
            "::ffff:104.16.0.1",
        ] {
            assert!(
                allow.is_protected(raw.parse().unwrap()),
                "not protected: {raw}"
            );
        }
        assert!(AntiLockoutAllowlist::from_resolv(
            &[],
            None,
            "",
            &[],
            &["definitely-invalid".to_string()],
        )
        .is_err());
    }

    #[test]
    fn minimal_cidrs_remove_duplicates_and_subnets() {
        let allow = AntiLockoutAllowlist::with_resolv(
            &[],
            None,
            &[],
            &[],
            &[
                "10.0.0.0/8".into(),
                "10.1.0.0/16".into(),
                "10.0.0.1/32".into(),
                "10.0.0.0/8".into(),
                "2001:db8::/32".into(),
                "2001:db8::1/128".into(),
            ],
        )
        .unwrap();
        let v4 = allow.minimal_v4_cidrs();
        assert!(v4.contains(&"10.0.0.0/8".to_string()));
        assert!(!v4.contains(&"10.1.0.0/16".to_string()));
        assert!(!v4.contains(&"10.0.0.1/32".to_string()));
        let v6 = allow.minimal_v6_cidrs();
        assert!(v6.contains(&"2001:db8::/32".to_string()));
        assert!(!v6.contains(&"2001:db8::1/128".to_string()));
    }

    #[test]
    fn bootstrap_contains_isolated_table_and_rule_order() {
        let runner = MockRunner::default();
        let allow = AntiLockoutAllowlist::with_resolv(&[], None, &[], &[], &[]).unwrap();
        let _ = NftablesEnforcer::new(
            EnforcementMode::Manual,
            NodeExposure::Public,
            vec![],
            allow,
            runner.clone(),
        )
        .unwrap();
        let script = runner.scripts.lock().unwrap()[0].clone();
        assert!(script.contains("table inet artha"));
        assert!(script.contains("policy accept"));
        assert!(script.contains("iifname \"lo\" accept"));
        assert!(script.find("@allowlist_v4").unwrap() < script.find("@blocked_v4").unwrap());
        assert!(script.find("@allowlist_v6").unwrap() < script.find("@blocked_v6").unwrap());
    }

    #[test]
    fn noop_enforcer_never_calls_nft() {
        let mut enforcer = NoopEnforcer;
        let delta = BanSyncDelta {
            version: 1,
            bans: vec![ban(
                "203.0.113.1",
                BanSource::Auto,
                BanScope::AllNodes,
                None,
            )],
            revoked_ips: vec![],
            full_sync: true,
        };
        let report = enforcer.apply_delta(&delta, Utc::now()).unwrap();
        assert_eq!(report, EnforcementReport::default());
        assert_eq!(enforcer.mode(), EnforcementMode::Passive);
    }

    #[test]
    fn manual_applies_only_manual_and_auto_applies_sources() {
        let runner = MockRunner::default();
        let allow = AntiLockoutAllowlist::with_resolv(&[], None, &[], &[], &[]).unwrap();
        let mut manual = NftablesEnforcer::new(
            EnforcementMode::Manual,
            NodeExposure::Public,
            vec![],
            allow.clone(),
            runner.clone(),
        )
        .unwrap();
        let now = Utc::now();
        let delta = BanSyncDelta {
            version: 2,
            bans: vec![
                ban("203.0.113.10", BanSource::Manual, BanScope::AllNodes, None),
                ban("203.0.113.11", BanSource::Auto, BanScope::AllNodes, None),
                ban(
                    "203.0.113.12",
                    BanSource::NodeLocal,
                    BanScope::AllNodes,
                    None,
                ),
            ],
            revoked_ips: vec![],
            full_sync: true,
        };
        let report = manual.apply_delta(&delta, now).unwrap();
        assert_eq!(report.skipped_mode, 2);
        assert!(runner
            .scripts
            .lock()
            .unwrap()
            .last()
            .unwrap()
            .contains("203.0.113.10"));

        let mut auto = NftablesEnforcer::new(
            EnforcementMode::Auto,
            NodeExposure::Public,
            vec![],
            allow,
            runner.clone(),
        )
        .unwrap();
        let report = auto.apply_delta(&delta, now).unwrap();
        assert_eq!(report.skipped_mode, 0);
    }

    #[test]
    fn timeout_clamp_revocation_full_sync_and_runner_failure() {
        let runner = MockRunner::default();
        let allow = AntiLockoutAllowlist::with_resolv(&[], None, &[], &[], &[]).unwrap();
        let mut enforcer = NftablesEnforcer::new(
            EnforcementMode::Auto,
            NodeExposure::Public,
            vec![],
            allow,
            runner.clone(),
        )
        .unwrap();
        let now = Utc::now();
        let future = now + chrono::Duration::seconds(MAX_NFT_TIMEOUT_SECS + 100);
        let delta = BanSyncDelta {
            version: 3,
            bans: vec![ban(
                "203.0.113.20",
                BanSource::Auto,
                BanScope::AllNodes,
                Some(future),
            )],
            revoked_ips: vec![],
            full_sync: true,
        };
        enforcer.apply_delta(&delta, now).unwrap();
        let script = runner.scripts.lock().unwrap().last().unwrap().clone();
        assert!(script.contains(&format!("timeout {MAX_NFT_TIMEOUT_SECS}s")));

        let revoke = BanSyncDelta {
            version: 4,
            bans: vec![],
            revoked_ips: vec!["203.0.113.20".into()],
            full_sync: false,
        };
        enforcer.apply_delta(&revoke, now).unwrap();

        *runner.fail.lock().unwrap() = true;
        let failed = BanSyncDelta {
            version: 5,
            bans: vec![ban(
                "203.0.113.21",
                BanSource::Auto,
                BanScope::AllNodes,
                None,
            )],
            revoked_ips: vec![],
            full_sync: true,
        };
        assert!(enforcer.apply_delta(&failed, now).is_err());
        assert!(!enforcer
            .enforced
            .contains_key(&"203.0.113.21".parse().unwrap()));

        // Recovering runner succeeds; ban indefinido omite timeout; delta repetido e no-op.
        *runner.fail.lock().unwrap() = false;
        let applied = enforcer.apply_delta(&failed, now).unwrap();
        assert!(applied.ran_nft);
        let script = runner.scripts.lock().unwrap().last().unwrap().clone();
        let line = script
            .lines()
            .find(|l| l.starts_with("add element inet artha blocked_v4"))
            .unwrap();
        assert!(line.contains("203.0.113.21"));
        assert!(!line.contains("timeout"));

        let calls_before = runner.scripts.lock().unwrap().len();
        let noop = enforcer.apply_delta(&failed, now).unwrap();
        assert!(!noop.ran_nft);
        assert_eq!(runner.scripts.lock().unwrap().len(), calls_before);

        // Passive rejected, CIDR rejected in BanSync, scope mismatch ignored, teardown once.
        let allow_passive = AntiLockoutAllowlist::with_resolv(&[], None, &[], &[], &[]).unwrap();
        assert!(NftablesEnforcer::new(
            EnforcementMode::Passive,
            NodeExposure::Public,
            vec![],
            allow_passive.clone(),
            runner.clone(),
        )
        .is_err());

        let mut priv_enforcer = NftablesEnforcer::new(
            EnforcementMode::Auto,
            NodeExposure::Private,
            vec![],
            allow_passive,
            runner.clone(),
        )
        .unwrap();
        let edge_delta = BanSyncDelta {
            version: 6,
            bans: vec![
                ban("203.0.113.5/24", BanSource::Auto, BanScope::AllNodes, None),
                ban("203.0.113.30", BanSource::Auto, BanScope::PublicNodes, None),
            ],
            revoked_ips: vec![],
            full_sync: true,
        };
        let edge_report = priv_enforcer.apply_delta(&edge_delta, now).unwrap();
        assert_eq!(edge_report.skipped_invalid, 1);
        assert_eq!(edge_report.skipped_scope, 1);
        assert!(!edge_report.ran_nft);

        let before_td = runner.scripts.lock().unwrap().len();
        priv_enforcer.teardown().unwrap();
        priv_enforcer.teardown().unwrap();
        assert_eq!(runner.scripts.lock().unwrap().len(), before_td + 1);
        assert_eq!(
            runner.scripts.lock().unwrap().last().unwrap(),
            "delete table inet artha\n"
        );
    }
}
