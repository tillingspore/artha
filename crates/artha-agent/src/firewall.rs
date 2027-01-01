use anyhow::{bail, Context, Result};
use artha_common::config::{EnforcementMode, NodeExposure};
use artha_common::{BanSource, BanSyncDelta};
use chrono::{DateTime, Utc};
use std::collections::BTreeMap;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::process::{Command, Stdio};

pub const MAX_NFT_TIMEOUT_SECS: i64 = 4_000_000;
const CLAMP_RENEW_THRESHOLD_SECS: i64 = MAX_NFT_TIMEOUT_SECS / 2;
const TABLE_RECONCILE_INTERVAL_SECS: i64 = 300;

pub const TEARDOWN_SCRIPT: &str = "add table inet artha\ndelete table inet artha\n";

#[cfg(target_os = "linux")]
const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;
#[cfg(target_os = "linux")]
const CAP_NET_ADMIN_BIT: u32 = 12;

#[cfg(target_os = "linux")]
#[repr(C)]
struct CapUserHeader {
    version: u32,
    pid: i32,
}

#[cfg(target_os = "linux")]
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct CapUserData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

/// Returns the new inheritable mask with `CAP_NET_ADMIN` (bit 12) set only when
/// it is present in the permitted set. It never sets `CAP_NET_RAW` (bit 13).
#[cfg(target_os = "linux")]
fn enable_cap_net_admin_inheritable(permitted_low: u32, inheritable_low: u32) -> Option<u32> {
    if (permitted_low & (1 << CAP_NET_ADMIN_BIT)) != 0 {
        Some(inheritable_low | (1 << CAP_NET_ADMIN_BIT))
    } else {
        None
    }
}

/// Async-signal-safe, stack-allocated helper used in `pre_exec` to raise
/// `CAP_NET_ADMIN` as an ambient capability for the `nft` child process.
/// Any failure is ignored so `nft` can run and report its own error.
#[cfg(target_os = "linux")]
fn raise_cap_net_admin_ambient() {
    let mut hdr = CapUserHeader {
        version: LINUX_CAPABILITY_VERSION_3,
        pid: 0,
    };
    let mut data = [CapUserData::default(); 2];
    let rc = unsafe {
        libc::syscall(
            libc::SYS_capget,
            &mut hdr as *mut CapUserHeader,
            data.as_mut_ptr(),
        )
    };
    if rc != 0 {
        return;
    }
    let Some(new_inheritable) =
        enable_cap_net_admin_inheritable(data[0].permitted, data[0].inheritable)
    else {
        return;
    };
    data[0].inheritable = new_inheritable;
    let rc = unsafe {
        libc::syscall(
            libc::SYS_capset,
            &hdr as *const CapUserHeader,
            data.as_ptr(),
        )
    };
    if rc == 0 {
        unsafe {
            libc::prctl(
                libc::PR_CAP_AMBIENT,
                libc::PR_CAP_AMBIENT_RAISE as libc::c_ulong,
                CAP_NET_ADMIN_BIT as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
            );
        }
    }
}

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
    #[allow(dead_code)]
    pub fn from_resolv(
        local_ips: &[IpAddr],
        gateway_ip: Option<IpAddr>,
        resolv_contents: &str,
        hub_ips: &[IpAddr],
        user_allowlist: &[String],
    ) -> Result<Self> {
        Self::from_resolv_sources(
            local_ips,
            gateway_ip,
            &[resolv_contents],
            hub_ips,
            user_allowlist,
        )
    }

    pub fn from_resolv_sources(
        local_ips: &[IpAddr],
        gateway_ip: Option<IpAddr>,
        resolv_sources: &[&str],
        hub_ips: &[IpAddr],
        user_allowlist: &[String],
    ) -> Result<Self> {
        let mut dns = Vec::new();
        for contents in resolv_sources {
            for ip in parse_resolv_conf_nameservers(contents) {
                if !dns.contains(&ip) {
                    dns.push(ip);
                }
            }
        }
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

pub const TRUSTED_NFT_PATHS: &[&str] = &["/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft", "/bin/nft"];

#[cfg(unix)]
fn is_trusted_executable_meta(is_file: bool, uid: u32, mode: u32) -> bool {
    is_file && uid == 0 && (mode & 0o022) == 0 && (mode & 0o111) != 0
}

#[cfg(unix)]
fn is_trusted_dir_meta(is_dir: bool, uid: u32, mode: u32) -> bool {
    is_dir && uid == 0 && (mode & 0o022) == 0
}

#[cfg(unix)]
fn validate_trusted_ancestors(path: &std::path::Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    if !path.is_absolute() {
        return false;
    }
    for dir in path.ancestors().skip(1) {
        let Ok(meta) = std::fs::metadata(dir) else {
            return false;
        };
        if !is_trusted_dir_meta(meta.is_dir(), meta.uid(), meta.mode()) {
            return false;
        }
    }
    true
}

fn open_trusted_executable(candidates: &[&str]) -> Result<(std::fs::File, std::path::PathBuf)> {
    for candidate in candidates {
        let path = std::path::Path::new(candidate);
        if !path.is_absolute() {
            continue;
        }
        #[cfg(unix)]
        if !validate_trusted_ancestors(path) {
            continue;
        }
        let Ok(canonical) = std::fs::canonicalize(path) else {
            continue;
        };
        #[cfg(unix)]
        if !validate_trusted_ancestors(&canonical) {
            continue;
        }
        let Ok(file) = std::fs::File::open(&canonical) else {
            continue;
        };
        let Ok(meta) = file.metadata() else {
            continue;
        };
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if is_trusted_executable_meta(meta.is_file(), meta.uid(), meta.mode()) {
                return Ok((file, canonical));
            }
        }
        #[cfg(not(unix))]
        {
            if meta.is_file() {
                return Ok((file, canonical));
            }
        }
    }
    bail!("nenhum binário nft confiável (root, não gravável por grupo/outros, ancestrais protegidos) encontrado em {candidates:?}")
}

pub struct SystemNftRunner;

impl NftRunner for SystemNftRunner {
    fn run_script(&self, script: &str) -> Result<()> {
        let (pinned_file, canonical_path) = open_trusted_executable(TRUSTED_NFT_PATHS)?;
        #[cfg(target_os = "linux")]
        let exec_path = {
            use std::os::fd::AsRawFd;
            std::path::PathBuf::from(format!("/proc/self/fd/{}", pinned_file.as_raw_fd()))
        };
        #[cfg(not(target_os = "linux"))]
        let exec_path = canonical_path.clone();

        let mut cmd = Command::new(&exec_path);
        cmd.env_clear()
            .arg("-f")
            .arg("-")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::process::CommandExt;
            unsafe {
                cmd.pre_exec(|| {
                    raise_cap_net_admin_ambient();
                    Ok(())
                });
            }
        }
        let mut child = cmd
            .spawn()
            .with_context(|| format!("falha ao executar {}", canonical_path.display()))?;
        drop(pinned_file);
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

pub fn flush_artha_table<R: NftRunner>(runner: &R) -> Result<()> {
    runner.run_script(TEARDOWN_SCRIPT)
}

pub trait BanEnforcer: Send {
    fn mode(&self) -> EnforcementMode;
    fn apply_delta(
        &mut self,
        delta: &BanSyncDelta,
        now: DateTime<Utc>,
    ) -> Result<EnforcementReport>;
    fn refresh_context(
        &mut self,
        exposure: NodeExposure,
        subnets: Vec<String>,
        allowlist: AntiLockoutAllowlist,
        now: DateTime<Utc>,
    ) -> Result<bool>;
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
    fn refresh_context(
        &mut self,
        _exposure: NodeExposure,
        _subnets: Vec<String>,
        _allowlist: AntiLockoutAllowlist,
        _now: DateTime<Utc>,
    ) -> Result<bool> {
        Ok(false)
    }
    fn teardown(&mut self) -> Result<()> {
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct EnforcedEntry {
    scope: artha_common::BanScope,
    expires_at: Option<DateTime<Utc>>,
    kernel_expires_at: Option<DateTime<Utc>>,
}

pub struct NftablesEnforcer<R: NftRunner> {
    mode: EnforcementMode,
    exposure: NodeExposure,
    subnets: Vec<String>,
    allowlist: AntiLockoutAllowlist,
    runner: R,
    enforced: BTreeMap<IpAddr, EnforcedEntry>,
    initialized: bool,
    last_reconciled_at: DateTime<Utc>,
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
            last_reconciled_at: Utc::now(),
        };
        enforcer.bootstrap()?;
        Ok(enforcer)
    }

    fn bootstrap(&mut self) -> Result<()> {
        let now = Utc::now();
        let mut script = build_table_and_allowlist_script(&self.allowlist);
        script.push_str(&build_blocked_sets_script(&self.enforced, now));
        self.runner.run_script(&script)?;
        self.initialized = true;
        self.last_reconciled_at = now;
        Ok(())
    }
}

pub fn build_table_and_allowlist_script(allowlist: &AntiLockoutAllowlist) -> String {
    let mut script = String::from(
        "add table inet artha\n\
add set inet artha allowlist_v4 { type ipv4_addr; flags interval; auto-merge; }\n\
add set inet artha allowlist_v6 { type ipv6_addr; flags interval; auto-merge; }\n\
add set inet artha blocked_v4 { type ipv4_addr; flags timeout; }\n\
add set inet artha blocked_v6 { type ipv6_addr; flags timeout; }\n\
add chain inet artha input { type filter hook input priority -10; policy accept; }\n\
flush chain inet artha input\n\
add rule inet artha input iifname \"lo\" accept\n\
add rule inet artha input ip saddr @allowlist_v4 accept\n\
add rule inet artha input ip6 saddr @allowlist_v6 accept\n\
add rule inet artha input ct state established,related accept\n\
add rule inet artha input ip saddr @blocked_v4 drop\n\
add rule inet artha input ip6 saddr @blocked_v6 drop\n",
    );
    append_flush_and_elements(&mut script, "allowlist_v4", &allowlist.minimal_v4_cidrs());
    append_flush_and_elements(&mut script, "allowlist_v6", &allowlist.minimal_v6_cidrs());
    script
}

fn build_blocked_sets_script(
    enforced: &BTreeMap<IpAddr, EnforcedEntry>,
    now: DateTime<Utc>,
) -> String {
    let mut script =
        String::from("flush set inet artha blocked_v4\nflush set inet artha blocked_v6\n");
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for (ip, entry) in enforced {
        let element = match entry.expires_at {
            Some(exp) => {
                let Some(remaining) = remaining_timeout_secs(exp, now) else {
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
    script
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
            candidate.retain(|_, entry| {
                entry
                    .expires_at
                    .is_none_or(|exp| remaining_timeout_secs(exp, now).is_some())
            });
        }
        for raw in &delta.revoked_ips {
            if let Ok(ip) = parse_single_host_ip(raw) {
                candidate.remove(&ip);
            }
        }

        let mut force_apply = false;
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
            let expires = ban.expires_at;
            if let Some(existing) = candidate.get(&ip) {
                if existing.expires_at == expires && existing.scope == ban.scope {
                    continue;
                }
            }
            let kernel_expires_at = expires
                .and_then(|exp| remaining_timeout_secs(exp, now))
                .map(|remaining| now + chrono::Duration::seconds(remaining));
            candidate.insert(
                ip,
                EnforcedEntry {
                    scope: ban.scope.clone(),
                    expires_at: expires,
                    kernel_expires_at,
                },
            );
        }

        candidate.retain(|_, entry| {
            entry
                .expires_at
                .is_none_or(|exp| remaining_timeout_secs(exp, now).is_some())
        });
        for entry in candidate.values_mut() {
            if let (Some(ban_exp), Some(kernel_exp)) = (entry.expires_at, entry.kernel_expires_at) {
                let remaining_kernel = (kernel_exp - now).num_seconds();
                if ban_exp > kernel_exp && remaining_kernel <= CLAMP_RENEW_THRESHOLD_SECS {
                    let remaining =
                        remaining_timeout_secs(ban_exp, now).unwrap_or(MAX_NFT_TIMEOUT_SECS);
                    entry.kernel_expires_at = Some(now + chrono::Duration::seconds(remaining));
                    force_apply = true;
                }
            }
        }
        let needs_periodic_reconcile =
            (now - self.last_reconciled_at).num_seconds() >= TABLE_RECONCILE_INTERVAL_SECS;
        if !delta.full_sync
            && !needs_periodic_reconcile
            && !force_apply
            && candidate == self.enforced
        {
            return Ok(report);
        }

        let blocked_script = build_blocked_sets_script(&candidate, now);
        if delta.full_sync || needs_periodic_reconcile {
            let mut script = build_table_and_allowlist_script(&self.allowlist);
            script.push_str(&blocked_script);
            self.runner.run_script(&script)?;
            self.last_reconciled_at = now;
        } else if self.runner.run_script(&blocked_script).is_err() {
            tracing::warn!(
                "Falha ao atualizar sets bloqueados; reaplicando tabela e allowlist completas"
            );
            let mut script = build_table_and_allowlist_script(&self.allowlist);
            script.push_str(&blocked_script);
            self.runner.run_script(&script)?;
            self.last_reconciled_at = now;
        }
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

    fn refresh_context(
        &mut self,
        exposure: NodeExposure,
        subnets: Vec<String>,
        allowlist: AntiLockoutAllowlist,
        now: DateTime<Utc>,
    ) -> Result<bool> {
        let mut candidate = BTreeMap::new();
        for (ip, entry) in &self.enforced {
            if !entry.scope.applies_to(exposure, &subnets) || allowlist.is_protected(*ip) {
                continue;
            }
            let Some(exp) = entry.expires_at else {
                candidate.insert(*ip, entry.clone());
                continue;
            };
            let Some(remaining) = remaining_timeout_secs(exp, now) else {
                continue;
            };
            candidate.insert(
                *ip,
                EnforcedEntry {
                    scope: entry.scope.clone(),
                    expires_at: Some(exp),
                    kernel_expires_at: Some(now + chrono::Duration::seconds(remaining)),
                },
            );
        }
        let mut script = build_table_and_allowlist_script(&allowlist);
        script.push_str(&build_blocked_sets_script(&candidate, now));
        self.runner.run_script(&script)?;
        let scope_changed = self.exposure != exposure || self.subnets != subnets;
        self.exposure = exposure;
        self.subnets = subnets;
        self.allowlist = allowlist;
        self.enforced = candidate;
        self.initialized = true;
        self.last_reconciled_at = now;
        Ok(scope_changed)
    }

    fn teardown(&mut self) -> Result<()> {
        if self.initialized {
            self.runner.run_script(TEARDOWN_SCRIPT)?;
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
        let allow_v6 = script.find("@allowlist_v6").unwrap();
        let established = script.find("ct state established,related accept").unwrap();
        let blocked_v4 = script.find("@blocked_v4").unwrap();
        assert!(allow_v6 < established && established < blocked_v4);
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
        let mut incremental_same = failed.clone();
        incremental_same.full_sync = false;
        let noop = enforcer.apply_delta(&incremental_same, now).unwrap();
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
        assert!(edge_report.ran_nft);

        let before_td = runner.scripts.lock().unwrap().len();
        priv_enforcer.teardown().unwrap();
        priv_enforcer.teardown().unwrap();
        assert_eq!(runner.scripts.lock().unwrap().len(), before_td + 1);
        assert_eq!(
            runner.scripts.lock().unwrap().last().unwrap(),
            TEARDOWN_SCRIPT
        );
    }

    #[test]
    fn cap_net_admin_inheritable_only_sets_bit_12_when_permitted() {
        let cap_net_admin = 1u32 << 12;
        let cap_net_raw = 1u32 << 13;
        assert_eq!(
            enable_cap_net_admin_inheritable(cap_net_admin, 0),
            Some(cap_net_admin)
        );
        assert_eq!(
            enable_cap_net_admin_inheritable(cap_net_admin | cap_net_raw, 0),
            Some(cap_net_admin)
        );
        assert_eq!(enable_cap_net_admin_inheritable(0, 0), None);
        assert_eq!(enable_cap_net_admin_inheritable(cap_net_raw, 0), None);
        let result = enable_cap_net_admin_inheritable(cap_net_raw | cap_net_admin, 0).unwrap();
        assert_eq!(result & cap_net_admin, cap_net_admin);
        assert_eq!(result & cap_net_raw, 0);
    }

    #[cfg(unix)]
    #[test]
    fn trusted_executable_meta_requires_root_owned_non_writable_executable() {
        assert!(is_trusted_executable_meta(true, 0, 0o100_755));
        assert!(!is_trusted_executable_meta(true, 1000, 0o100_755));
        assert!(!is_trusted_executable_meta(true, 0, 0o100_775));
        assert!(!is_trusted_executable_meta(true, 0, 0o100_757));
        assert!(!is_trusted_executable_meta(true, 0, 0o100_644));
        assert!(!is_trusted_executable_meta(false, 0, 0o040_755));
    }

    #[cfg(unix)]
    #[test]
    fn trusted_dir_meta_requires_root_owned_non_writable_directory() {
        assert!(is_trusted_dir_meta(true, 0, 0o040_755));
        assert!(!is_trusted_dir_meta(true, 1000, 0o040_755));
        assert!(!is_trusted_dir_meta(true, 0, 0o040_775));
        assert!(!is_trusted_dir_meta(true, 0, 0o040_757));
        assert!(!is_trusted_dir_meta(false, 0, 0o100_755));
    }

    #[test]
    fn open_trusted_executable_rejects_untrusted_or_missing() {
        assert!(open_trusted_executable(&["/nonexistent/artha/nft"]).is_err());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir = std::env::temp_dir().join(format!("artha-nft-test-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir(&dir).unwrap();
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();

            let writable = dir.join("nft-writable");
            std::fs::write(&writable, "#!/bin/sh\n").unwrap();
            std::fs::set_permissions(&writable, std::fs::Permissions::from_mode(0o777)).unwrap();
            let non_exec = dir.join("nft-non-exec");
            std::fs::write(&non_exec, "#!/bin/sh\n").unwrap();
            std::fs::set_permissions(&non_exec, std::fs::Permissions::from_mode(0o644)).unwrap();

            let res_writable = open_trusted_executable(&[writable.to_str().unwrap()]);
            let res_non_exec = open_trusted_executable(&[non_exec.to_str().unwrap()]);
            let _ = std::fs::remove_dir_all(&dir);
            assert!(res_writable.is_err());
            assert!(res_non_exec.is_err());
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn raise_cap_net_admin_ambient_child_cap_status() {
        use std::os::fd::AsRawFd;
        use std::os::unix::process::CommandExt;

        let parse_cap = |status: &str, key: &str| -> u64 {
            let line = status
                .lines()
                .find(|l| l.starts_with(key))
                .unwrap_or_else(|| panic!("missing {key}"));
            let hex = line.split_whitespace().nth(1).unwrap();
            u64::from_str_radix(hex, 16).unwrap()
        };

        let parent_status = std::fs::read_to_string("/proc/self/status").unwrap();
        let parent_cap_prm = parse_cap(&parent_status, "CapPrm:");

        let (pinned_cat, _) =
            open_trusted_executable(&["/usr/bin/cat", "/bin/cat"]).expect("trusted cat binary");
        let exec_path = format!("/proc/self/fd/{}", pinned_cat.as_raw_fd());
        let output = unsafe {
            Command::new(&exec_path)
                .arg("/proc/self/status")
                .env_clear()
                .pre_exec(|| {
                    raise_cap_net_admin_ambient();
                    Ok(())
                })
                .output()
                .unwrap()
        };
        drop(pinned_cat);
        assert!(output.status.success());
        let status = String::from_utf8(output.stdout).unwrap();
        let cap_eff = parse_cap(&status, "CapEff:");
        let cap_amb = parse_cap(&status, "CapAmb:");
        let admin = 1u64 << CAP_NET_ADMIN_BIT;
        let raw = 1u64 << 13;
        assert_eq!(cap_amb & raw, 0, "must never raise CAP_NET_RAW ambient");
        if (parent_cap_prm & admin) != 0 {
            assert_eq!(cap_amb & admin, admin);
            assert_eq!(cap_eff & admin, admin);
        } else {
            assert_eq!(cap_amb & admin, 0);
        }
    }

    #[test]
    fn teardown_and_flush_use_idempotent_script() {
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
        enforcer.teardown().unwrap();
        assert_eq!(
            runner.scripts.lock().unwrap().last().unwrap(),
            "add table inet artha\ndelete table inet artha\n"
        );
        flush_artha_table(&runner).unwrap();
        assert_eq!(
            runner.scripts.lock().unwrap().last().unwrap(),
            TEARDOWN_SCRIPT
        );
    }

    #[test]
    fn from_resolv_sources_merges_stub_and_upstream_nameservers() {
        let sources = [
            "nameserver 127.0.0.53\n",
            "nameserver 1.1.1.1\nnameserver 9.9.9.9\nnameserver 1.1.1.1\n",
        ];
        let allow =
            AntiLockoutAllowlist::from_resolv_sources(&[], None, &sources, &[], &[]).unwrap();
        for raw in ["127.0.0.53", "1.1.1.1", "9.9.9.9"] {
            assert!(
                allow.is_protected(raw.parse().unwrap()),
                "not protected: {raw}"
            );
        }
        let v4 = allow.minimal_v4_cidrs();
        assert!(v4.contains(&"1.1.1.1/32".to_string()));
        assert!(v4.contains(&"9.9.9.9/32".to_string()));
    }

    #[test]
    fn refresh_context_updates_allowlist_and_removes_protected_ip() {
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
        let delta = BanSyncDelta {
            version: 1,
            bans: vec![
                ban("203.0.113.70", BanSource::Auto, BanScope::AllNodes, None),
                ban("203.0.113.71", BanSource::Auto, BanScope::AllNodes, None),
                ban("203.0.113.72", BanSource::Auto, BanScope::PublicNodes, None),
            ],
            revoked_ips: vec![],
            full_sync: true,
        };
        enforcer.apply_delta(&delta, now).unwrap();
        let new_allow =
            AntiLockoutAllowlist::with_resolv(&[], None, &[], &[], &["203.0.113.70".to_string()])
                .unwrap();
        let scope_changed = enforcer
            .refresh_context(NodeExposure::Private, vec![], new_allow, now)
            .unwrap();
        assert!(scope_changed);
        let script = runner.scripts.lock().unwrap().last().unwrap().clone();
        assert!(script.contains("add table inet artha"));
        assert!(script.contains("203.0.113.70/32"));
        let blocked_line = script
            .lines()
            .find(|line| line.starts_with("add element inet artha blocked_v4"))
            .unwrap();
        assert!(blocked_line.contains("203.0.113.71"));
        assert!(!blocked_line.contains("203.0.113.70"));
        assert!(!blocked_line.contains("203.0.113.72"));
    }

    #[test]
    fn delta_retries_full_script_and_full_sync_always_recreates_table() {
        #[derive(Clone, Default)]
        struct FailNextRunner {
            scripts: Arc<Mutex<Vec<String>>>,
            fail_next: Arc<Mutex<usize>>,
        }
        impl NftRunner for FailNextRunner {
            fn run_script(&self, script: &str) -> Result<()> {
                self.scripts.lock().unwrap().push(script.to_string());
                let mut fail_next = self.fail_next.lock().unwrap();
                if *fail_next > 0 {
                    *fail_next -= 1;
                    bail!("nft mock failure (simula flush ruleset externo)");
                }
                Ok(())
            }
        }
        let runner = FailNextRunner::default();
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
        let initial = BanSyncDelta {
            version: 1,
            bans: vec![ban(
                "203.0.113.80",
                BanSource::Auto,
                BanScope::AllNodes,
                None,
            )],
            revoked_ips: vec![],
            full_sync: true,
        };
        enforcer.apply_delta(&initial, now).unwrap();
        let before = runner.scripts.lock().unwrap().len();
        let repeated_full = enforcer.apply_delta(&initial, now).unwrap();
        assert!(repeated_full.ran_nft);
        let scripts = runner.scripts.lock().unwrap();
        assert_eq!(scripts.len(), before + 1);
        assert!(scripts.last().unwrap().contains("add table inet artha"));
        drop(scripts);

        // Incremental delta: first attempt fails, single retry with full script recovers.
        *runner.fail_next.lock().unwrap() = 1;
        let incremental = BanSyncDelta {
            version: 2,
            bans: vec![],
            revoked_ips: vec!["203.0.113.80".into()],
            full_sync: false,
        };
        let before = runner.scripts.lock().unwrap().len();
        let report = enforcer.apply_delta(&incremental, now).unwrap();
        assert!(report.ran_nft);
        let scripts = runner.scripts.lock().unwrap();
        assert_eq!(scripts.len(), before + 2);
        assert!(!scripts[before].contains("add table inet artha"));
        assert!(scripts[before + 1].contains("add table inet artha"));
        drop(scripts);

        // Periodic reconciliation recreates table even on empty incremental delta.
        let empty = BanSyncDelta {
            version: 2,
            bans: vec![],
            revoked_ips: vec![],
            full_sync: false,
        };
        let before = runner.scripts.lock().unwrap().len();
        let periodic = enforcer
            .apply_delta(&empty, now + chrono::Duration::seconds(301))
            .unwrap();
        assert!(periodic.ran_nft);
        let scripts = runner.scripts.lock().unwrap();
        assert_eq!(scripts.len(), before + 1);
        assert!(scripts.last().unwrap().contains("add table inet artha"));
    }

    #[test]
    fn long_ban_is_noop_then_renews_before_clamp_expires() {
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
        let t0 = Utc::now();
        let expires = t0 + chrono::Duration::seconds(MAX_NFT_TIMEOUT_SECS * 3);
        let full = BanSyncDelta {
            version: 1,
            bans: vec![ban(
                "203.0.113.90",
                BanSource::Auto,
                BanScope::AllNodes,
                Some(expires),
            )],
            revoked_ips: vec![],
            full_sync: true,
        };
        enforcer.apply_delta(&full, t0).unwrap();
        assert!(runner
            .scripts
            .lock()
            .unwrap()
            .last()
            .unwrap()
            .contains("timeout 4000000s"));

        let empty_incremental = BanSyncDelta {
            version: 2,
            bans: vec![],
            revoked_ips: vec![],
            full_sync: false,
        };
        let report = enforcer
            .apply_delta(&empty_incremental, t0 + chrono::Duration::seconds(10))
            .unwrap();
        assert!(!report.ran_nft);

        let renew_at = t0 + chrono::Duration::seconds(2_500_000);
        let report = enforcer.apply_delta(&empty_incremental, renew_at).unwrap();
        assert!(report.ran_nft);
        assert!(runner
            .scripts
            .lock()
            .unwrap()
            .last()
            .unwrap()
            .contains("timeout 4000000s"));
        let entry = enforcer
            .enforced
            .get(&"203.0.113.90".parse().unwrap())
            .unwrap();
        assert_eq!(
            entry.kernel_expires_at,
            Some(renew_at + chrono::Duration::seconds(MAX_NFT_TIMEOUT_SECS))
        );
    }
}
