use crate::arp_watch::collect_arp_table;
use crate::auth_watch::AuthWatcher;
use crate::firewall::{
    parse_ip_or_cidr, AntiLockoutAllowlist, BanEnforcer, NftablesEnforcer, NoopEnforcer,
    SystemNftRunner,
};
use crate::packet_sniffer::PacketSniffer;
use crate::proc_net::collect_sockets;
use anyhow::{Context, Result};
use artha_common::classifier::{classify_ip, is_virtual_docker_iface};
use artha_common::config::{EnforcementMode, NodeExposure};
use artha_common::{
    AgentMessage, DeviceCapabilities, DeviceInfo, HubMessage, IpScope, TelemetryBatch,
};
use chrono::Utc;
use futures_util::{SinkExt, StreamExt};
use std::collections::BTreeSet;
use std::ffi::CStr;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::time::Duration;
use tokio::time::interval;
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::header::AUTHORIZATION;
use tokio_tungstenite::tungstenite::Message;
use tracing::{error, info, warn};
use uuid::Uuid;

pub struct AgentConfig {
    pub hub_url: String,
    pub token: Option<String>,
    pub device_name: String,
    pub device_id: String,
    pub poll_ms: u64,
    pub enable_pcap: bool,
    pub enable_auth: bool,
    pub exposure: NodeExposure,
    pub enforcement: EnforcementMode,
    pub allowlist: Vec<String>,
    pub tags: Vec<String>,
}

pub fn default_hostname() -> String {
    let mut buf = [0i8; 256];
    let rc = unsafe { libc::gethostname(buf.as_mut_ptr(), buf.len()) };
    if rc == 0 {
        let cstr = unsafe { CStr::from_ptr(buf.as_ptr()) };
        if let Ok(s) = cstr.to_str() {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
    }
    "linux-host".to_string()
}

pub fn load_or_create_device_id(explicit: Option<String>) -> String {
    if let Some(id) = explicit {
        let trimmed = id.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }

    if let Some(path) = device_id_path() {
        if let Ok(existing) = fs::read_to_string(&path) {
            let trimmed = existing.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
        let generated = Uuid::new_v4().to_string();
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let _ = fs::write(&path, &generated);
        return generated;
    }

    Uuid::new_v4().to_string()
}

fn device_id_path() -> Option<PathBuf> {
    std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/share/artha/device_id"))
}

fn collect_network_addresses() -> (Vec<String>, Vec<String>, Vec<String>) {
    let mut ips = Vec::new();
    let mut non_docker_ips = Vec::new();
    let mut subnets = BTreeSet::new();
    let mut ifaddrs: *mut libc::ifaddrs = std::ptr::null_mut();
    let rc = unsafe { libc::getifaddrs(&mut ifaddrs) };
    if rc != 0 || ifaddrs.is_null() {
        return (ips, non_docker_ips, Vec::new());
    }

    let mut cur = ifaddrs;
    while !cur.is_null() {
        let ifa = unsafe { &*cur };
        if !ifa.ifa_addr.is_null() && (ifa.ifa_flags as i32 & libc::IFF_UP) != 0 {
            let family = unsafe { (*ifa.ifa_addr).sa_family } as i32;
            let ip_opt = if family == libc::AF_INET {
                let sa = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in) };
                let ip = Ipv4Addr::from(u32::from_be(sa.sin_addr.s_addr));
                if !ip.is_loopback() && !ip.is_unspecified() {
                    Some(IpAddr::V4(ip))
                } else {
                    None
                }
            } else if family == libc::AF_INET6 {
                let sa = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in6) };
                let ip = Ipv6Addr::from(sa.sin6_addr.s6_addr);
                if !ip.is_loopback() && !ip.is_unspecified() {
                    Some(IpAddr::V6(ip))
                } else {
                    None
                }
            } else {
                None
            };

            if let Some(ip) = ip_opt {
                let s = ip.to_string();
                let iface = unsafe { CStr::from_ptr(ifa.ifa_name) }.to_string_lossy();
                if (ifa.ifa_flags as i32 & libc::IFF_LOOPBACK) == 0
                    && !is_virtual_docker_iface(&iface)
                {
                    if !non_docker_ips.contains(&s) {
                        non_docker_ips.push(s.clone());
                    }
                    if let IpAddr::V4(v4) = ip {
                        if classify_ip(ip) == IpScope::Lan
                            && !ifa.ifa_netmask.is_null()
                            && unsafe { (*ifa.ifa_netmask).sa_family } as i32 == libc::AF_INET
                        {
                            let mask = unsafe { &*ifa.ifa_netmask.cast::<libc::sockaddr_in>() };
                            if let Some(cidr) = network_cidr(v4, u32::from_be(mask.sin_addr.s_addr))
                            {
                                subnets.insert(cidr);
                            }
                        }
                    }
                }
                if !ips.contains(&s) {
                    ips.push(s);
                }
            }
        }
        cur = ifa.ifa_next;
    }

    unsafe {
        libc::freeifaddrs(ifaddrs);
    }
    (ips, non_docker_ips, subnets.into_iter().collect())
}

fn network_cidr(ip: Ipv4Addr, mask: u32) -> Option<String> {
    let prefix = mask.leading_ones();
    if mask.count_ones() != prefix {
        return None;
    }
    Some(format!("{}/{prefix}", Ipv4Addr::from(u32::from(ip) & mask)))
}

fn parse_proc_route_gateway(contents: &str) -> Option<(String, String)> {
    contents
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let iface = fields.next()?;
            let destination = fields.next()?;
            let gateway = u32::from_str_radix(fields.next()?, 16).ok()?;
            let flags = u32::from_str_radix(fields.next()?, 16).ok()?;
            if destination != "00000000" || flags & 0x2 == 0 {
                return None;
            }
            let metric = fields
                .nth(2)
                .and_then(|v| v.parse::<u32>().ok())
                .unwrap_or(u32::MAX);
            Some((
                metric,
                iface.to_owned(),
                Ipv4Addr::from(gateway.to_le_bytes()).to_string(),
            ))
        })
        .min_by_key(|(metric, _, _)| *metric)
        .map(|(_, iface, gateway)| (iface, gateway))
}

pub fn extract_hub_host_and_ips(hub_url: &str) -> Vec<IpAddr> {
    let mut authority = hub_url.trim();
    for scheme in ["ws://", "wss://", "http://", "https://"] {
        if let Some(rest) = authority.strip_prefix(scheme) {
            authority = rest;
            break;
        }
    }
    authority = authority.split(['/', '?', '#']).next().unwrap_or(authority);
    if let Some((_, host_port)) = authority.rsplit_once('@') {
        authority = host_port;
    }
    let host = if let Some(bracketed) = authority.strip_prefix('[') {
        bracketed.split(']').next().unwrap_or(bracketed)
    } else if authority.contains(':') {
        authority
            .rsplit_once(':')
            .map(|(host, _)| host)
            .unwrap_or(authority)
    } else {
        authority
    };

    if let Ok(ip) = host.parse::<IpAddr>() {
        return vec![ip.to_canonical()];
    }

    let mut ips = Vec::new();
    if let Ok(addresses) = std::net::ToSocketAddrs::to_socket_addrs(&(host, 0)) {
        for address in addresses {
            let ip = address.ip().to_canonical();
            if !ips.contains(&ip) {
                ips.push(ip);
            }
        }
    }
    if ips.is_empty() {
        warn!(
            "DNS do Hub '{host}' não resolveu no momento; IP do Hub ficará ausente da allowlist até reconectar"
        );
    }
    ips
}

fn resolve_exposure(configured: NodeExposure, non_docker_ips: &[String]) -> NodeExposure {
    if configured != NodeExposure::Auto {
        return configured;
    }
    let scopes: Vec<_> = non_docker_ips
        .iter()
        .filter_map(|s| s.parse().ok())
        .map(classify_ip)
        .collect();
    if scopes.contains(&IpScope::Public) {
        NodeExposure::Public
    } else if scopes.contains(&IpScope::Lan) {
        NodeExposure::Private
    } else if scopes.contains(&IpScope::OverlayVpn) {
        NodeExposure::Overlay
    } else {
        NodeExposure::Private
    }
}

fn collect_resolv_sources() -> Vec<String> {
    ["/etc/resolv.conf", "/run/systemd/resolve/resolv.conf"]
        .into_iter()
        .filter_map(|path| fs::read_to_string(path).ok())
        .collect()
}

fn build_runtime_context(
    cfg: &AgentConfig,
) -> (NodeExposure, Vec<String>, Result<AntiLockoutAllowlist>) {
    build_runtime_context_with_peer(cfg, None)
}

fn build_runtime_context_with_peer(
    cfg: &AgentConfig,
    peer_ip: Option<IpAddr>,
) -> (NodeExposure, Vec<String>, Result<AntiLockoutAllowlist>) {
    let (local_ip_strings, non_docker_ips, subnets) = collect_network_addresses();
    let local_ips: Vec<IpAddr> = local_ip_strings
        .iter()
        .filter_map(|raw| raw.parse().ok())
        .map(|ip: IpAddr| ip.to_canonical())
        .collect();
    let gateway = fs::read_to_string("/proc/net/route")
        .ok()
        .and_then(|route| parse_proc_route_gateway(&route))
        .and_then(|(_, ip)| ip.parse::<IpAddr>().ok())
        .map(|ip| ip.to_canonical());
    let mut hub_ips = extract_hub_host_and_ips(&cfg.hub_url);
    if let Some(ip) = peer_ip {
        if !hub_ips.contains(&ip) {
            hub_ips.push(ip);
        }
    }
    let exposure = resolve_exposure(cfg.exposure, &non_docker_ips);
    let resolv_sources = collect_resolv_sources();
    let source_refs: Vec<&str> = resolv_sources.iter().map(String::as_str).collect();
    let allowlist = AntiLockoutAllowlist::from_resolv_sources(
        &local_ips,
        gateway,
        &source_refs,
        &hub_ips,
        &cfg.allowlist,
    );
    (exposure, subnets, allowlist)
}

const RECOVERY_RESYNC_COOLDOWN: Duration = Duration::from_secs(30);

struct ShutdownWatcher {
    #[cfg(unix)]
    terminate: Option<tokio::signal::unix::Signal>,
    #[cfg(unix)]
    interrupt: Option<tokio::signal::unix::Signal>,
}

impl ShutdownWatcher {
    fn new() -> Self {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{signal, SignalKind};
            Self {
                terminate: signal(SignalKind::terminate()).ok(),
                interrupt: signal(SignalKind::interrupt()).ok(),
            }
        }
        #[cfg(not(unix))]
        {
            Self {}
        }
    }

    async fn recv(&mut self) {
        #[cfg(unix)]
        {
            match (self.terminate.as_mut(), self.interrupt.as_mut()) {
                (Some(term), Some(intr)) => {
                    tokio::select! {
                        _ = term.recv() => {}
                        _ = intr.recv() => {}
                    }
                }
                (Some(term), None) => {
                    tokio::select! {
                        _ = term.recv() => {}
                        _ = tokio::signal::ctrl_c() => {}
                    }
                }
                (None, Some(intr)) => {
                    let _ = intr.recv().await;
                }
                (None, None) => {
                    let _ = tokio::signal::ctrl_c().await;
                }
            }
        }
        #[cfg(not(unix))]
        {
            let _ = tokio::signal::ctrl_c().await;
        }
    }
}

fn connected_peer_ip(
    stream: &tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >,
) -> Option<IpAddr> {
    let addr = match stream.get_ref() {
        tokio_tungstenite::MaybeTlsStream::Plain(tcp) => tcp.peer_addr().ok(),
        tokio_tungstenite::MaybeTlsStream::Rustls(tls) => tls.get_ref().0.peer_addr().ok(),
        _ => None,
    }?;
    Some(addr.ip().to_canonical())
}

pub async fn run_agent(cfg: AgentConfig) -> Result<()> {
    for raw in &cfg.allowlist {
        parse_ip_or_cidr(raw).with_context(|| {
            format!("entrada inválida na allowlist configurada pelo usuário: {raw}")
        })?;
    }

    // Instala handlers persistentes de SIGTERM/SIGINT antes do bootstrap da tabela nftables.
    let mut shutdown = ShutdownWatcher::new();

    let mut enforcer: Box<dyn BanEnforcer> = if cfg.enforcement == EnforcementMode::Passive {
        Box::new(NoopEnforcer)
    } else {
        let (exposure, subnets, allowlist) = build_runtime_context(&cfg);
        match allowlist {
            Ok(allowlist) => {
                match NftablesEnforcer::new(
                    cfg.enforcement,
                    exposure,
                    subnets,
                    allowlist,
                    SystemNftRunner,
                ) {
                    Ok(enforcer) => Box::new(enforcer),
                    Err(error) => {
                        warn!(
                            "Falha ao inicializar nftables ({error:#}); degradando para modo passive"
                        );
                        Box::new(NoopEnforcer)
                    }
                }
            }
            Err(error) => {
                warn!("Falha ao montar allowlist anti-lockout ({error:#}); degradando para modo passive");
                Box::new(NoopEnforcer)
            }
        }
    };

    let sniffer = if cfg.enable_pcap {
        match PacketSniffer::try_start() {
            Ok(Some(s)) => {
                info!("Modo profundo ativo: captura AF_PACKET iniciada (fluxos UDP P2P + IDS de pacotes)");
                Some(s)
            }
            Ok(None) => {
                warn!("Sem CAP_NET_RAW/root: executando em modo sem privilégios (/proc/net + ARP + Auth). Use ./scripts/grant-caps.sh para ativar captura profunda.");
                None
            }
            Err(e) => {
                warn!("Falha ao iniciar AF_PACKET ({e}): continuando sem captura profunda");
                None
            }
        }
    } else {
        info!("Captura profunda desabilitada (--no-pcap)");
        None
    };

    let mut auth_watcher = if cfg.enable_auth {
        Some(AuthWatcher::try_start())
    } else {
        None
    };

    let mut backoff_secs = 1u64;
    let mut last_ban_version = 0u64;
    let mut needs_full_sync = false;
    loop {
        tokio::select! {
            result = connect_and_stream(
                &cfg,
                sniffer.as_ref(),
                auth_watcher.as_mut(),
                enforcer.as_mut(),
                &mut last_ban_version,
                &mut needs_full_sync,
            ) => {
                match result {
                    Ok(()) => {
                        info!("Conexão encerrada pelo Hub; reconectando...");
                        backoff_secs = 1;
                    }
                    Err(e) => {
                        error!(
                            "Erro na conexão com o Hub ({}): {e:#}. Tentando novamente em {backoff_secs}s",
                            cfg.hub_url
                        );
                    }
                }
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_secs(backoff_secs)) => {}
                    _ = shutdown.recv() => {
                        info!("Encerrando Artha Agent...");
                        if let Err(error) = enforcer.teardown() {
                            warn!("Falha ao remover tabela nftables artha: {error:#}");
                        }
                        return Ok(());
                    }
                }
                backoff_secs = (backoff_secs * 2).min(15);
            }
            _ = shutdown.recv() => {
                info!("Encerrando Artha Agent...");
                if let Err(error) = enforcer.teardown() {
                    warn!("Falha ao remover tabela nftables artha: {error:#}");
                }
                return Ok(());
            }
        }
    }
}

async fn connect_and_stream(
    cfg: &AgentConfig,
    sniffer: Option<&PacketSniffer>,
    mut auth_watcher: Option<&mut AuthWatcher>,
    enforcer: &mut dyn BanEnforcer,
    last_ban_version: &mut u64,
    needs_full_sync: &mut bool,
) -> Result<()> {
    let mut request = cfg.hub_url.as_str().into_client_request()?;
    if let Some(token) = &cfg.token {
        let header_val = format!("Bearer {token}").parse()?;
        request.headers_mut().insert(AUTHORIZATION, header_val);
    }

    let (ws_stream, _) = connect_async(request).await?;
    info!("Conectado ao Artha Hub em {}", cfg.hub_url);
    let peer_ip = connected_peer_ip(&ws_stream);

    let (mut write, mut read) = ws_stream.split();

    let now = Utc::now();
    let (local_ips, non_docker_ips, subnets) = collect_network_addresses();
    let gateway = fs::read_to_string("/proc/net/route")
        .ok()
        .and_then(|route| parse_proc_route_gateway(&route));
    let gateway_mac = gateway.as_ref().and_then(|(iface, ip)| {
        collect_arp_table()
            .into_iter()
            .find(|entry| {
                entry.interface == *iface && entry.ip == *ip && entry.mac != "00:00:00:00:00:00"
            })
            .map(|entry| entry.mac)
    });
    let exposure = resolve_exposure(cfg.exposure, &non_docker_ips);
    let gateway_ip_str = gateway.as_ref().map(|(_, ip)| ip.clone());
    let mut pending_context: Option<(NodeExposure, Vec<String>, AntiLockoutAllowlist)> = None;
    let mut context_build_failed = false;
    let mut next_recovery_request_at: Option<tokio::time::Instant> = None;
    if enforcer.mode() != EnforcementMode::Passive {
        let local_ips_parsed: Vec<IpAddr> = local_ips
            .iter()
            .filter_map(|raw| raw.parse().ok())
            .map(|ip: IpAddr| ip.to_canonical())
            .collect();
        let gateway_parsed = gateway_ip_str
            .as_deref()
            .and_then(|ip| ip.parse::<IpAddr>().ok())
            .map(|ip| ip.to_canonical());
        let mut hub_ips = extract_hub_host_and_ips(&cfg.hub_url);
        if let Some(ip) = peer_ip {
            if !hub_ips.contains(&ip) {
                hub_ips.push(ip);
            }
        }
        let resolv_sources = collect_resolv_sources();
        let source_refs: Vec<&str> = resolv_sources.iter().map(String::as_str).collect();
        match AntiLockoutAllowlist::from_resolv_sources(
            &local_ips_parsed,
            gateway_parsed,
            &source_refs,
            &hub_ips,
            &cfg.allowlist,
        ) {
            Ok(allowlist) => {
                match enforcer.refresh_context(
                    exposure,
                    subnets.clone(),
                    allowlist.clone(),
                    Utc::now(),
                ) {
                    Ok(true) => *needs_full_sync = true,
                    Ok(false) => {}
                    Err(error) => {
                        warn!("Falha ao atualizar contexto nftables antes do Register: {error:#}");
                        pending_context = Some((exposure, subnets.clone(), allowlist));
                        *needs_full_sync = true;
                    }
                }
            }
            Err(error) => {
                warn!("Falha ao montar allowlist antes do Register: {error:#}");
                context_build_failed = true;
                *needs_full_sync = true;
            }
        }
    }

    let device_info = DeviceInfo {
        id: cfg.device_id.clone(),
        hostname: cfg.device_name.clone(),
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        local_ips,
        capabilities: DeviceCapabilities {
            proc_sockets: true,
            deep_packet: sniffer.is_some(),
            arp_monitor: std::path::Path::new("/proc/net/arp").exists(),
            auth_logs: auth_watcher
                .as_ref()
                .map(|w| w.is_active())
                .unwrap_or(false),
        },
        agent_version: env!("CARGO_PKG_VERSION").to_string(),
        connected_at: now,
        last_seen: now,
        online: true,
        exposure,
        enforcement: enforcer.mode(),
        tags: cfg.tags.clone(),
        subnets,
        gateway_ip: gateway_ip_str,
        gateway_mac,
    };

    let reg_json = serde_json::to_string(&AgentMessage::Register(device_info))?;
    write.send(Message::Text(reg_json.into())).await?;
    if enforcer.mode() != EnforcementMode::Passive && (*needs_full_sync || *last_ban_version > 0) {
        let since_version = if *needs_full_sync {
            next_recovery_request_at = Some(tokio::time::Instant::now() + RECOVERY_RESYNC_COOLDOWN);
            0
        } else {
            *last_ban_version
        };
        let request = serde_json::to_string(&AgentMessage::BanSyncRequest {
            device_id: cfg.device_id.clone(),
            since_version,
        })?;
        write.send(Message::Text(request.into())).await?;
    }

    let mut ticker = interval(Duration::from_millis(cfg.poll_ms.max(200)));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut ban_ticker = interval(Duration::from_secs(60));
    ban_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    ban_ticker.tick().await;

    loop {
        tokio::select! {
            _ = ticker.tick() => {
                let sockets = collect_sockets();
                let arp_table = collect_arp_table();
                let (flow_deltas, packet_samples, dns_observations, tls_observations) = match sniffer {
                    Some(s) => {
                        let drained = s.drain();
                        (drained.flow_deltas, drained.packet_samples, drained.dns_observations, drained.tls_observations)
                    }
                    None => (Vec::new(), Vec::new(), Vec::new(), Vec::new()),
                };
                let auth_events = match auth_watcher.as_deref_mut() {
                    Some(w) => w.drain(),
                    None => Vec::new(),
                };

                let batch = TelemetryBatch {
                    device_id: cfg.device_id.clone(),
                    timestamp: Utc::now(),
                    sockets,
                    flow_deltas,
                    packet_samples,
                    arp_table,
                    auth_events,
                    dns_observations,
                    tls_observations,
                };
                let payload = serde_json::to_string(&AgentMessage::Telemetry(batch))?;
                write.send(Message::Text(payload.into())).await?;
            }
            _ = ban_ticker.tick(), if enforcer.mode() != EnforcementMode::Passive => {
                if *needs_full_sync {
                    let now_instant = tokio::time::Instant::now();
                    if next_recovery_request_at.is_some_and(|deadline| now_instant < deadline) {
                        continue;
                    }
                    next_recovery_request_at = Some(now_instant + RECOVERY_RESYNC_COOLDOWN);
                }
                let request = serde_json::to_string(&AgentMessage::BanSyncRequest {
                    device_id: cfg.device_id.clone(),
                    since_version: if *needs_full_sync {
                        0
                    } else {
                        *last_ban_version
                    },
                })?;
                write.send(Message::Text(request.into())).await?;
            }
            incoming = read.next() => {
                match incoming {
                    Some(Ok(Message::Ping(data))) => {
                        write.send(Message::Pong(data)).await?;
                    }
                    Some(Ok(Message::Close(_))) | None => {
                        return Ok(());
                    }
                    Some(Err(e)) => return Err(e.into()),
                    Some(Ok(Message::Text(text))) => {
                        match serde_json::from_str::<HubMessage>(text.as_str()) {
                            Ok(HubMessage::BanSync(delta)) => {
                                if enforcer.mode() == EnforcementMode::Passive {
                                    continue;
                                }
                                let maybe_send_recovery =
                                    |next_at: &mut Option<tokio::time::Instant>| {
                                        let now_instant = tokio::time::Instant::now();
                                        let allowed =
                                            next_at.is_none_or(|deadline| now_instant >= deadline);
                                        if allowed {
                                            *next_at = Some(now_instant + RECOVERY_RESYNC_COOLDOWN);
                                        }
                                        allowed
                                    };
                                if context_build_failed {
                                    let (ctx_exposure, ctx_subnets, ctx_allow) =
                                        build_runtime_context_with_peer(cfg, peer_ip);
                                    match ctx_allow {
                                        Ok(allowlist) => {
                                            pending_context =
                                                Some((ctx_exposure, ctx_subnets, allowlist));
                                            context_build_failed = false;
                                        }
                                        Err(error) => {
                                            warn!("Allowlist ainda inválida; ignorando BanSync: {error:#}");
                                            *needs_full_sync = true;
                                            continue;
                                        }
                                    }
                                }
                                if let Some((ctx_exposure, ctx_subnets, ctx_allow)) =
                                    pending_context.clone()
                                {
                                    if let Err(error) = enforcer.refresh_context(
                                        ctx_exposure,
                                        ctx_subnets,
                                        ctx_allow,
                                        Utc::now(),
                                    ) {
                                        warn!(
                                            "Contexto nftables pendente falhou ({error:#}); adiando BanSync"
                                        );
                                        *needs_full_sync = true;
                                        if maybe_send_recovery(&mut next_recovery_request_at) {
                                            let request = serde_json::to_string(
                                                &AgentMessage::BanSyncRequest {
                                                    device_id: cfg.device_id.clone(),
                                                    since_version: 0,
                                                },
                                            )?;
                                            if let Err(send_error) =
                                                write.send(Message::Text(request.into())).await
                                            {
                                                warn!(
                                                    "Falha ao enviar BanSyncRequest de recuperação: {send_error}"
                                                );
                                            }
                                        }
                                        continue;
                                    }
                                    pending_context = None;
                                }
                                if *needs_full_sync && !delta.full_sync {
                                    warn!(
                                        "BanSync incremental (versão {}) ignorado enquanto full_sync pendente",
                                        delta.version
                                    );
                                    continue;
                                }
                                match enforcer.apply_delta(&delta, Utc::now()) {
                                    Ok(_) => {
                                        if delta.full_sync {
                                            *needs_full_sync = false;
                                            *last_ban_version = delta.version;
                                            next_recovery_request_at = None;
                                        } else {
                                            *last_ban_version =
                                                (*last_ban_version).max(delta.version);
                                        }
                                    }
                                    Err(error) => {
                                        warn!(
                                            "Falha ao aplicar BanSync: {error:#}; solicitando full_sync e mantendo versão"
                                        );
                                        *needs_full_sync = true;
                                        if maybe_send_recovery(&mut next_recovery_request_at) {
                                            let request = serde_json::to_string(
                                                &AgentMessage::BanSyncRequest {
                                                    device_id: cfg.device_id.clone(),
                                                    since_version: 0,
                                                },
                                            )?;
                                            if let Err(send_error) =
                                                write.send(Message::Text(request.into())).await
                                            {
                                                warn!(
                                                    "Falha ao enviar BanSyncRequest de recuperação: {send_error}"
                                                );
                                            }
                                        }
                                    }
                                }
                            }
                            Err(error) => {
                                warn!("Mensagem Hub inválida ignorada: {error}");
                            }
                        }
                    }
                    Some(Ok(_)) => {}
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_default_gateway_with_lowest_metric() {
        let routes = "Iface Destination Gateway Flags RefCnt Use Metric\neth0 00000000 0100A8C0 0003 0 0 200\nwlan0 00000000 0101A8C0 0003 0 0 100\neth1 00000000 0102A8C0 0001 0 0 0\neth2 0000A8C0 0100A8C0 0003 0 0 0";
        assert_eq!(
            parse_proc_route_gateway(routes),
            Some(("wlan0".into(), "192.168.1.1".into()))
        );
        assert_eq!(parse_proc_route_gateway("eth0 00000000 invalid 0003"), None);
    }

    #[test]
    fn computes_network_cidr() {
        let ip = "192.168.8.95".parse().unwrap();
        assert_eq!(
            network_cidr(ip, 0xffff_fff0).as_deref(),
            Some("192.168.8.80/28")
        );
        assert_eq!(network_cidr(ip, 0xff00_ff00), None);
    }

    #[test]
    fn detects_exposure_and_respects_explicit_choice() {
        use NodeExposure::*;
        assert_eq!(
            resolve_exposure(Auto, &["8.8.8.8".into(), "192.168.0.2".into()]),
            Public
        );
        assert_eq!(
            resolve_exposure(Auto, &["192.168.0.2".into(), "100.64.2.3".into()]),
            Private
        );
        assert_eq!(resolve_exposure(Auto, &["100.64.2.3".into()]), Overlay);
        assert_eq!(resolve_exposure(Auto, &[]), Private);
        assert_eq!(resolve_exposure(Private, &["8.8.8.8".into()]), Private);
    }

    #[test]
    fn explicit_device_id_is_trimmed() {
        assert_eq!(
            load_or_create_device_id(Some("  dev-abc  ".into())),
            "dev-abc"
        );
    }

    #[test]
    fn extracts_hub_ips_from_url_variants() {
        assert_eq!(
            extract_hub_host_and_ips("ws://203.0.113.5:8787/ws/agent"),
            vec!["203.0.113.5".parse::<IpAddr>().unwrap()]
        );
        assert_eq!(
            extract_hub_host_and_ips("wss://[2001:db8::1]:443/ws/agent?token=abc"),
            vec!["2001:db8::1".parse::<IpAddr>().unwrap()]
        );
        assert_eq!(
            extract_hub_host_and_ips("https://user:pass@198.51.100.7:8443/path#frag"),
            vec!["198.51.100.7".parse::<IpAddr>().unwrap()]
        );
    }

    #[derive(Clone, Default)]
    struct TestNftRunner {
        scripts: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
    }

    impl crate::firewall::NftRunner for TestNftRunner {
        fn run_script(&self, script: &str) -> Result<()> {
            self.scripts.lock().unwrap().push(script.to_string());
            Ok(())
        }
    }

    fn test_agent_cfg(hub_url: String, enforcement: EnforcementMode) -> AgentConfig {
        AgentConfig {
            hub_url,
            token: None,
            device_name: "test-node".into(),
            device_id: "test-id".into(),
            poll_ms: 5_000,
            enable_pcap: false,
            enable_auth: false,
            exposure: NodeExposure::Public,
            enforcement,
            allowlist: Vec::new(),
            tags: Vec::new(),
        }
    }

    fn test_ban(
        ip: &str,
        source: artha_common::BanSource,
        version: u64,
    ) -> artha_common::NetworkBan {
        let now = Utc::now();
        artha_common::NetworkBan {
            ip: ip.into(),
            scope: artha_common::BanScope::AllNodes,
            source,
            reason: "test".into(),
            offense_count: 1,
            created_at: now,
            updated_at: now,
            expires_at: None,
            active: true,
            version,
            origin_device_id: None,
        }
    }

    async fn read_agent_msg(
        ws: &mut tokio_tungstenite::WebSocketStream<tokio::net::TcpStream>,
    ) -> AgentMessage {
        loop {
            let msg = tokio::time::timeout(Duration::from_secs(2), ws.next())
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            if let Message::Text(text) = msg {
                return serde_json::from_str(text.as_str()).unwrap();
            }
        }
    }

    async fn send_hub_msg(
        ws: &mut tokio_tungstenite::WebSocketStream<tokio::net::TcpStream>,
        msg: &artha_common::HubMessage,
    ) {
        let json = serde_json::to_string(msg).unwrap();
        ws.send(Message::Text(json.into())).await.unwrap();
    }

    async fn sync_with_ping(ws: &mut tokio_tungstenite::WebSocketStream<tokio::net::TcpStream>) {
        ws.send(Message::Ping(b"sync".to_vec().into()))
            .await
            .unwrap();
        loop {
            let msg = tokio::time::timeout(Duration::from_secs(2), ws.next())
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            if let Message::Pong(data) = msg {
                if data.as_ref() == b"sync" {
                    return;
                }
            }
        }
    }

    async fn close_and_drain(ws: &mut tokio_tungstenite::WebSocketStream<tokio::net::TcpStream>) {
        let _ = ws.close(None).await;
        loop {
            match tokio::time::timeout(Duration::from_secs(2), ws.next()).await {
                Ok(Some(Ok(Message::Close(_)))) | Ok(None) => return,
                Ok(Some(Ok(_))) => {}
                _ => return,
            }
        }
    }

    fn blocked_line<'a>(script: &'a str, set_name: &str) -> Option<&'a str> {
        let prefix = format!("add element inet artha {set_name}");
        script.lines().find(|line| line.starts_with(&prefix))
    }

    #[tokio::test]
    async fn ws_passive_mode_never_invokes_nft_on_ban_sync() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
            let AgentMessage::Register(info) = read_agent_msg(&mut ws).await else {
                panic!("expected Register");
            };
            assert_eq!(info.enforcement, EnforcementMode::Passive);
            let delta = artha_common::BanSyncDelta {
                version: 3,
                bans: vec![
                    test_ban("203.0.113.40", artha_common::BanSource::Manual, 2),
                    test_ban("203.0.113.41", artha_common::BanSource::Auto, 3),
                ],
                revoked_ips: vec![],
                full_sync: true,
            };
            send_hub_msg(&mut ws, &artha_common::HubMessage::BanSync(delta)).await;
            sync_with_ping(&mut ws).await;
            close_and_drain(&mut ws).await;
        });

        let cfg = test_agent_cfg(format!("ws://{addr}/ws/agent"), EnforcementMode::Passive);
        let mut enforcer = NoopEnforcer;
        let mut last_ban_version = 0;
        let mut needs_full_sync = false;
        connect_and_stream(
            &cfg,
            None,
            None,
            &mut enforcer,
            &mut last_ban_version,
            &mut needs_full_sync,
        )
        .await
        .unwrap();
        server.await.unwrap();
        assert_eq!(last_ban_version, 0);
        assert!(!needs_full_sync);
    }

    #[tokio::test]
    async fn ws_auto_mode_applies_initial_incremental_revocation_and_full_sync() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
            let AgentMessage::Register(info) = read_agent_msg(&mut ws).await else {
                panic!("expected Register");
            };
            assert_eq!(info.enforcement, EnforcementMode::Auto);

            send_hub_msg(
                &mut ws,
                &artha_common::HubMessage::BanSync(artha_common::BanSyncDelta {
                    version: 1,
                    bans: vec![
                        test_ban("203.0.113.40", artha_common::BanSource::Auto, 1),
                        test_ban("127.0.0.1", artha_common::BanSource::Auto, 1),
                        test_ban("104.16.0.1", artha_common::BanSource::Auto, 1),
                    ],
                    revoked_ips: vec![],
                    full_sync: true,
                }),
            )
            .await;
            send_hub_msg(
                &mut ws,
                &artha_common::HubMessage::BanSync(artha_common::BanSyncDelta {
                    version: 2,
                    bans: vec![test_ban(
                        "198.51.100.41",
                        artha_common::BanSource::NodeLocal,
                        2,
                    )],
                    revoked_ips: vec!["203.0.113.40".into()],
                    full_sync: false,
                }),
            )
            .await;
            send_hub_msg(
                &mut ws,
                &artha_common::HubMessage::BanSync(artha_common::BanSyncDelta {
                    version: 0,
                    bans: vec![],
                    revoked_ips: vec![],
                    full_sync: true,
                }),
            )
            .await;
            sync_with_ping(&mut ws).await;
            close_and_drain(&mut ws).await;
        });

        let runner = TestNftRunner::default();
        let allow = AntiLockoutAllowlist::with_resolv(&[], None, &[], &[], &[]).unwrap();
        let mut enforcer = NftablesEnforcer::new(
            EnforcementMode::Auto,
            NodeExposure::Public,
            vec![],
            allow,
            runner.clone(),
        )
        .unwrap();
        let cfg = test_agent_cfg(format!("ws://{addr}/ws/agent"), EnforcementMode::Auto);
        let mut last_ban_version = 0;
        let mut needs_full_sync = false;
        connect_and_stream(
            &cfg,
            None,
            None,
            &mut enforcer,
            &mut last_ban_version,
            &mut needs_full_sync,
        )
        .await
        .unwrap();
        server.await.unwrap();

        let scripts = runner.scripts.lock().unwrap();
        // bootstrap + refresh_context + initial full_sync + incremental + empty full_sync
        assert_eq!(scripts.len(), 5);
        let initial_blocked = blocked_line(&scripts[2], "blocked_v4").unwrap();
        assert!(initial_blocked.contains("203.0.113.40"));
        assert!(!initial_blocked.contains("127.0.0.1"));
        assert!(!initial_blocked.contains("104.16.0.1"));
        assert!(scripts[3].contains("198.51.100.41"));
        assert!(!scripts[3].contains("203.0.113.40"));
        assert!(blocked_line(&scripts[4], "blocked_v4").is_none());
        assert!(blocked_line(&scripts[4], "blocked_v6").is_none());
        assert!(scripts[4].contains("add table inet artha"));
        assert_eq!(last_ban_version, 0);
        assert!(!needs_full_sync);
    }

    #[tokio::test]
    async fn ws_manual_mode_enforces_only_manual_bans() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
            let AgentMessage::Register(info) = read_agent_msg(&mut ws).await else {
                panic!("expected Register");
            };
            assert_eq!(info.enforcement, EnforcementMode::Manual);
            send_hub_msg(
                &mut ws,
                &artha_common::HubMessage::BanSync(artha_common::BanSyncDelta {
                    version: 4,
                    bans: vec![
                        test_ban("203.0.113.50", artha_common::BanSource::Manual, 4),
                        test_ban("203.0.113.51", artha_common::BanSource::Auto, 4),
                        test_ban("203.0.113.52", artha_common::BanSource::NodeLocal, 4),
                    ],
                    revoked_ips: vec![],
                    full_sync: true,
                }),
            )
            .await;
            sync_with_ping(&mut ws).await;
            close_and_drain(&mut ws).await;
        });

        let runner = TestNftRunner::default();
        let allow = AntiLockoutAllowlist::with_resolv(&[], None, &[], &[], &[]).unwrap();
        let mut enforcer = NftablesEnforcer::new(
            EnforcementMode::Manual,
            NodeExposure::Public,
            vec![],
            allow,
            runner.clone(),
        )
        .unwrap();
        let cfg = test_agent_cfg(format!("ws://{addr}/ws/agent"), EnforcementMode::Manual);
        let mut last_ban_version = 0;
        let mut needs_full_sync = false;
        connect_and_stream(
            &cfg,
            None,
            None,
            &mut enforcer,
            &mut last_ban_version,
            &mut needs_full_sync,
        )
        .await
        .unwrap();
        server.await.unwrap();

        let scripts = runner.scripts.lock().unwrap();
        // bootstrap + refresh_context + initial full_sync
        assert_eq!(scripts.len(), 3);
        let blocked = blocked_line(&scripts[2], "blocked_v4").unwrap();
        assert!(blocked.contains("203.0.113.50"));
        assert!(!blocked.contains("203.0.113.51"));
        assert!(!blocked.contains("203.0.113.52"));
        assert_eq!(last_ban_version, 4);
    }

    #[tokio::test]
    async fn ws_reconnect_sends_ban_sync_request_with_last_version() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
            assert!(matches!(
                read_agent_msg(&mut ws).await,
                AgentMessage::Register(_)
            ));
            let req = read_agent_msg(&mut ws).await;
            assert!(matches!(
                req,
                AgentMessage::BanSyncRequest { device_id, since_version: 7 } if device_id == "test-id"
            ));
            sync_with_ping(&mut ws).await;
            close_and_drain(&mut ws).await;
        });

        let runner = TestNftRunner::default();
        let (_, _, subnets) = collect_network_addresses();
        let allow = AntiLockoutAllowlist::with_resolv(&[], None, &[], &[], &[]).unwrap();
        let mut enforcer = NftablesEnforcer::new(
            EnforcementMode::Auto,
            NodeExposure::Public,
            subnets,
            allow,
            runner,
        )
        .unwrap();
        let cfg = test_agent_cfg(format!("ws://{addr}/ws/agent"), EnforcementMode::Auto);
        let mut last_ban_version = 7;
        let mut needs_full_sync = false;
        connect_and_stream(
            &cfg,
            None,
            None,
            &mut enforcer,
            &mut last_ban_version,
            &mut needs_full_sync,
        )
        .await
        .unwrap();
        server.await.unwrap();
    }

    #[tokio::test]
    async fn ws_failed_full_sync_ignores_incremental_until_full_resync() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::{Arc, Mutex};

        #[derive(Clone, Default)]
        struct FailOnceRunner {
            scripts: Arc<Mutex<Vec<String>>>,
            failed_once: Arc<AtomicBool>,
        }

        impl crate::firewall::NftRunner for FailOnceRunner {
            fn run_script(&self, script: &str) -> Result<()> {
                self.scripts.lock().unwrap().push(script.to_string());
                if script.contains("203.0.113.60") && !self.failed_once.swap(true, Ordering::SeqCst)
                {
                    anyhow::bail!("falha simulada no primeiro full_sync");
                }
                Ok(())
            }
        }

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
            assert!(matches!(
                read_agent_msg(&mut ws).await,
                AgentMessage::Register(_)
            ));
            send_hub_msg(
                &mut ws,
                &artha_common::HubMessage::BanSync(artha_common::BanSyncDelta {
                    version: 100,
                    bans: vec![test_ban("203.0.113.60", artha_common::BanSource::Auto, 100)],
                    revoked_ips: vec![],
                    full_sync: true,
                }),
            )
            .await;
            let req = loop {
                match read_agent_msg(&mut ws).await {
                    req @ AgentMessage::BanSyncRequest { .. } => break req,
                    _ => continue,
                }
            };
            assert!(matches!(
                req,
                AgentMessage::BanSyncRequest { device_id, since_version: 0 } if device_id == "test-id"
            ));
            send_hub_msg(
                &mut ws,
                &artha_common::HubMessage::BanSync(artha_common::BanSyncDelta {
                    version: 101,
                    bans: vec![test_ban("203.0.113.61", artha_common::BanSource::Auto, 101)],
                    revoked_ips: vec![],
                    full_sync: false,
                }),
            )
            .await;
            sync_with_ping(&mut ws).await;
            send_hub_msg(
                &mut ws,
                &artha_common::HubMessage::BanSync(artha_common::BanSyncDelta {
                    version: 101,
                    bans: vec![test_ban("203.0.113.61", artha_common::BanSource::Auto, 101)],
                    revoked_ips: vec![],
                    full_sync: true,
                }),
            )
            .await;
            sync_with_ping(&mut ws).await;
            close_and_drain(&mut ws).await;
        });

        let runner = FailOnceRunner::default();
        let (_, _, subnets) = collect_network_addresses();
        let allow = AntiLockoutAllowlist::with_resolv(&[], None, &[], &[], &[]).unwrap();
        let mut enforcer = NftablesEnforcer::new(
            EnforcementMode::Auto,
            NodeExposure::Public,
            subnets,
            allow,
            runner.clone(),
        )
        .unwrap();
        let cfg = test_agent_cfg(format!("ws://{addr}/ws/agent"), EnforcementMode::Auto);
        let mut last_ban_version = 0;
        let mut needs_full_sync = false;
        connect_and_stream(
            &cfg,
            None,
            None,
            &mut enforcer,
            &mut last_ban_version,
            &mut needs_full_sync,
        )
        .await
        .unwrap();
        server.await.unwrap();

        assert_eq!(last_ban_version, 101);
        assert!(!needs_full_sync);
        let scripts = runner.scripts.lock().unwrap();
        let applied_61 = scripts
            .iter()
            .filter(|script| script.contains("203.0.113.61"))
            .count();
        assert_eq!(applied_61, 1, "incremental v101 deveria ter sido ignorado");
    }

    #[tokio::test]
    async fn ws_failed_refresh_context_blocks_full_sync_until_context_refreshes() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::{Arc, Mutex};

        #[derive(Clone, Default)]
        struct GateRunner {
            scripts: Arc<Mutex<Vec<String>>>,
            fail_refresh: Arc<AtomicBool>,
        }

        impl crate::firewall::NftRunner for GateRunner {
            fn run_script(&self, script: &str) -> Result<()> {
                self.scripts.lock().unwrap().push(script.to_string());
                if self.fail_refresh.load(Ordering::SeqCst) {
                    anyhow::bail!("refresh ainda falhando");
                }
                Ok(())
            }
        }

        let runner = GateRunner::default();
        let (_, _, subnets) = collect_network_addresses();
        let allow = AntiLockoutAllowlist::with_resolv(&[], None, &[], &[], &[]).unwrap();
        let mut enforcer = NftablesEnforcer::new(
            EnforcementMode::Auto,
            NodeExposure::Public,
            subnets,
            allow,
            runner.clone(),
        )
        .unwrap();
        runner.fail_refresh.store(true, Ordering::SeqCst);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let release = runner.fail_refresh.clone();
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
            assert!(matches!(
                read_agent_msg(&mut ws).await,
                AgentMessage::Register(_)
            ));
            send_hub_msg(
                &mut ws,
                &artha_common::HubMessage::BanSync(artha_common::BanSyncDelta {
                    version: 10,
                    bans: vec![test_ban("203.0.113.62", artha_common::BanSource::Auto, 10)],
                    revoked_ips: vec![],
                    full_sync: true,
                }),
            )
            .await;
            sync_with_ping(&mut ws).await;

            release.store(false, Ordering::SeqCst);
            send_hub_msg(
                &mut ws,
                &artha_common::HubMessage::BanSync(artha_common::BanSyncDelta {
                    version: 11,
                    bans: vec![test_ban("203.0.113.63", artha_common::BanSource::Auto, 11)],
                    revoked_ips: vec![],
                    full_sync: true,
                }),
            )
            .await;
            sync_with_ping(&mut ws).await;
            close_and_drain(&mut ws).await;
        });

        let cfg = test_agent_cfg(format!("ws://{addr}/ws/agent"), EnforcementMode::Auto);
        let mut last_ban_version = 0;
        let mut needs_full_sync = false;
        connect_and_stream(
            &cfg,
            None,
            None,
            &mut enforcer,
            &mut last_ban_version,
            &mut needs_full_sync,
        )
        .await
        .unwrap();
        server.await.unwrap();

        assert_eq!(last_ban_version, 11);
        assert!(!needs_full_sync);
        let scripts = runner.scripts.lock().unwrap();
        assert!(scripts.iter().all(|s| !s.contains("203.0.113.62")));
        assert!(scripts.iter().any(|s| s.contains("203.0.113.63")));
    }

    #[tokio::test]
    async fn ws_persistent_nft_failure_rate_limits_recovery_requests() {
        struct AlwaysFailApplyRunner;
        impl crate::firewall::NftRunner for AlwaysFailApplyRunner {
            fn run_script(&self, script: &str) -> Result<()> {
                if script.contains("203.0.113.65") {
                    anyhow::bail!("falha persistente no nft");
                }
                Ok(())
            }
        }

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
            assert!(matches!(
                read_agent_msg(&mut ws).await,
                AgentMessage::Register(_)
            ));
            send_hub_msg(
                &mut ws,
                &artha_common::HubMessage::BanSync(artha_common::BanSyncDelta {
                    version: 100,
                    bans: vec![test_ban("203.0.113.65", artha_common::BanSource::Auto, 100)],
                    revoked_ips: vec![],
                    full_sync: true,
                }),
            )
            .await;
            let first_req = loop {
                match read_agent_msg(&mut ws).await {
                    req @ AgentMessage::BanSyncRequest { .. } => break req,
                    _ => continue,
                }
            };
            assert!(matches!(
                first_req,
                AgentMessage::BanSyncRequest {
                    since_version: 0,
                    ..
                }
            ));

            send_hub_msg(
                &mut ws,
                &artha_common::HubMessage::BanSync(artha_common::BanSyncDelta {
                    version: 100,
                    bans: vec![test_ban("203.0.113.65", artha_common::BanSource::Auto, 100)],
                    revoked_ips: vec![],
                    full_sync: true,
                }),
            )
            .await;
            ws.send(Message::Ping(b"check".to_vec().into()))
                .await
                .unwrap();
            let mut extra_requests = 0usize;
            loop {
                let msg = tokio::time::timeout(Duration::from_secs(2), ws.next())
                    .await
                    .unwrap()
                    .unwrap()
                    .unwrap();
                match msg {
                    Message::Pong(data) if data.as_ref() == b"check" => break,
                    Message::Text(text) => {
                        if let Ok(AgentMessage::BanSyncRequest { .. }) =
                            serde_json::from_str::<AgentMessage>(text.as_str())
                        {
                            extra_requests += 1;
                        }
                    }
                    _ => {}
                }
            }
            assert_eq!(extra_requests, 0, "cooldown deveria impedir retry imediato");
            close_and_drain(&mut ws).await;
        });

        let (_, _, subnets) = collect_network_addresses();
        let allow = AntiLockoutAllowlist::with_resolv(&[], None, &[], &[], &[]).unwrap();
        let mut enforcer = NftablesEnforcer::new(
            EnforcementMode::Auto,
            NodeExposure::Public,
            subnets,
            allow,
            AlwaysFailApplyRunner,
        )
        .unwrap();
        let cfg = test_agent_cfg(format!("ws://{addr}/ws/agent"), EnforcementMode::Auto);
        let mut last_ban_version = 0;
        let mut needs_full_sync = true;
        connect_and_stream(
            &cfg,
            None,
            None,
            &mut enforcer,
            &mut last_ban_version,
            &mut needs_full_sync,
        )
        .await
        .unwrap();
        server.await.unwrap();

        assert_eq!(last_ban_version, 0);
        assert!(needs_full_sync);
    }
}
