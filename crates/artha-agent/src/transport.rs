use crate::arp_watch::collect_arp_table;
use crate::auth_watch::AuthWatcher;
use crate::packet_sniffer::PacketSniffer;
use crate::proc_net::collect_sockets;
use anyhow::Result;
use artha_common::classifier::{classify_ip, is_virtual_docker_iface};
use artha_common::config::{EnforcementMode, NodeExposure};
use artha_common::{AgentMessage, DeviceCapabilities, DeviceInfo, IpScope, TelemetryBatch};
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

pub async fn run_agent(cfg: AgentConfig) -> Result<()> {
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
    loop {
        match connect_and_stream(&cfg, sniffer.as_ref(), auth_watcher.as_mut()).await {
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
        tokio::time::sleep(Duration::from_secs(backoff_secs)).await;
        backoff_secs = (backoff_secs * 2).min(15);
    }
}

async fn connect_and_stream(
    cfg: &AgentConfig,
    sniffer: Option<&PacketSniffer>,
    mut auth_watcher: Option<&mut AuthWatcher>,
) -> Result<()> {
    let mut request = cfg.hub_url.as_str().into_client_request()?;
    if let Some(token) = &cfg.token {
        let header_val = format!("Bearer {token}").parse()?;
        request.headers_mut().insert(AUTHORIZATION, header_val);
    }

    let (ws_stream, _) = connect_async(request).await?;
    info!("Conectado ao Artha Hub em {}", cfg.hub_url);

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
        exposure: resolve_exposure(cfg.exposure, &non_docker_ips),
        enforcement: EnforcementMode::Passive,
        tags: cfg.tags.clone(),
        subnets,
        gateway_ip: gateway.map(|(_, ip)| ip),
        gateway_mac,
    };

    let reg_json = serde_json::to_string(&AgentMessage::Register(device_info))?;
    write.send(Message::Text(reg_json.into())).await?;

    let mut ticker = interval(Duration::from_millis(cfg.poll_ms.max(200)));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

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
            incoming = read.next() => {
                match incoming {
                    Some(Ok(Message::Ping(data))) => {
                        write.send(Message::Pong(data)).await?;
                    }
                    Some(Ok(Message::Close(_))) | None => {
                        return Ok(());
                    }
                    Some(Err(e)) => return Err(e.into()),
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
}
