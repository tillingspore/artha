use crate::classifier::{
    classify_ip, classify_peer_hint, classify_process, is_sensitive_inbound_port,
    is_suspicious_outbound_port, is_virtual_docker_iface, normalize_ip_str,
};
use crate::models::{
    ActiveConnection, AlertKind, AlertSeverity, ConnectionSource, FlowDelta, FlowDirection,
    IpScope, PacketAlertSample, ProcessCategory, Protocol, SecurityAlert, SocketSnapshot,
    TelemetryBatch,
};
use crate::threat_intel::ThreatIntelDb;
use chrono::{DateTime, Duration, Utc};
use serde_json::json;
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::sync::Arc;
use uuid::Uuid;

const UDP_FLOW_TTL_SECS: i64 = 15;
const ALERT_COOLDOWN_SECS: i64 = 30;
const BASELINE_BATCHES: u64 = 2;
const PORT_SCAN_WINDOW_SECS: i64 = 10;
const PORT_SCAN_THRESHOLD: usize = 8;
const SYN_RECV_SCAN_THRESHOLD: usize = 5;
const SYN_FLOOD_WINDOW_SECS: i64 = 5;
const SYN_FLOOD_PER_IP_THRESHOLD: u64 = 40;
const SYN_FLOOD_TOTAL_THRESHOLD: u64 = 100;
const SYN_RECV_FLOOD_THRESHOLD: usize = 20;
const TRAFFIC_FLOOD_WINDOW_SECS: i64 = 5;
const TRAFFIC_FLOOD_THRESHOLD: u64 = 150;
const AUTH_BRUTE_WINDOW_SECS: i64 = 60;
const AUTH_BRUTE_THRESHOLD: usize = 5;
const OUTBOUND_BURST_WINDOW_SECS: i64 = 10;
const OUTBOUND_BURST_THRESHOLD: usize = 20;
const TLS_DOMAIN_TTL_MINS: i64 = 30;
const MAX_TLS_DOMAINS: usize = 4096;

fn shannon_entropy(value: &str) -> f64 {
    let mut counts = HashMap::<u8, usize>::new();
    for b in value.bytes() {
        *counts.entry(b).or_default() += 1;
    }
    let len = value.len() as f64;
    counts
        .values()
        .map(|n| {
            let p = *n as f64 / len;
            -p * p.log2()
        })
        .sum()
}

/// Reverse-DNS and DMARC/DKIM lookups are routine and must not feed DNS alerts.
fn is_benign_dns_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.ends_with("in-addr.arpa")
        || lower.ends_with("ip6.arpa")
        || lower.contains("_dmarc")
        || lower.contains("_domainkey")
}

#[derive(Debug, Clone)]
pub struct EngineOutput {
    pub connections: Vec<ActiveConnection>,
    pub opened: Vec<ActiveConnection>,
    pub closed: Vec<ActiveConnection>,
    pub upserted_alerts: Vec<SecurityAlert>,
}

#[derive(Debug, Clone)]
struct TrackedFlow {
    local_ip: String,
    local_port: u16,
    remote_ip: String,
    remote_port: u16,
    direction: FlowDirection,
    bytes_tx: u64,
    bytes_rx: u64,
    packets_tx: u64,
    packets_rx: u64,
    first_seen: DateTime<Utc>,
    last_seen: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct FlowKey {
    protocol: Protocol,
    local_port: u16,
    remote_ip: String,
    remote_port: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct DedupKey {
    kind: AlertKind,
    subject: String,
}

#[derive(Debug, Clone)]
struct AlertState {
    alert: SecurityAlert,
    last_emitted: DateTime<Utc>,
}

pub struct DeviceEngine {
    device_id: String,
    batches_seen: u64,
    active_connections: HashMap<String, ActiveConnection>,
    tracked_flows: HashMap<FlowKey, TrackedFlow>,
    known_listeners: HashSet<(Protocol, u16)>,
    arp_cache: HashMap<(String, String), String>, // (interface, ip) -> mac
    syn_probes: HashMap<String, VecDeque<(DateTime<Utc>, u16, u32)>>,
    udp_probes: HashMap<String, VecDeque<(DateTime<Utc>, u16, u32)>>,
    icmp_events: HashMap<String, VecDeque<(DateTime<Utc>, u32)>>,
    syn_total_window: VecDeque<(DateTime<Utc>, u32)>,
    auth_failures: HashMap<String, VecDeque<DateTime<Utc>>>,
    outbound_ips: HashMap<String, VecDeque<(DateTime<Utc>, String)>>, // process -> (ts, remote_ip)
    rdns_cache: HashMap<String, String>,
    alerts_by_key: HashMap<DedupKey, AlertState>,
    intel: Arc<ThreatIntelDb>,
    dns_domains: HashMap<String, (String, DateTime<Utc>)>,
    tls_domains: HashMap<(u16, String, u16), (String, DateTime<Utc>)>,
    nxdomain_window: VecDeque<(DateTime<Utc>, String)>,
    exfil_window: HashMap<String, VecDeque<(DateTime<Utc>, u64, u64)>>,
}

impl DeviceEngine {
    pub fn new(device_id: String) -> Self {
        Self::new_with_intel(device_id, Arc::new(ThreatIntelDb::empty()))
    }
    pub fn new_with_intel(device_id: String, intel: Arc<ThreatIntelDb>) -> Self {
        Self {
            device_id,
            batches_seen: 0,
            active_connections: HashMap::new(),
            tracked_flows: HashMap::new(),
            known_listeners: HashSet::new(),
            arp_cache: HashMap::new(),
            syn_probes: HashMap::new(),
            udp_probes: HashMap::new(),
            icmp_events: HashMap::new(),
            syn_total_window: VecDeque::new(),
            auth_failures: HashMap::new(),
            outbound_ips: HashMap::new(),
            rdns_cache: HashMap::new(),
            alerts_by_key: HashMap::new(),
            intel,
            dns_domains: HashMap::new(),
            tls_domains: HashMap::new(),
            nxdomain_window: VecDeque::new(),
            exfil_window: HashMap::new(),
        }
    }

    pub fn current_connections(&self) -> Vec<ActiveConnection> {
        let mut conns: Vec<ActiveConnection> = self.active_connections.values().cloned().collect();
        conns.sort_by_key(|a| std::cmp::Reverse(a.last_seen));
        conns
    }

    pub fn update_rdns(
        &mut self,
        ip: &str,
        rdns: String,
    ) -> (Vec<ActiveConnection>, Vec<SecurityAlert>) {
        self.rdns_cache.insert(ip.to_string(), rdns.clone());
        let mut changed_conns = Vec::new();
        for conn in self.active_connections.values_mut() {
            if conn.remote_ip == ip && conn.remote_rdns.as_deref() != Some(rdns.as_str()) {
                conn.remote_rdns = Some(rdns.clone());
                conn.peer_hint = classify_peer_hint(
                    conn.ip_scope,
                    Some(&rdns),
                    conn.protocol,
                    conn.remote_port,
                    conn.category,
                );
                changed_conns.push(conn.clone());
            }
        }
        let mut changed_alerts = Vec::new();
        for state in self.alerts_by_key.values_mut() {
            if state.alert.source_ip.as_deref() == Some(ip)
                && state.alert.source_rdns.as_deref() != Some(rdns.as_str())
            {
                state.alert.source_rdns = Some(rdns.clone());
                changed_alerts.push(state.alert.clone());
            }
        }
        (changed_conns, changed_alerts)
    }

    pub fn process_batch(
        &mut self,
        batch: TelemetryBatch,
        device_name: &str,
        now: DateTime<Utc>,
    ) -> EngineOutput {
        self.batches_seen += 1;
        for dns in &batch.dns_observations {
            if dns.is_response {
                for ip in &dns.resolved_ips {
                    self.dns_domains.insert(
                        normalize_ip_str(ip),
                        (dns.query_name.to_ascii_lowercase(), now),
                    );
                }
            }
            if dns.is_nxdomain && !is_benign_dns_name(&dns.query_name) {
                self.nxdomain_window
                    .push_back((now, dns.query_name.to_ascii_lowercase()));
            }
        }
        self.dns_domains
            .retain(|_, (_, at)| now.signed_duration_since(*at) <= Duration::minutes(15));
        for tls in &batch.tls_observations {
            if let Some(sni) = &tls.sni {
                self.tls_domains.insert(
                    (
                        tls.local_port,
                        normalize_ip_str(&tls.remote_ip),
                        tls.remote_port,
                    ),
                    (sni.to_ascii_lowercase(), now),
                );
            }
        }
        self.tls_domains.retain(|_, (_, at)| {
            now.signed_duration_since(*at) <= Duration::minutes(TLS_DOMAIN_TTL_MINS)
        });
        if self.tls_domains.len() > MAX_TLS_DOMAINS {
            let excess = self.tls_domains.len() - MAX_TLS_DOMAINS;
            let mut by_age: Vec<((u16, String, u16), DateTime<Utc>)> = self
                .tls_domains
                .iter()
                .map(|(k, (_, at))| (k.clone(), *at))
                .collect();
            by_age.sort_by_key(|(_, at)| *at);
            for (k, _) in by_age.into_iter().take(excess) {
                self.tls_domains.remove(&k);
            }
        }
        while self
            .nxdomain_window
            .front()
            .is_some_and(|(at, _)| now.signed_duration_since(*at) > Duration::seconds(60))
        {
            self.nxdomain_window.pop_front();
        }
        let prev_connections = self.active_connections.clone();
        let mut upserted_alerts: Vec<SecurityAlert> = Vec::new();
        for dns in &batch.dns_observations {
            let hit = self.intel.match_domain(&dns.query_name).or_else(|| {
                dns.resolved_ips.iter().find_map(|raw| {
                    raw.parse::<IpAddr>()
                        .ok()
                        .and_then(|ip| self.intel.match_ip(&ip))
                })
            });
            if let Some(hit) = hit {
                if let Some(a)=self.emit_alert(AlertKind::ThreatIntelMatch,hit.indicator.clone(),AlertSeverity::Critical,format!("Indicador de ameaça detectado: {}",hit.indicator),format!("{} ({})",hit.reason,hit.source),dns.resolved_ips.first().cloned().or_else(||Some(dns.src_ip.clone())),None,json!({"indicator":hit.indicator,"source":hit.source,"reason":hit.reason,"query_name":dns.query_name,"resolved_ips":dns.resolved_ips}),device_name,now){upserted_alerts.push(a);}
            }
        }

        // 1. Update rolling flow deltas from deep packet sniffer.
        self.ingest_flow_deltas(&batch.flow_deltas, now);

        // 2. Collect listening ports from sockets to classify direction accurately.
        let mut current_listeners: HashSet<(Protocol, u16)> = HashSet::new();
        let mut listening_tcp_ports: HashSet<u16> = HashSet::new();
        let mut unconn_udp_by_port: HashMap<u16, &SocketSnapshot> = HashMap::new();

        for sock in &batch.sockets {
            let remote_norm = normalize_ip_str(&sock.remote_ip);
            let is_unspecified_remote = matches!(remote_norm.as_str(), "0.0.0.0" | "::");
            let is_listen = (sock.protocol == Protocol::Tcp && sock.state == "LISTEN")
                || (sock.protocol == Protocol::Udp && is_unspecified_remote);
            if is_listen {
                current_listeners.insert((sock.protocol, sock.local_port));
                if sock.protocol == Protocol::Tcp {
                    listening_tcp_ports.insert(sock.local_port);
                }
                if sock.protocol == Protocol::Udp {
                    // Prefer entry with a known PID if multiple sockets share the port.
                    let should_replace = match unconn_udp_by_port.get(&sock.local_port) {
                        None => true,
                        Some(existing) => existing.pid.is_none() && sock.pid.is_some(),
                    };
                    if should_replace {
                        unconn_udp_by_port.insert(sock.local_port, sock);
                    }
                }
            }
        }

        // 3. Build consolidated ActiveConnection map.
        let mut next_connections: HashMap<String, ActiveConnection> = HashMap::new();
        let mut matched_flow_keys: HashSet<FlowKey> = HashSet::new();
        let mut syn_recv_by_ip: HashMap<String, HashSet<u16>> = HashMap::new();
        let mut total_syn_recv: usize = 0;

        for sock in &batch.sockets {
            let local_ip = normalize_ip_str(&sock.local_ip);
            let remote_ip = normalize_ip_str(&sock.remote_ip);
            let ip_scope = parse_ip_scope(&remote_ip);
            let is_unspecified_remote = ip_scope == IpScope::Unspecified;

            let direction = if (sock.protocol == Protocol::Tcp && sock.state == "LISTEN")
                || (sock.protocol == Protocol::Udp && is_unspecified_remote)
            {
                FlowDirection::Listening
            } else if sock.state == "SYN_RECV"
                || (listening_tcp_ports.contains(&sock.local_port)
                    && sock.local_port != 0
                    && sock.remote_port != sock.local_port)
            {
                FlowDirection::Inbound
            } else if !is_unspecified_remote {
                FlowDirection::Outbound
            } else {
                FlowDirection::Unknown
            };

            let flow_key = FlowKey {
                protocol: sock.protocol,
                local_port: sock.local_port,
                remote_ip: remote_ip.clone(),
                remote_port: sock.remote_port,
            };

            let (bytes_tx, bytes_rx, packets_tx, packets_rx) =
                if let Some(tf) = self.tracked_flows.get(&flow_key) {
                    matched_flow_keys.insert(flow_key);
                    (tf.bytes_tx, tf.bytes_rx, tf.packets_tx, tf.packets_rx)
                } else {
                    (0, 0, 0, 0)
                };

            let id = make_conn_id(
                &self.device_id,
                sock.protocol,
                &local_ip,
                sock.local_port,
                &remote_ip,
                sock.remote_port,
                ConnectionSource::ProcSocket,
            );

            let prev = prev_connections.get(&id);
            let first_seen = prev.map(|c| c.first_seen).unwrap_or(now);
            let remote_rdns = self.rdns_cache.get(&remote_ip).cloned();
            let category = classify_process(
                sock.process_name.as_deref(),
                sock.display_name.as_deref(),
                sock.cmdline.as_deref(),
            );
            let peer_hint = classify_peer_hint(
                ip_scope,
                remote_rdns.as_deref(),
                sock.protocol,
                sock.remote_port,
                category,
            );

            // Preserve accumulated counters if flow was already matched earlier.
            let (btx, brx, ptx, prx) = match prev {
                Some(p) => (
                    bytes_tx.max(p.bytes_tx),
                    bytes_rx.max(p.bytes_rx),
                    packets_tx.max(p.packets_tx),
                    packets_rx.max(p.packets_rx),
                ),
                None => (bytes_tx, bytes_rx, packets_tx, packets_rx),
            };

            let mut conn = ActiveConnection {
                id: id.clone(),
                device_id: self.device_id.clone(),
                device_name: device_name.to_string(),
                protocol: sock.protocol,
                local_ip: local_ip.clone(),
                local_port: sock.local_port,
                remote_ip: remote_ip.clone(),
                remote_port: sock.remote_port,
                state: sock.state.clone(),
                direction,
                source: ConnectionSource::ProcSocket,
                pid: sock.pid,
                process_name: sock.process_name.clone(),
                display_name: sock.display_name.clone(),
                cmdline: sock.cmdline.clone(),
                category,
                ip_scope,
                peer_hint,
                remote_rdns,
                bytes_tx: btx,
                bytes_rx: brx,
                packets_tx: ptx,
                packets_rx: prx,
                first_seen,
                last_seen: now,
                active: true,
                remote_domain: self
                    .tls_domains
                    .get(&(sock.local_port, remote_ip.clone(), sock.remote_port))
                    .map(|(d, _)| d.clone())
                    .or_else(|| self.dns_domains.get(&remote_ip).map(|(d, _)| d.clone())),
                exe_path: sock.exe_path.clone(),
                exe_deleted: sock.exe_deleted,
                threat_match: None,
            };

            if ip_scope == IpScope::Public {
                let hit = remote_ip
                    .parse::<IpAddr>()
                    .ok()
                    .and_then(|ip| self.intel.match_ip(&ip))
                    .or_else(|| {
                        conn.remote_domain
                            .as_deref()
                            .and_then(|d| self.intel.match_domain(d))
                    })
                    .or_else(|| {
                        conn.remote_rdns
                            .as_deref()
                            .and_then(|d| self.intel.match_domain(d))
                    });
                if let Some(hit) = hit {
                    conn.threat_match = Some(hit.indicator.clone());
                    if let Some(alert)=self.emit_alert(AlertKind::ThreatIntelMatch,hit.indicator.clone(),AlertSeverity::Critical,
                        format!("Indicador de ameaça detectado: {}",hit.indicator),format!("{} ({})",hit.reason,hit.source),Some(remote_ip.clone()),conn.process_name.clone(),
                        json!({"indicator":hit.indicator,"source":hit.source,"reason":hit.reason,"remote_domain":conn.remote_domain}),device_name,now) {upserted_alerts.push(alert);}
                }
                let suspect_path = conn
                    .exe_path
                    .as_deref()
                    .filter(|p| {
                        ["/tmp/", "/dev/shm/", "/var/tmp/"]
                            .iter()
                            .any(|x| p.contains(x))
                    })
                    .map(|_| AlertSeverity::High)
                    .or_else(|| {
                        conn.exe_path
                            .as_deref()
                            .filter(|p| p.contains("/Downloads/") || p.contains("/.cache/"))
                            .map(|_| AlertSeverity::Medium)
                    });
                let reverse = conn.protocol == Protocol::Tcp
                    && conn.state == "ESTABLISHED"
                    && ["sh", "bash", "dash", "zsh", "nc", "ncat", "netcat", "socat"]
                        .iter()
                        .any(|x| conn.process_name.as_deref() == Some(*x));
                if conn.exe_deleted || suspect_path.is_some() || reverse {
                    let severity = if conn.exe_deleted || reverse {
                        AlertSeverity::High
                    } else {
                        suspect_path.unwrap_or(AlertSeverity::Medium)
                    };
                    let reason = if conn.exe_deleted {
                        "executável apagado"
                    } else if reverse {
                        "possível reverse shell"
                    } else {
                        "executável em caminho suspeito"
                    };
                    if let Some(alert)=self.emit_alert(AlertKind::SuspiciousProcessNetwork,conn.id.clone(),severity,format!("Atividade suspeita de processo: {reason}"),format!("{} conectou a {}",conn.process_name.as_deref().unwrap_or("processo desconhecido"),remote_ip),Some(remote_ip.clone()),conn.process_name.clone(),json!({"exe_path":conn.exe_path,"exe_deleted":conn.exe_deleted,"reason":reason,"state":conn.state}),device_name,now){upserted_alerts.push(alert);}
                }
                let label = conn
                    .process_name
                    .clone()
                    .or_else(|| conn.display_name.clone())
                    .unwrap_or_else(|| "unknown".into())
                    .to_ascii_lowercase();
                let benign = [
                    "syncthing",
                    "qbittorrent",
                    "transmission",
                    "deluge",
                    "rsync",
                    "scp",
                    "obs",
                    "steam",
                    "git",
                ];
                if conn.category != ProcessCategory::Browser
                    && !benign.iter().any(|b| label.contains(b))
                {
                    let prev_tx = prev.map_or(0, |p| p.bytes_tx);
                    let prev_rx = prev.map_or(0, |p| p.bytes_rx);
                    let q = self.exfil_window.entry(label.clone()).or_default();
                    q.push_back((
                        now,
                        conn.bytes_tx.saturating_sub(prev_tx),
                        conn.bytes_rx.saturating_sub(prev_rx),
                    ));
                    while q.front().is_some_and(|(t, _, _)| {
                        now.signed_duration_since(*t) > Duration::seconds(60)
                    }) {
                        q.pop_front();
                    }
                    let (tx, rx) = q.iter().fold((0u64, 0u64), |(a, b), (_, x, y)| {
                        (a.saturating_add(*x), b.saturating_add(*y))
                    });
                    if tx >= 50 * 1024 * 1024 && tx > rx.saturating_mul(5) {
                        if let Some(a) = self.emit_alert(
                            AlertKind::AnomalousExfiltration,
                            label.clone(),
                            AlertSeverity::High,
                            "Possível exfiltração anômala".into(),
                            format!("{label} enviou {} bytes em 60s", tx),
                            Some(remote_ip.clone()),
                            Some(label.clone()),
                            json!({"bytes_tx":tx,"bytes_rx":rx,"window_secs":60}),
                            device_name,
                            now,
                        ) {
                            upserted_alerts.push(a);
                        }
                    }
                }
            }

            // Track SYN_RECV sockets for port scan / SYN flood detection without raw sockets.
            if sock.protocol == Protocol::Tcp
                && sock.state == "SYN_RECV"
                && ip_scope != IpScope::Loopback
            {
                total_syn_recv += 1;
                syn_recv_by_ip
                    .entry(remote_ip.clone())
                    .or_default()
                    .insert(sock.local_port);
            }

            // Rule 7: UnexpectedInbound on sensitive listening ports.
            if sock.protocol == Protocol::Tcp
                && sock.state == "ESTABLISHED"
                && direction == FlowDirection::Inbound
                && !matches!(
                    ip_scope,
                    IpScope::Loopback | IpScope::Unspecified | IpScope::Multicast
                )
            {
                if let Some(svc) = is_sensitive_inbound_port(sock.local_port) {
                    let sev = if ip_scope == IpScope::Public {
                        AlertSeverity::High
                    } else {
                        AlertSeverity::Medium
                    };
                    if let Some(alert) = self.emit_alert(
                        AlertKind::UnexpectedInbound,
                        remote_ip.clone(),
                        sev,
                        format!("Acesso de entrada em porta sensível ({svc}/TCP {})", sock.local_port),
                        format!(
                            "Conexão estabelecida de {remote_ip}:{} para a porta local {svc} ({}) neste dispositivo.",
                            sock.remote_port, sock.local_port
                        ),
                        Some(remote_ip.clone()),
                        conn.display_name.clone().or_else(|| conn.process_name.clone()),
                        json!({
                            "service": svc,
                            "local_port": sock.local_port,
                            "remote_ip": remote_ip,
                            "remote_port": sock.remote_port,
                            "ip_scope": ip_scope,
                        }),
                        device_name,
                        now,
                    ) {
                        upserted_alerts.push(alert);
                    }
                }
            }

            // Rule 9: SuspiciousOutbound (high-risk ports & non-browser outbound IP burst).
            if direction == FlowDirection::Outbound
                && ip_scope == IpScope::Public
                && !is_unspecified_remote
            {
                let proc_label = conn
                    .display_name
                    .clone()
                    .or_else(|| conn.process_name.clone())
                    .unwrap_or_else(|| "desconhecido".to_string());

                if let Some(reason) = is_suspicious_outbound_port(sock.remote_port) {
                    if let Some(alert) = self.emit_alert(
                        AlertKind::SuspiciousOutbound,
                        format!("out:{proc_label}:{}", sock.remote_port),
                        AlertSeverity::Medium,
                        format!("Conexão de saída para porta incomum ({})", sock.remote_port),
                        format!(
                            "O processo '{proc_label}' conectou a {remote_ip}:{} — {reason}.",
                            sock.remote_port
                        ),
                        Some(remote_ip.clone()),
                        Some(proc_label.clone()),
                        json!({
                            "remote_ip": remote_ip,
                            "remote_port": sock.remote_port,
                            "protocol": sock.protocol,
                            "reason": reason,
                        }),
                        device_name,
                        now,
                    ) {
                        upserted_alerts.push(alert);
                    }
                }

                // Track outbound IP burst for newly opened sockets from non-browser processes.
                if conn.category != ProcessCategory::Browser && !prev_connections.contains_key(&id)
                {
                    let (unique_count, sample_ips) = {
                        let window = self.outbound_ips.entry(proc_label.clone()).or_default();
                        window.push_back((now, remote_ip.clone()));
                        let cutoff = now - Duration::seconds(OUTBOUND_BURST_WINDOW_SECS);
                        while window.front().map(|(ts, _)| *ts < cutoff).unwrap_or(false) {
                            window.pop_front();
                        }
                        let unique_ips: HashSet<&str> =
                            window.iter().map(|(_, ip)| ip.as_str()).collect();
                        let sample: Vec<String> = unique_ips
                            .iter()
                            .take(10)
                            .map(|s| (*s).to_string())
                            .collect();
                        (unique_ips.len(), sample)
                    };
                    if unique_count >= OUTBOUND_BURST_THRESHOLD {
                        if let Some(alert) = self.emit_alert(
                            AlertKind::SuspiciousOutbound,
                            format!("burst:{proc_label}"),
                            AlertSeverity::High,
                            format!("Surto de conexões de saída por '{proc_label}'"),
                            format!(
                                "O processo '{proc_label}' abriu conexões para {unique_count} IPs públicos distintos em {OUTBOUND_BURST_WINDOW_SECS}s."
                            ),
                            Some(remote_ip.clone()),
                            Some(proc_label.clone()),
                            json!({
                                "unique_public_ips": unique_count,
                                "window_secs": OUTBOUND_BURST_WINDOW_SECS,
                                "sample_ips": sample_ips,
                            }),
                            device_name,
                            now,
                        ) {
                            upserted_alerts.push(alert);
                        }
                    }
                }
            }

            next_connections.insert(id, conn);
        }

        let distinct_nxdomain: HashSet<&str> = self
            .nxdomain_window
            .iter()
            .map(|(_, d)| d.as_str())
            .collect();
        if distinct_nxdomain.len() >= 15 {
            if let Some(a) = self.emit_alert(
                AlertKind::DnsAnomaly,
                "nxdomain_burst".into(),
                AlertSeverity::Medium,
                "Surto de respostas DNS NXDOMAIN".into(),
                format!(
                    "{} domínios distintos não foram encontrados em 60s.",
                    distinct_nxdomain.len()
                ),
                None,
                None,
                json!({"distinct_domains":distinct_nxdomain.len()}),
                device_name,
                now,
            ) {
                upserted_alerts.push(a);
            }
        }
        for dns in &batch.dns_observations {
            if dns.is_response {
                continue;
            }
            let lower = dns.query_name.to_ascii_lowercase();
            if is_benign_dns_name(&lower) {
                continue;
            }
            let long = (lower.len() >= 75 && shannon_entropy(&lower) >= 3.8)
                || lower
                    .split('.')
                    .any(|l| l.len() >= 45 && shannon_entropy(l) >= 3.8);
            if long {
                if let Some(a) = self.emit_alert(
                    AlertKind::DnsAnomaly,
                    lower.clone(),
                    AlertSeverity::High,
                    "Possível tunelamento DNS".into(),
                    format!("Consulta DNS longa/suspeita: {lower}"),
                    Some(dns.src_ip.clone()),
                    None,
                    json!({"query_name":lower,"query_type":dns.query_type}),
                    device_name,
                    now,
                ) {
                    upserted_alerts.push(a);
                }
            }
        }

        for tls in &batch.tls_observations {
            if tls.is_tls
                && tls.sni.is_none()
                && tls.remote_port != 853
                && parse_ip_scope(&tls.remote_ip) == IpScope::Public
            {
                if let Some(a) = self.emit_alert(
                    AlertKind::SuspiciousTls,
                    format!("{}:{}", tls.remote_ip, tls.remote_port),
                    AlertSeverity::Medium,
                    "TLS sem SNI".into(),
                    format!(
                        "ClientHello TLS sem SNI para {}:{}",
                        tls.remote_ip, tls.remote_port
                    ),
                    Some(tls.remote_ip.clone()),
                    None,
                    json!({"remote_ip":tls.remote_ip,"remote_port":tls.remote_port}),
                    device_name,
                    now,
                ) {
                    upserted_alerts.push(a);
                }
            }
        }

        // 4. Correlate unmatched UDP flows from AF_PACKET with local UNCONN UDP sockets (e.g., P2P games!).
        let flow_cutoff = now - Duration::seconds(UDP_FLOW_TTL_SECS);
        self.tracked_flows
            .retain(|_, tf| tf.last_seen >= flow_cutoff);

        let mut pending_intel = Vec::new();
        for (fkey, tf) in &self.tracked_flows {
            if fkey.protocol != Protocol::Udp || matched_flow_keys.contains(fkey) {
                continue;
            }
            let ip_scope = parse_ip_scope(&tf.remote_ip);
            if matches!(ip_scope, IpScope::Unspecified | IpScope::Multicast) {
                continue;
            }
            let Some(sock) = unconn_udp_by_port.get(&tf.local_port) else {
                continue;
            };
            let id = make_conn_id(
                &self.device_id,
                Protocol::Udp,
                &tf.local_ip,
                tf.local_port,
                &tf.remote_ip,
                tf.remote_port,
                ConnectionSource::FlowCorrelated,
            );
            let category = classify_process(
                sock.process_name.as_deref(),
                sock.display_name.as_deref(),
                sock.cmdline.as_deref(),
            );
            let remote_rdns = self.rdns_cache.get(&tf.remote_ip).cloned();
            let peer_hint = classify_peer_hint(
                ip_scope,
                remote_rdns.as_deref(),
                Protocol::Udp,
                tf.remote_port,
                category,
            );

            let mut conn = ActiveConnection {
                id: id.clone(),
                device_id: self.device_id.clone(),
                device_name: device_name.to_string(),
                protocol: Protocol::Udp,
                local_ip: tf.local_ip.clone(),
                local_port: tf.local_port,
                remote_ip: tf.remote_ip.clone(),
                remote_port: tf.remote_port,
                state: "ACTIVE_FLOW".to_string(),
                direction: tf.direction,
                source: ConnectionSource::FlowCorrelated,
                pid: sock.pid,
                process_name: sock.process_name.clone(),
                display_name: sock.display_name.clone(),
                cmdline: sock.cmdline.clone(),
                category,
                ip_scope,
                peer_hint,
                remote_rdns,
                bytes_tx: tf.bytes_tx,
                bytes_rx: tf.bytes_rx,
                packets_tx: tf.packets_tx,
                packets_rx: tf.packets_rx,
                first_seen: tf.first_seen,
                last_seen: tf.last_seen,
                active: true,
                remote_domain: self
                    .tls_domains
                    .get(&(tf.local_port, tf.remote_ip.clone(), tf.remote_port))
                    .map(|(d, _)| d.clone())
                    .or_else(|| self.dns_domains.get(&tf.remote_ip).map(|(d, _)| d.clone())),
                exe_path: sock.exe_path.clone(),
                exe_deleted: sock.exe_deleted,
                threat_match: None,
            };
            if ip_scope == IpScope::Public {
                let hit = tf
                    .remote_ip
                    .parse::<IpAddr>()
                    .ok()
                    .and_then(|ip| self.intel.match_ip(&ip))
                    .or_else(|| {
                        conn.remote_domain
                            .as_deref()
                            .and_then(|d| self.intel.match_domain(d))
                    })
                    .or_else(|| {
                        conn.remote_rdns
                            .as_deref()
                            .and_then(|d| self.intel.match_domain(d))
                    });
                if let Some(hit) = hit {
                    conn.threat_match = Some(hit.indicator.clone());
                    pending_intel.push((
                        tf.remote_ip.clone(),
                        conn.process_name.clone(),
                        conn.remote_domain.clone(),
                        hit,
                    ));
                }
            }
            next_connections.insert(id, conn);
        }
        for (remote_ip, process_name, remote_domain, hit) in pending_intel {
            if let Some(alert) = self.emit_alert(AlertKind::ThreatIntelMatch, hit.indicator.clone(), AlertSeverity::Critical,
                format!("Indicador de ameaça detectado: {}", hit.indicator), format!("{} ({})", hit.reason, hit.source),
                Some(remote_ip), process_name,
                json!({"indicator":hit.indicator,"source":hit.source,"reason":hit.reason,"remote_domain":remote_domain}), device_name, now) {
                upserted_alerts.push(alert);
            }
        }

        // 5. Rule 8: NewListener (after initial baseline batches).
        if self.batches_seen > BASELINE_BATCHES {
            for sock in &batch.sockets {
                let is_tcp_listen = sock.protocol == Protocol::Tcp && sock.state == "LISTEN";
                let is_udp_listen = sock.protocol == Protocol::Udp
                    && matches!(normalize_ip_str(&sock.remote_ip).as_str(), "0.0.0.0" | "::");
                if !is_tcp_listen && !is_udp_listen {
                    continue;
                }
                let local_ip = normalize_ip_str(&sock.local_ip);
                let local_scope = parse_ip_scope(&local_ip);
                if local_scope == IpScope::Loopback {
                    continue;
                }
                let key = (sock.protocol, sock.local_port);
                if !self.known_listeners.contains(&key) {
                    let sensitive = is_sensitive_inbound_port(sock.local_port);
                    let sev = if sensitive.is_some() {
                        AlertSeverity::Medium
                    } else {
                        AlertSeverity::Low
                    };
                    let proc_label = sock
                        .display_name
                        .clone()
                        .or_else(|| sock.process_name.clone())
                        .unwrap_or_else(|| "desconhecido".to_string());
                    let title = match sensitive {
                        Some(svc) => format!(
                            "Nova porta sensível exposta: {svc} ({}/{})",
                            sock.protocol.as_str().to_uppercase(),
                            sock.local_port
                        ),
                        None => format!(
                            "Nova porta em escuta: {}/{}",
                            sock.protocol.as_str().to_uppercase(),
                            sock.local_port
                        ),
                    };
                    if let Some(alert) = self.emit_alert(
                        AlertKind::NewListener,
                        format!("listen:{}:{}", sock.protocol.as_str(), sock.local_port),
                        sev,
                        title,
                        format!(
                            "O processo '{proc_label}' abriu escuta em {local_ip}:{} ({}).",
                            sock.local_port,
                            sock.protocol.as_str().to_uppercase()
                        ),
                        None,
                        Some(proc_label),
                        json!({
                            "protocol": sock.protocol,
                            "local_ip": local_ip,
                            "local_port": sock.local_port,
                            "sensitive_service": sensitive,
                        }),
                        device_name,
                        now,
                    ) {
                        upserted_alerts.push(alert);
                    }
                }
            }
        }
        self.known_listeners.extend(current_listeners);

        // 6. Rule 1 & 3 (socket fallback): SYN_RECV-based Port Scan & SYN Flood.
        for (src_ip, ports) in &syn_recv_by_ip {
            if ports.len() >= SYN_RECV_SCAN_THRESHOLD {
                let mut port_list: Vec<u16> = ports.iter().copied().collect();
                port_list.sort();
                if let Some(alert) = self.emit_alert(
                    AlertKind::PortScan,
                    src_ip.clone(),
                    AlertSeverity::High,
                    format!("Possível Port Scan TCP de {src_ip}"),
                    format!(
                        "{src_ip} manteve {} conexões SYN_RECV em portas distintas.",
                        ports.len()
                    ),
                    Some(src_ip.clone()),
                    None,
                    json!({
                        "source": "proc_sockets",
                        "distinct_ports": ports.len(),
                        "ports": port_list.into_iter().take(20).collect::<Vec<_>>(),
                    }),
                    device_name,
                    now,
                ) {
                    upserted_alerts.push(alert);
                }
            }
        }
        if total_syn_recv >= SYN_RECV_FLOOD_THRESHOLD {
            if let Some(alert) = self.emit_alert(
                AlertKind::SynFlood,
                "global_syn_recv".to_string(),
                AlertSeverity::Critical,
                "Possível SYN Flood detectado (SYN_RECV elevado)".to_string(),
                format!("Há {total_syn_recv} sockets em estado SYN_RECV simultaneamente."),
                None,
                None,
                json!({
                    "source": "proc_sockets",
                    "syn_recv_count": total_syn_recv,
                }),
                device_name,
                now,
            ) {
                upserted_alerts.push(alert);
            }
        }

        // 7. Rules 1, 2, 3, 4 & 5 from deep packet samples.
        self.process_packet_samples(
            &batch.packet_samples,
            device_name,
            now,
            &mut upserted_alerts,
        );

        // 8. Rule 5 from /proc/net/arp (ignoring Docker virtual bridges).
        for entry in &batch.arp_table {
            if is_virtual_docker_iface(&entry.interface) {
                continue;
            }
            let mac = entry.mac.to_ascii_lowercase();
            if mac == "00:00:00:00:00:00" {
                continue;
            }
            let ip = normalize_ip_str(&entry.ip);
            let key = (entry.interface.clone(), ip.clone());
            if let Some(old_mac) = self.arp_cache.get(&key) {
                if old_mac != &mac {
                    let old_mac_cloned = old_mac.clone();
                    if let Some(alert) = self.emit_alert(
                        AlertKind::ArpSpoofing,
                        format!("arp:{ip}"),
                        AlertSeverity::Critical,
                        format!("Possível ARP Spoofing para {ip}"),
                        format!(
                            "O endereço MAC de {ip} na interface {} mudou de {old_mac_cloned} para {mac}.",
                            entry.interface
                        ),
                        Some(ip.clone()),
                        None,
                        json!({
                            "source": "proc_arp",
                            "ip": ip,
                            "old_mac": old_mac_cloned,
                            "new_mac": mac,
                            "interface": entry.interface,
                        }),
                        device_name,
                        now,
                    ) {
                        upserted_alerts.push(alert);
                    }
                }
            }
            self.arp_cache.insert(key, mac);
        }

        // 9. Rule 6: AuthBruteForce from journalctl SSH/PAM events.
        for ev in &batch.auth_events {
            let subject = ev
                .source_ip
                .as_deref()
                .map(normalize_ip_str)
                .unwrap_or_else(|| format!("svc:{}", ev.service));
            let window = self.auth_failures.entry(subject.clone()).or_default();
            window.push_back(ev.timestamp);
            let cutoff = now - Duration::seconds(AUTH_BRUTE_WINDOW_SECS);
            while window.front().map(|ts| *ts < cutoff).unwrap_or(false) {
                window.pop_front();
            }
            if window.len() >= AUTH_BRUTE_THRESHOLD {
                let src_ip = ev.source_ip.as_deref().map(normalize_ip_str);
                let count = window.len();
                if let Some(alert) = self.emit_alert(
                    AlertKind::AuthBruteForce,
                    subject,
                    AlertSeverity::High,
                    format!("Possível força bruta em {}", ev.service),
                    format!(
                        "{count} falhas de autenticação em {AUTH_BRUTE_WINDOW_SECS}s no serviço '{}'{}.",
                        ev.service,
                        src_ip
                            .as_deref()
                            .map(|ip| format!(" vindas de {ip}"))
                            .unwrap_or_default()
                    ),
                    src_ip,
                    Some(ev.service.clone()),
                    json!({
                        "service": ev.service,
                        "failures_in_window": count,
                        "window_secs": AUTH_BRUTE_WINDOW_SECS,
                        "last_user": ev.username,
                        "sample_line": ev.raw_line,
                    }),
                    device_name,
                    now,
                ) {
                    upserted_alerts.push(alert);
                }
            }
        }

        // 10. Compute opened/closed diffs.
        let mut opened = Vec::new();
        let mut closed = Vec::new();
        for (id, conn) in &next_connections {
            if !prev_connections.contains_key(id) {
                opened.push(conn.clone());
            }
        }
        for (id, mut conn) in prev_connections {
            if !next_connections.contains_key(&id) {
                conn.active = false;
                conn.last_seen = now;
                closed.push(conn);
            }
        }

        self.active_connections = next_connections;
        let connections = self.current_connections();

        EngineOutput {
            connections,
            opened,
            closed,
            upserted_alerts,
        }
    }

    fn ingest_flow_deltas(&mut self, deltas: &[FlowDelta], now: DateTime<Utc>) {
        for d in deltas {
            let local_ip = normalize_ip_str(&d.local_ip);
            let remote_ip = normalize_ip_str(&d.remote_ip);
            let key = FlowKey {
                protocol: d.protocol,
                local_port: d.local_port,
                remote_ip: remote_ip.clone(),
                remote_port: d.remote_port,
            };
            let entry = self
                .tracked_flows
                .entry(key)
                .or_insert_with(|| TrackedFlow {
                    local_ip: local_ip.clone(),
                    local_port: d.local_port,
                    remote_ip: remote_ip.clone(),
                    remote_port: d.remote_port,
                    direction: d.direction,
                    bytes_tx: 0,
                    bytes_rx: 0,
                    packets_tx: 0,
                    packets_rx: 0,
                    first_seen: now,
                    last_seen: now,
                });
            entry.bytes_tx = entry.bytes_tx.saturating_add(d.bytes_tx);
            entry.bytes_rx = entry.bytes_rx.saturating_add(d.bytes_rx);
            entry.packets_tx = entry.packets_tx.saturating_add(d.packets_tx);
            entry.packets_rx = entry.packets_rx.saturating_add(d.packets_rx);
            entry.last_seen = now;
            if entry.direction == FlowDirection::Unknown && d.direction != FlowDirection::Unknown {
                entry.direction = d.direction;
            }
        }
    }

    fn process_packet_samples(
        &mut self,
        samples: &[PacketAlertSample],
        device_name: &str,
        now: DateTime<Utc>,
        out: &mut Vec<SecurityAlert>,
    ) {
        let scan_cutoff = now - Duration::seconds(PORT_SCAN_WINDOW_SECS);
        let syn_cutoff = now - Duration::seconds(SYN_FLOOD_WINDOW_SECS);
        let flood_cutoff = now - Duration::seconds(TRAFFIC_FLOOD_WINDOW_SECS);

        for sample in samples {
            match sample {
                PacketAlertSample::SynProbe {
                    src_ip,
                    dst_port,
                    count,
                } => {
                    let ip = normalize_ip_str(src_ip);
                    let (distinct_count, sorted_ports, ip_syn_count) = {
                        let window = self.syn_probes.entry(ip.clone()).or_default();
                        window.push_back((now, *dst_port, *count));
                        while window
                            .front()
                            .map(|(ts, _, _)| *ts < scan_cutoff)
                            .unwrap_or(false)
                        {
                            window.pop_front();
                        }
                        let distinct_ports: HashSet<u16> =
                            window.iter().map(|(_, p, _)| *p).collect();
                        let mut sorted: Vec<u16> = distinct_ports.iter().copied().collect();
                        sorted.sort();
                        let syn_count: u64 = window
                            .iter()
                            .filter(|(ts, _, _)| *ts >= syn_cutoff)
                            .map(|(_, _, c)| u64::from(*c))
                            .sum();
                        (distinct_ports.len(), sorted, syn_count)
                    };

                    // Distinct ports -> PortScan
                    if distinct_count >= PORT_SCAN_THRESHOLD {
                        if let Some(alert) = self.emit_alert(
                            AlertKind::PortScan,
                            ip.clone(),
                            AlertSeverity::High,
                            format!("Port Scan TCP detectado de {ip}"),
                            format!(
                                "{ip} sondou {distinct_count} portas TCP distintas nos últimos {PORT_SCAN_WINDOW_SECS}s."
                            ),
                            Some(ip.clone()),
                            None,
                            json!({
                                "protocol": "tcp",
                                "distinct_ports": distinct_count,
                                "window_secs": PORT_SCAN_WINDOW_SECS,
                                "ports": sorted_ports.into_iter().take(25).collect::<Vec<_>>(),
                            }),
                            device_name,
                            now,
                        ) {
                            out.push(alert);
                        }
                    }

                    // Per-IP SYN Flood
                    if ip_syn_count >= SYN_FLOOD_PER_IP_THRESHOLD {
                        if let Some(alert) = self.emit_alert(
                            AlertKind::SynFlood,
                            ip.clone(),
                            AlertSeverity::Critical,
                            format!("SYN Flood detectado de {ip}"),
                            format!(
                                "{ip} enviou {ip_syn_count} pacotes TCP SYN em {SYN_FLOOD_WINDOW_SECS}s."
                            ),
                            Some(ip.clone()),
                            None,
                            json!({
                                "syn_count": ip_syn_count,
                                "window_secs": SYN_FLOOD_WINDOW_SECS,
                                "last_port": dst_port,
                            }),
                            device_name,
                            now,
                        ) {
                            out.push(alert);
                        }
                    }

                    // Global SYN Flood
                    self.syn_total_window.push_back((now, *count));
                    while self
                        .syn_total_window
                        .front()
                        .map(|(ts, _)| *ts < syn_cutoff)
                        .unwrap_or(false)
                    {
                        self.syn_total_window.pop_front();
                    }
                    let total_syn: u64 = self
                        .syn_total_window
                        .iter()
                        .map(|(_, c)| u64::from(*c))
                        .sum();
                    if total_syn >= SYN_FLOOD_TOTAL_THRESHOLD {
                        if let Some(alert) = self.emit_alert(
                            AlertKind::SynFlood,
                            "global_syn_total".to_string(),
                            AlertSeverity::Critical,
                            "SYN Flood distribuído detectado".to_string(),
                            format!(
                                "Recebidos {total_syn} pacotes TCP SYN totais em {SYN_FLOOD_WINDOW_SECS}s."
                            ),
                            None,
                            None,
                            json!({
                                "total_syn_count": total_syn,
                                "window_secs": SYN_FLOOD_WINDOW_SECS,
                            }),
                            device_name,
                            now,
                        ) {
                            out.push(alert);
                        }
                    }
                }
                PacketAlertSample::StealthTcp {
                    src_ip,
                    dst_port,
                    flags_label,
                    count,
                } => {
                    let ip = normalize_ip_str(src_ip);
                    if let Some(alert) = self.emit_alert(
                        AlertKind::StealthScan,
                        ip.clone(),
                        AlertSeverity::High,
                        format!("Varredura furtiva TCP ({flags_label}) de {ip}"),
                        format!(
                            "Recebidos {count} pacotes TCP com flags anômalas '{flags_label}' para a porta {dst_port}."
                        ),
                        Some(ip.clone()),
                        None,
                        json!({
                            "flags": flags_label,
                            "dst_port": dst_port,
                            "count": count,
                        }),
                        device_name,
                        now,
                    ) {
                        out.push(alert);
                    }
                }
                PacketAlertSample::UnsolicitedUdp {
                    src_ip,
                    dst_port,
                    count,
                } => {
                    let ip = normalize_ip_str(src_ip);
                    let (distinct_count, sorted_ports, udp_count) = {
                        let window = self.udp_probes.entry(ip.clone()).or_default();
                        window.push_back((now, *dst_port, *count));
                        while window
                            .front()
                            .map(|(ts, _, _)| *ts < scan_cutoff)
                            .unwrap_or(false)
                        {
                            window.pop_front();
                        }
                        let distinct_ports: HashSet<u16> =
                            window.iter().map(|(_, p, _)| *p).collect();
                        let mut sorted: Vec<u16> = distinct_ports.iter().copied().collect();
                        sorted.sort();
                        let count_val: u64 = window
                            .iter()
                            .filter(|(ts, _, _)| *ts >= flood_cutoff)
                            .map(|(_, _, c)| u64::from(*c))
                            .sum();
                        (distinct_ports.len(), sorted, count_val)
                    };

                    if distinct_count >= PORT_SCAN_THRESHOLD {
                        if let Some(alert) = self.emit_alert(
                            AlertKind::PortScan,
                            ip.clone(),
                            AlertSeverity::High,
                            format!("Port Scan UDP detectado de {ip}"),
                            format!(
                                "{ip} enviou sondagens UDP para {distinct_count} portas distintas em {PORT_SCAN_WINDOW_SECS}s."
                            ),
                            Some(ip.clone()),
                            None,
                            json!({
                                "protocol": "udp",
                                "distinct_ports": distinct_count,
                                "window_secs": PORT_SCAN_WINDOW_SECS,
                                "ports": sorted_ports.into_iter().take(25).collect::<Vec<_>>(),
                            }),
                            device_name,
                            now,
                        ) {
                            out.push(alert);
                        }
                    }

                    if udp_count >= TRAFFIC_FLOOD_THRESHOLD {
                        if let Some(alert) = self.emit_alert(
                            AlertKind::TrafficFlood,
                            format!("udp:{ip}"),
                            AlertSeverity::High,
                            format!("Possível UDP Flood de {ip}"),
                            format!(
                                "{ip} enviou {udp_count} pacotes UDP não solicitados em {TRAFFIC_FLOOD_WINDOW_SECS}s."
                            ),
                            Some(ip.clone()),
                            None,
                            json!({
                                "protocol": "udp",
                                "packet_count": udp_count,
                                "window_secs": TRAFFIC_FLOOD_WINDOW_SECS,
                                "last_port": dst_port,
                            }),
                            device_name,
                            now,
                        ) {
                            out.push(alert);
                        }
                    }
                }
                PacketAlertSample::IcmpFlood { src_ip, count } => {
                    let ip = normalize_ip_str(src_ip);
                    let window = self.icmp_events.entry(ip.clone()).or_default();
                    window.push_back((now, *count));
                    while window
                        .front()
                        .map(|(ts, _)| *ts < flood_cutoff)
                        .unwrap_or(false)
                    {
                        window.pop_front();
                    }
                    let total: u64 = window.iter().map(|(_, c)| u64::from(*c)).sum();
                    if total >= TRAFFIC_FLOOD_THRESHOLD {
                        if let Some(alert) = self.emit_alert(
                            AlertKind::TrafficFlood,
                            format!("icmp:{ip}"),
                            AlertSeverity::High,
                            format!("Possível ICMP Flood de {ip}"),
                            format!(
                                "{ip} enviou {total} pacotes ICMP em {TRAFFIC_FLOOD_WINDOW_SECS}s."
                            ),
                            Some(ip.clone()),
                            None,
                            json!({
                                "protocol": "icmp",
                                "packet_count": total,
                                "window_secs": TRAFFIC_FLOOD_WINDOW_SECS,
                            }),
                            device_name,
                            now,
                        ) {
                            out.push(alert);
                        }
                    }
                }
                PacketAlertSample::ArpConflict {
                    ip,
                    old_mac,
                    new_mac,
                    interface,
                } => {
                    if is_virtual_docker_iface(interface) {
                        continue;
                    }
                    let norm_ip = normalize_ip_str(ip);
                    if let Some(alert) = self.emit_alert(
                        AlertKind::ArpSpoofing,
                        format!("arp:{norm_ip}"),
                        AlertSeverity::Critical,
                        format!("Conflito ARP em tempo real para {norm_ip}"),
                        format!(
                            "Detectada troca de MAC para {norm_ip} em {interface}: {old_mac} -> {new_mac}."
                        ),
                        Some(norm_ip.clone()),
                        None,
                        json!({
                            "source": "packet_sniffer",
                            "ip": norm_ip,
                            "old_mac": old_mac,
                            "new_mac": new_mac,
                            "interface": interface,
                        }),
                        device_name,
                        now,
                    ) {
                        out.push(alert);
                    }
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_alert(
        &mut self,
        kind: AlertKind,
        subject: String,
        severity: AlertSeverity,
        title: String,
        description: String,
        source_ip: Option<String>,
        process_name: Option<String>,
        evidence: serde_json::Value,
        device_name: &str,
        now: DateTime<Utc>,
    ) -> Option<SecurityAlert> {
        let key = DedupKey { kind, subject };
        let source_rdns = source_ip
            .as_deref()
            .and_then(|ip| self.rdns_cache.get(ip).cloned());

        if let Some(existing) = self.alerts_by_key.get_mut(&key) {
            let within_cooldown =
                (now - existing.last_emitted) < Duration::seconds(ALERT_COOLDOWN_SECS);
            existing.alert.event_count = existing.alert.event_count.saturating_add(1);
            existing.alert.last_seen = now;
            existing.alert.evidence = evidence;
            existing.alert.title = title;
            existing.alert.description = description;
            if existing.alert.severity < severity {
                existing.alert.severity = severity;
            }
            if source_rdns.is_some() {
                existing.alert.source_rdns = source_rdns;
            }
            if within_cooldown {
                // Still emit updated alert so dashboard keeps counters fresh in real time.
                return Some(existing.alert.clone());
            }
            if existing.alert.acknowledged {
                existing.alert.acknowledged = false;
            }
            existing.last_emitted = now;
            return Some(existing.alert.clone());
        }

        let alert = SecurityAlert {
            id: Uuid::new_v4().to_string(),
            device_id: self.device_id.clone(),
            device_name: device_name.to_string(),
            kind,
            severity,
            title,
            description,
            source_ip,
            source_rdns,
            process_name,
            evidence,
            event_count: 1,
            first_seen: now,
            last_seen: now,
            acknowledged: false,
        };
        self.alerts_by_key.insert(
            key,
            AlertState {
                alert: alert.clone(),
                last_emitted: now,
            },
        );
        Some(alert)
    }

    pub fn acknowledge_alert(&mut self, alert_id: &str) -> Option<SecurityAlert> {
        for state in self.alerts_by_key.values_mut() {
            if state.alert.id == alert_id {
                state.alert.acknowledged = true;
                return Some(state.alert.clone());
            }
        }
        None
    }
}

fn parse_ip_scope(ip: &str) -> IpScope {
    match ip.parse::<IpAddr>() {
        Ok(addr) => classify_ip(addr),
        Err(_) => IpScope::Unspecified,
    }
}

fn make_conn_id(
    device_id: &str,
    proto: Protocol,
    local_ip: &str,
    local_port: u16,
    remote_ip: &str,
    remote_port: u16,
    source: ConnectionSource,
) -> String {
    let src_tag = match source {
        ConnectionSource::ProcSocket => "s",
        ConnectionSource::FlowCorrelated => "f",
    };
    format!(
        "{device_id}:{src_tag}:{}:{local_ip}:{local_port}->{remote_ip}:{remote_port}",
        proto.as_str()
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{ArpEntry, AuthFailureEvent, DnsObservation, PeerHint, TlsSniObservation};

    fn empty_batch(now: DateTime<Utc>) -> TelemetryBatch {
        TelemetryBatch {
            device_id: "dev-1".into(),
            timestamp: now,
            sockets: vec![],
            flow_deltas: vec![],
            packet_samples: vec![],
            arp_table: vec![],
            auth_events: vec![],
            dns_observations: vec![],
            tls_observations: vec![],
        }
    }

    fn game_unconn_socket() -> SocketSnapshot {
        SocketSnapshot {
            protocol: Protocol::Udp,
            local_ip: "0.0.0.0".into(),
            local_port: 3659,
            remote_ip: "0.0.0.0".into(),
            remote_port: 0,
            state: "UNCONN".into(),
            inode: 42,
            pid: Some(1234),
            process_name: Some("wine64-preloader".into()),
            display_name: Some("Elden Ring".into()),
            cmdline: Some("/steamapps/common/Elden Ring/Game/eldenring.exe".into()),
            uid: 1000,
            exe_path: None,
            exe_deleted: false,
        }
    }

    #[test]
    fn test_udp_p2p_flow_correlated_with_game_socket() {
        let mut engine = DeviceEngine::new("dev-1".into());
        let t0 = Utc::now();

        let mut b = empty_batch(t0);
        b.sockets.push(game_unconn_socket());
        b.flow_deltas.push(FlowDelta {
            protocol: Protocol::Udp,
            local_ip: "192.168.1.10".into(),
            local_port: 3659,
            remote_ip: "187.45.12.99".into(),
            remote_port: 54122,
            direction: FlowDirection::Outbound,
            bytes_tx: 1200,
            bytes_rx: 2400,
            packets_tx: 10,
            packets_rx: 18,
            seen_syn: false,
            seen_ack: false,
        });

        let out = engine.process_batch(b, "pc-gamer", t0);
        let peer = out
            .connections
            .iter()
            .find(|c| c.remote_ip == "187.45.12.99")
            .expect("peer UDP flow should be correlated with game socket");

        assert_eq!(peer.source, ConnectionSource::FlowCorrelated);
        assert_eq!(peer.display_name.as_deref(), Some("Elden Ring"));
        assert_eq!(peer.category, ProcessCategory::Game);
        assert_eq!(peer.peer_hint, PeerHint::DirectPeerCandidate);
        assert_eq!(peer.bytes_tx, 1200);
        assert_eq!(peer.bytes_rx, 2400);

        // Stays alive within 15s TTL even when no new packets arrive.
        let mut b2 = empty_batch(t0 + Duration::seconds(5));
        b2.sockets.push(game_unconn_socket());
        let out2 = engine.process_batch(b2, "pc-gamer", t0 + Duration::seconds(5));
        assert!(out2
            .connections
            .iter()
            .any(|c| c.remote_ip == "187.45.12.99"));

        // Expires after 15s TTL.
        let mut b3 = empty_batch(t0 + Duration::seconds(20));
        b3.sockets.push(game_unconn_socket());
        let out3 = engine.process_batch(b3, "pc-gamer", t0 + Duration::seconds(20));
        assert!(!out3
            .connections
            .iter()
            .any(|c| c.remote_ip == "187.45.12.99"));
        assert!(out3.closed.iter().any(|c| c.remote_ip == "187.45.12.99"));
    }

    #[test]
    fn test_port_scan_and_deduplication() {
        let mut engine = DeviceEngine::new("dev-1".into());
        let t0 = Utc::now();

        let mut b = empty_batch(t0);
        for port in 20..29 {
            b.packet_samples.push(PacketAlertSample::SynProbe {
                src_ip: "203.0.113.5".into(),
                dst_port: port,
                count: 1,
            });
        }
        let out = engine.process_batch(b, "pc", t0);
        let scans: Vec<_> = out
            .upserted_alerts
            .iter()
            .filter(|a| a.kind == AlertKind::PortScan)
            .collect();
        assert!(!scans.is_empty());
        assert_eq!(scans[0].severity, AlertSeverity::High);
        let first_id = scans[0].id.clone();

        // Another probe keeps the same alert ID and increments event_count.
        let mut b2 = empty_batch(t0 + Duration::seconds(2));
        b2.packet_samples.push(PacketAlertSample::SynProbe {
            src_ip: "203.0.113.5".into(),
            dst_port: 80,
            count: 1,
        });
        let out2 = engine.process_batch(b2, "pc", t0 + Duration::seconds(2));
        let updated = out2
            .upserted_alerts
            .iter()
            .find(|a| a.kind == AlertKind::PortScan)
            .expect("scan alert should update");
        assert_eq!(updated.id, first_id);
        assert!(updated.event_count > 1);
    }

    #[test]
    fn test_stealth_scan_syn_flood_and_traffic_flood() {
        let mut engine = DeviceEngine::new("dev-1".into());
        let t0 = Utc::now();
        let mut b = empty_batch(t0);
        b.packet_samples.push(PacketAlertSample::StealthTcp {
            src_ip: "198.51.100.2".into(),
            dst_port: 22,
            flags_label: "XMAS".into(),
            count: 1,
        });
        b.packet_samples.push(PacketAlertSample::SynProbe {
            src_ip: "198.51.100.3".into(),
            dst_port: 443,
            count: 45,
        });
        b.packet_samples.push(PacketAlertSample::UnsolicitedUdp {
            src_ip: "198.51.100.4".into(),
            dst_port: 53,
            count: 160,
        });
        b.packet_samples.push(PacketAlertSample::IcmpFlood {
            src_ip: "198.51.100.5".into(),
            count: 160,
        });

        let out = engine.process_batch(b, "pc", t0);
        assert!(out
            .upserted_alerts
            .iter()
            .any(|a| a.kind == AlertKind::StealthScan));
        assert!(out
            .upserted_alerts
            .iter()
            .any(|a| a.kind == AlertKind::SynFlood && a.severity == AlertSeverity::Critical));
        let floods = out
            .upserted_alerts
            .iter()
            .filter(|a| a.kind == AlertKind::TrafficFlood)
            .count();
        assert_eq!(floods, 2);
    }

    #[test]
    fn test_arp_spoofing_ignores_docker_bridges() {
        let mut engine = DeviceEngine::new("dev-1".into());
        let t0 = Utc::now();

        let mut b1 = empty_batch(t0);
        b1.arp_table = vec![
            ArpEntry {
                ip: "192.168.0.1".into(),
                mac: "aa:bb:cc:dd:ee:01".into(),
                interface: "wlp0s20f3".into(),
            },
            ArpEntry {
                ip: "172.22.0.2".into(),
                mac: "fe:60:a4:2a:e0:f4".into(),
                interface: "br-aea9f4b90ea5".into(),
            },
        ];
        assert!(engine
            .process_batch(b1, "pc", t0)
            .upserted_alerts
            .is_empty());

        let mut b2 = empty_batch(t0 + Duration::seconds(1));
        b2.arp_table = vec![
            ArpEntry {
                ip: "192.168.0.1".into(),
                mac: "de:ad:be:ef:00:02".into(),
                interface: "wlp0s20f3".into(),
            },
            ArpEntry {
                ip: "172.22.0.2".into(),
                mac: "11:22:33:44:55:66".into(),
                interface: "br-aea9f4b90ea5".into(),
            },
        ];
        let out = engine.process_batch(b2, "pc", t0 + Duration::seconds(1));
        let arp_alerts: Vec<_> = out
            .upserted_alerts
            .iter()
            .filter(|a| a.kind == AlertKind::ArpSpoofing)
            .collect();
        assert_eq!(arp_alerts.len(), 1);
        assert_eq!(arp_alerts[0].source_ip.as_deref(), Some("192.168.0.1"));
        assert_eq!(arp_alerts[0].severity, AlertSeverity::Critical);
    }

    #[test]
    fn test_auth_brute_force_unexpected_inbound_new_listener_and_suspicious_outbound() {
        let mut engine = DeviceEngine::new("dev-1".into());
        let t0 = Utc::now();

        let ssh_listen = SocketSnapshot {
            protocol: Protocol::Tcp,
            local_ip: "0.0.0.0".into(),
            local_port: 22,
            remote_ip: "0.0.0.0".into(),
            remote_port: 0,
            state: "LISTEN".into(),
            inode: 1,
            pid: Some(100),
            process_name: Some("sshd".into()),
            display_name: Some("sshd".into()),
            cmdline: Some("/usr/bin/sshd".into()),
            uid: 0,
            exe_path: None,
            exe_deleted: false,
        };

        // Baseline batches (2)
        for i in 0..2 {
            let mut b = empty_batch(t0 + Duration::milliseconds(i * 500));
            b.sockets.push(ssh_listen.clone());
            let out = engine.process_batch(b, "pc", t0 + Duration::milliseconds(i * 500));
            assert!(!out
                .upserted_alerts
                .iter()
                .any(|a| a.kind == AlertKind::NewListener));
        }

        // Batch 3: new listener on 8088, inbound SSH from public IP, suspicious outbound 4444, 5 auth failures.
        let t3 = t0 + Duration::seconds(2);
        let mut b3 = empty_batch(t3);
        b3.sockets.push(ssh_listen);
        b3.sockets.push(SocketSnapshot {
            protocol: Protocol::Tcp,
            local_ip: "0.0.0.0".into(),
            local_port: 8088,
            remote_ip: "0.0.0.0".into(),
            remote_port: 0,
            state: "LISTEN".into(),
            inode: 2,
            pid: Some(200),
            process_name: Some("python3".into()),
            display_name: Some("python3".into()),
            cmdline: Some("python3 -m http.server 8088".into()),
            uid: 1000,
            exe_path: None,
            exe_deleted: false,
        });
        b3.sockets.push(SocketSnapshot {
            protocol: Protocol::Tcp,
            local_ip: "192.168.1.10".into(),
            local_port: 22,
            remote_ip: "198.51.100.77".into(),
            remote_port: 51234,
            state: "ESTABLISHED".into(),
            inode: 3,
            pid: Some(100),
            process_name: Some("sshd".into()),
            display_name: Some("sshd".into()),
            cmdline: Some("/usr/bin/sshd".into()),
            uid: 0,
            exe_path: None,
            exe_deleted: false,
        });
        b3.sockets.push(SocketSnapshot {
            protocol: Protocol::Tcp,
            local_ip: "192.168.1.10".into(),
            local_port: 49999,
            remote_ip: "203.0.113.88".into(),
            remote_port: 4444,
            state: "ESTABLISHED".into(),
            inode: 4,
            pid: Some(300),
            process_name: Some("mystery".into()),
            display_name: Some("mystery".into()),
            cmdline: Some("./mystery".into()),
            uid: 1000,
            exe_path: None,
            exe_deleted: false,
        });
        for i in 0..5 {
            b3.auth_events.push(AuthFailureEvent {
                source_ip: Some("198.51.100.77".into()),
                username: Some("root".into()),
                service: "sshd".into(),
                raw_line: format!(
                    "Failed password for root from 198.51.100.77 port {} ssh2",
                    50000 + i
                ),
                timestamp: t3,
            });
        }

        let out = engine.process_batch(b3, "pc", t3);
        let kinds: HashSet<AlertKind> = out.upserted_alerts.iter().map(|a| a.kind).collect();
        assert!(kinds.contains(&AlertKind::NewListener));
        assert!(kinds.contains(&AlertKind::UnexpectedInbound));
        assert!(kinds.contains(&AlertKind::SuspiciousOutbound));
        assert!(kinds.contains(&AlertKind::AuthBruteForce));
    }

    fn tcp_socket(
        process: &str,
        remote_ip: &str,
        remote_port: u16,
        local_port: u16,
        state: &str,
    ) -> SocketSnapshot {
        SocketSnapshot {
            protocol: Protocol::Tcp,
            local_ip: "192.168.1.10".into(),
            local_port,
            remote_ip: remote_ip.into(),
            remote_port,
            state: state.into(),
            inode: 7,
            pid: Some(4321),
            process_name: Some(process.into()),
            display_name: None,
            cmdline: None,
            uid: 1000,
            exe_path: None,
            exe_deleted: false,
        }
    }

    fn has_alert(out: &EngineOutput, kind: AlertKind) -> bool {
        out.upserted_alerts.iter().any(|a| a.kind == kind)
    }

    fn intel_db(content: &str) -> Arc<ThreatIntelDb> {
        Arc::new(ThreatIntelDb::from_text(content, "test"))
    }

    fn dns_obs(
        name: &str,
        is_response: bool,
        is_nxdomain: bool,
        resolved_ips: Vec<String>,
    ) -> DnsObservation {
        DnsObservation {
            query_name: name.into(),
            query_type: 1,
            resolved_ips,
            is_response,
            is_nxdomain,
            src_ip: "192.168.0.1".into(),
            dst_ip: "192.168.1.10".into(),
        }
    }

    #[test]
    fn threat_intel_matches_ip_cidr_and_tls_sni_domain() {
        let t0 = Utc::now();

        let mut engine = DeviceEngine::new_with_intel("dev-1".into(), intel_db("198.51.100.7"));
        let mut b = empty_batch(t0);
        b.sockets.push(tcp_socket(
            "curl",
            "198.51.100.7",
            443,
            40001,
            "ESTABLISHED",
        ));
        let out = engine.process_batch(b, "pc", t0);
        assert!(has_alert(&out, AlertKind::ThreatIntelMatch));
        assert!(out
            .connections
            .iter()
            .any(|c| c.threat_match.as_deref() == Some("198.51.100.7")));

        let mut engine = DeviceEngine::new_with_intel("dev-1".into(), intel_db("185.220.101.0/24"));
        let mut b = empty_batch(t0);
        b.sockets.push(tcp_socket(
            "curl",
            "185.220.101.9",
            443,
            40002,
            "ESTABLISHED",
        ));
        let out = engine.process_batch(b, "pc", t0);
        assert!(has_alert(&out, AlertKind::ThreatIntelMatch));

        let mut engine = DeviceEngine::new_with_intel("dev-1".into(), intel_db("steampowered.com"));
        let mut b = empty_batch(t0);
        b.sockets.push(tcp_socket(
            "curl",
            "151.101.1.140",
            443,
            51000,
            "ESTABLISHED",
        ));
        b.tls_observations.push(TlsSniObservation {
            local_ip: "192.168.1.10".into(),
            local_port: 51000,
            remote_ip: "151.101.1.140".into(),
            remote_port: 443,
            sni: Some("api.steampowered.com".into()),
            is_tls: true,
        });
        let out = engine.process_batch(b, "pc", t0);
        assert!(has_alert(&out, AlertKind::ThreatIntelMatch));
        let conn = out
            .connections
            .iter()
            .find(|c| c.remote_ip == "151.101.1.140")
            .unwrap();
        assert_eq!(conn.remote_domain.as_deref(), Some("api.steampowered.com"));
        assert_eq!(conn.threat_match.as_deref(), Some("steampowered.com"));
    }

    #[test]
    fn threat_intel_matches_domain_via_dns_and_ip_via_udp_flow_correlated() {
        let t0 = Utc::now();

        let mut engine = DeviceEngine::new_with_intel("dev-1".into(), intel_db("bad-domain.test"));
        let mut b = empty_batch(t0);
        b.dns_observations.push(dns_obs(
            "x.bad-domain.test",
            true,
            false,
            vec!["185.220.101.9".into()],
        ));
        let out = engine.process_batch(b, "pc", t0);
        assert!(has_alert(&out, AlertKind::ThreatIntelMatch));

        let mut engine = DeviceEngine::new_with_intel("dev-1".into(), intel_db("187.45.12.99"));
        let mut b = empty_batch(t0);
        b.sockets.push(game_unconn_socket());
        b.flow_deltas.push(FlowDelta {
            protocol: Protocol::Udp,
            local_ip: "192.168.1.10".into(),
            local_port: 3659,
            remote_ip: "187.45.12.99".into(),
            remote_port: 54122,
            direction: FlowDirection::Outbound,
            bytes_tx: 1200,
            bytes_rx: 2400,
            packets_tx: 10,
            packets_rx: 18,
            seen_syn: false,
            seen_ack: false,
        });
        let out = engine.process_batch(b, "pc-gamer", t0);
        let peer = out
            .connections
            .iter()
            .find(|c| c.source == ConnectionSource::FlowCorrelated)
            .expect("UDP peer should be FlowCorrelated");
        assert_eq!(peer.threat_match.as_deref(), Some("187.45.12.99"));
        assert!(has_alert(&out, AlertKind::ThreatIntelMatch));
    }

    #[test]
    fn dns_tunneling_flags_high_entropy_but_not_low_entropy_or_benign_names() {
        let t0 = Utc::now();
        let high = "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0u1v2w3x4y5z6";

        let mut engine = DeviceEngine::new("dev-1".into());
        let mut b = empty_batch(t0);
        b.dns_observations.push(dns_obs(
            &format!("{high}.tunnel.example"),
            false,
            false,
            vec![],
        ));
        let out = engine.process_batch(b, "pc", t0);
        assert!(out
            .upserted_alerts
            .iter()
            .any(|a| a.kind == AlertKind::DnsAnomaly && a.severity == AlertSeverity::High));

        let mut engine = DeviceEngine::new("dev-1".into());
        let mut b = empty_batch(t0);
        b.dns_observations.push(dns_obs(
            &format!("{}.b.example", "a".repeat(80)),
            false,
            false,
            vec![],
        ));
        let out = engine.process_batch(b, "pc", t0);
        assert!(!has_alert(&out, AlertKind::DnsAnomaly));

        let mut engine = DeviceEngine::new("dev-1".into());
        let mut b = empty_batch(t0);
        b.dns_observations.push(dns_obs(
            &format!("{high}.in-addr.arpa"),
            false,
            false,
            vec![],
        ));
        b.dns_observations.push(dns_obs(
            &format!("_dmarc.{high}.example"),
            false,
            false,
            vec![],
        ));
        let out = engine.process_batch(b, "pc", t0);
        assert!(!has_alert(&out, AlertKind::DnsAnomaly));
    }

    #[test]
    fn nxdomain_burst_flags_15_distinct_names_but_ignores_reverse_dns() {
        let t0 = Utc::now();

        let mut engine = DeviceEngine::new("dev-1".into());
        let mut b = empty_batch(t0);
        for i in 0..15 {
            b.dns_observations.push(dns_obs(
                &format!("host{i}.nxtest.example"),
                true,
                true,
                vec![],
            ));
        }
        let out = engine.process_batch(b, "pc", t0);
        assert!(out
            .upserted_alerts
            .iter()
            .any(|a| a.kind == AlertKind::DnsAnomaly
                && a.title.starts_with("Surto de respostas DNS NXDOMAIN")));

        let mut engine = DeviceEngine::new("dev-1".into());
        let mut b = empty_batch(t0);
        for i in 0..20 {
            b.dns_observations.push(dns_obs(
                &format!("{i}.{i}.113.0.203.in-addr.arpa"),
                true,
                true,
                vec![],
            ));
        }
        let out = engine.process_batch(b, "pc", t0);
        assert!(!has_alert(&out, AlertKind::DnsAnomaly));
    }

    #[test]
    fn tls_without_sni_to_public_ip_is_medium_and_port_853_is_ignored() {
        let t0 = Utc::now();
        let tls = |port: u16| TlsSniObservation {
            local_ip: "192.168.1.10".into(),
            local_port: 51000,
            remote_ip: "151.101.1.140".into(),
            remote_port: port,
            sni: None,
            is_tls: true,
        };

        let mut engine = DeviceEngine::new("dev-1".into());
        let mut b = empty_batch(t0);
        b.tls_observations.push(tls(443));
        let out = engine.process_batch(b, "pc", t0);
        let alert = out
            .upserted_alerts
            .iter()
            .find(|a| a.kind == AlertKind::SuspiciousTls)
            .expect("TLS without SNI should alert");
        assert_eq!(alert.severity, AlertSeverity::Medium);

        let mut engine = DeviceEngine::new("dev-1".into());
        let mut b = empty_batch(t0);
        b.tls_observations.push(tls(853));
        let out = engine.process_batch(b, "pc", t0);
        assert!(!has_alert(&out, AlertKind::SuspiciousTls));
    }

    fn process_network_severity(sock: SocketSnapshot) -> Option<AlertSeverity> {
        let t0 = Utc::now();
        let mut engine = DeviceEngine::new("dev-1".into());
        let mut b = empty_batch(t0);
        b.sockets.push(sock);
        let out = engine.process_batch(b, "pc", t0);
        out.upserted_alerts
            .iter()
            .find(|a| a.kind == AlertKind::SuspiciousProcessNetwork)
            .map(|a| a.severity)
    }

    #[test]
    fn suspicious_process_network_severities() {
        let deleted = SocketSnapshot {
            exe_deleted: true,
            ..tcp_socket("payload", "198.51.100.20", 4444, 41000, "ESTABLISHED")
        };
        assert_eq!(process_network_severity(deleted), Some(AlertSeverity::High));

        let tmp = SocketSnapshot {
            exe_path: Some("/tmp/xmrig".into()),
            ..tcp_socket("xmrig", "198.51.100.20", 3333, 41001, "ESTABLISHED")
        };
        assert_eq!(process_network_severity(tmp), Some(AlertSeverity::High));

        let downloads = SocketSnapshot {
            exe_path: Some("/home/alice/Downloads/tool".into()),
            ..tcp_socket("tool", "198.51.100.20", 8080, 41002, "ESTABLISHED")
        };
        assert_eq!(
            process_network_severity(downloads),
            Some(AlertSeverity::Medium)
        );

        let reverse = tcp_socket("bash", "198.51.100.20", 4444, 41003, "ESTABLISHED");
        assert_eq!(process_network_severity(reverse), Some(AlertSeverity::High));

        let browser = tcp_socket("firefox", "198.51.100.20", 443, 41004, "ESTABLISHED");
        assert_eq!(process_network_severity(browser), None);
    }

    fn exfil_output(process: &str, tx: u64, rx: u64) -> EngineOutput {
        let t0 = Utc::now();
        let mut engine = DeviceEngine::new("dev-1".into());
        let mut b = empty_batch(t0);
        b.sockets.push(tcp_socket(
            process,
            "198.51.100.20",
            443,
            41010,
            "ESTABLISHED",
        ));
        b.flow_deltas.push(FlowDelta {
            protocol: Protocol::Tcp,
            local_ip: "192.168.1.10".into(),
            local_port: 41010,
            remote_ip: "198.51.100.20".into(),
            remote_port: 443,
            direction: FlowDirection::Outbound,
            bytes_tx: tx,
            bytes_rx: rx,
            packets_tx: 1000,
            packets_rx: 1000,
            seen_syn: false,
            seen_ack: true,
        });
        engine.process_batch(b, "pc", t0)
    }

    #[test]
    fn anomalous_exfiltration_flags_large_uploads_and_exempts_browser_and_steam() {
        const MB: u64 = 1024 * 1024;
        let out = exfil_output("exfiltool", 60 * MB, MB);
        assert!(out.upserted_alerts.iter().any(
            |a| a.kind == AlertKind::AnomalousExfiltration && a.severity == AlertSeverity::High
        ));

        assert!(!has_alert(
            &exfil_output("exfiltool", 10 * MB, MB),
            AlertKind::AnomalousExfiltration
        ));
        assert!(!has_alert(
            &exfil_output("exfiltool", 60 * MB, 60 * MB),
            AlertKind::AnomalousExfiltration
        ));
        assert!(!has_alert(
            &exfil_output("firefox", 60 * MB, MB),
            AlertKind::AnomalousExfiltration
        ));
        assert!(!has_alert(
            &exfil_output("steam", 60 * MB, MB),
            AlertKind::AnomalousExfiltration
        ));
    }

    #[test]
    fn dns_and_tls_domains_correlate_to_connections_and_expire() {
        let t0 = Utc::now();
        let mut engine = DeviceEngine::new("dev-1".into());

        let mut b = empty_batch(t0);
        b.dns_observations.push(dns_obs(
            "cdn.example.org",
            true,
            false,
            vec!["151.101.1.140".into()],
        ));
        b.sockets.push(tcp_socket(
            "curl",
            "151.101.1.140",
            443,
            51100,
            "ESTABLISHED",
        ));
        let out = engine.process_batch(b, "pc", t0);
        let conn = out
            .connections
            .iter()
            .find(|c| c.remote_ip == "151.101.1.140")
            .unwrap();
        assert_eq!(conn.remote_domain.as_deref(), Some("cdn.example.org"));

        let t1 = t0 + Duration::seconds(1);
        let mut b = empty_batch(t1);
        b.sockets.push(tcp_socket(
            "curl",
            "151.101.1.140",
            443,
            51100,
            "ESTABLISHED",
        ));
        b.tls_observations.push(TlsSniObservation {
            local_ip: "192.168.1.10".into(),
            local_port: 51100,
            remote_ip: "151.101.1.140".into(),
            remote_port: 443,
            sni: Some("www.example.net".into()),
            is_tls: true,
        });
        let out = engine.process_batch(b, "pc", t1);
        let conn = out
            .connections
            .iter()
            .find(|c| c.remote_ip == "151.101.1.140")
            .unwrap();
        assert_eq!(conn.remote_domain.as_deref(), Some("www.example.net"));

        let t2 = t0 + Duration::minutes(31);
        let mut b = empty_batch(t2);
        b.sockets.push(tcp_socket(
            "curl",
            "151.101.1.140",
            443,
            51100,
            "ESTABLISHED",
        ));
        let out = engine.process_batch(b, "pc", t2);
        let conn = out
            .connections
            .iter()
            .find(|c| c.remote_ip == "151.101.1.140")
            .unwrap();
        assert_eq!(conn.remote_domain, None);
    }

    #[test]
    fn test_update_rdns_refreshes_peer_hint() {
        let mut engine = DeviceEngine::new("dev-1".into());
        let t0 = Utc::now();
        let mut b = empty_batch(t0);
        b.sockets.push(game_unconn_socket());
        b.flow_deltas.push(FlowDelta {
            protocol: Protocol::Udp,
            local_ip: "192.168.1.10".into(),
            local_port: 3659,
            remote_ip: "54.232.10.20".into(),
            remote_port: 3659,
            direction: FlowDirection::Outbound,
            bytes_tx: 100,
            bytes_rx: 200,
            packets_tx: 1,
            packets_rx: 2,
            seen_syn: false,
            seen_ack: false,
        });
        let out = engine.process_batch(b, "pc", t0);
        let before = out
            .connections
            .iter()
            .find(|c| c.remote_ip == "54.232.10.20")
            .unwrap();
        assert_eq!(before.peer_hint, PeerHint::DirectPeerCandidate);

        let (changed, _) = engine.update_rdns(
            "54.232.10.20",
            "ec2-54-232-10-20.sa-east-1.compute.amazonaws.com".into(),
        );
        assert_eq!(changed.len(), 1);
        assert_eq!(changed[0].peer_hint, PeerHint::CloudOrRelay);
    }

    #[test]
    fn tls_domains_evict_oldest_beyond_max_and_keep_recent() {
        let t0 = Utc::now();
        let mut engine = DeviceEngine::new("dev-1".into());
        let ip_for =
            |i: usize| -> String { format!("11.{}.{}.{}", i / 65536, (i / 256) % 256, i % 256) };
        for i in 0..4100usize {
            let ts = t0 + Duration::milliseconds(i as i64 * 400);
            let mut b = empty_batch(ts);
            b.tls_observations.push(TlsSniObservation {
                local_ip: "192.168.1.10".into(),
                local_port: 50000,
                remote_ip: ip_for(i),
                remote_port: 443,
                sni: Some(format!("d{i}.test")),
                is_tls: true,
            });
            engine.process_batch(b, "pc", ts);
        }
        assert_eq!(engine.tls_domains.len(), MAX_TLS_DOMAINS);

        let t_last = t0 + Duration::milliseconds(4099 * 400);
        let mut b = empty_batch(t_last);
        b.sockets
            .push(tcp_socket("curl", &ip_for(0), 443, 50000, "ESTABLISHED"));
        b.sockets
            .push(tcp_socket("curl", &ip_for(4099), 443, 50000, "ESTABLISHED"));
        let out = engine.process_batch(b, "pc", t_last);
        let oldest = out
            .connections
            .iter()
            .find(|c| c.remote_ip == ip_for(0))
            .unwrap();
        assert_eq!(oldest.remote_domain, None);
        let newest = out
            .connections
            .iter()
            .find(|c| c.remote_ip == ip_for(4099))
            .unwrap();
        assert_eq!(newest.remote_domain.as_deref(), Some("d4099.test"));
    }

    #[test]
    fn syn_recv_fallback_detects_port_scan_and_syn_flood() {
        let mut engine = DeviceEngine::new("dev-1".into());
        let t0 = Utc::now();
        let mut b = empty_batch(t0);
        for i in 0..20u16 {
            b.sockets.push(tcp_socket(
                "unknown",
                "203.0.113.50",
                55555,
                30000 + i,
                "SYN_RECV",
            ));
        }
        let out = engine.process_batch(b, "pc", t0);
        let scan = out
            .upserted_alerts
            .iter()
            .find(|a| a.kind == AlertKind::PortScan)
            .expect("SYN_RECV distinct ports should trigger PortScan");
        assert_eq!(scan.severity, AlertSeverity::High);
        let flood = out
            .upserted_alerts
            .iter()
            .find(|a| a.kind == AlertKind::SynFlood)
            .expect("SYN_RECV sockets should trigger SynFlood");
        assert_eq!(flood.severity, AlertSeverity::Critical);
    }

    #[test]
    fn suspicious_outbound_burst_flags_non_browser_and_exempts_browser() {
        let t0 = Utc::now();
        let mut engine = DeviceEngine::new("dev-1".into());
        let mut b = empty_batch(t0);
        for i in 0..20u16 {
            let ip = format!("203.0.113.{}", 10 + i);
            b.sockets
                .push(tcp_socket("mystery", &ip, 443, 40000 + i, "ESTABLISHED"));
        }
        let out = engine.process_batch(b, "pc", t0);
        let burst = out
            .upserted_alerts
            .iter()
            .find(|a| a.kind == AlertKind::SuspiciousOutbound && a.title.contains("Surto"))
            .expect("20 distinct public IPs in 10s should trigger outbound burst");
        assert_eq!(burst.severity, AlertSeverity::High);
        assert_eq!(burst.process_name.as_deref(), Some("mystery"));

        let mut browser_engine = DeviceEngine::new("dev-1".into());
        let mut b2 = empty_batch(t0);
        for i in 0..20u16 {
            let ip = format!("203.0.113.{}", 10 + i);
            b2.sockets
                .push(tcp_socket("firefox", &ip, 443, 40000 + i, "ESTABLISHED"));
        }
        let browser_out = browser_engine.process_batch(b2, "pc", t0);
        assert!(!has_alert(&browser_out, AlertKind::SuspiciousOutbound));
    }

    #[test]
    fn packet_arp_conflict_alerts_physical_and_ignores_docker_interfaces() {
        let mut engine = DeviceEngine::new("dev-1".into());
        let t0 = Utc::now();
        let mut b = empty_batch(t0);
        b.packet_samples.push(PacketAlertSample::ArpConflict {
            ip: "192.168.0.1".into(),
            old_mac: "aa:bb:cc:dd:ee:01".into(),
            new_mac: "aa:bb:cc:dd:ee:02".into(),
            interface: "wlp0s20f3".into(),
        });
        b.packet_samples.push(PacketAlertSample::ArpConflict {
            ip: "192.168.0.1".into(),
            old_mac: "aa:bb:cc:dd:ee:01".into(),
            new_mac: "aa:bb:cc:dd:ee:03".into(),
            interface: "br-abc".into(),
        });
        b.packet_samples.push(PacketAlertSample::ArpConflict {
            ip: "192.168.0.1".into(),
            old_mac: "aa:bb:cc:dd:ee:01".into(),
            new_mac: "aa:bb:cc:dd:ee:04".into(),
            interface: "veth1".into(),
        });
        let out = engine.process_batch(b, "pc", t0);
        let arp_alerts: Vec<_> = out
            .upserted_alerts
            .iter()
            .filter(|a| a.kind == AlertKind::ArpSpoofing)
            .collect();
        assert_eq!(arp_alerts.len(), 1);
        assert_eq!(arp_alerts[0].severity, AlertSeverity::Critical);
        assert_eq!(arp_alerts[0].source_ip.as_deref(), Some("192.168.0.1"));
    }

    #[test]
    fn acknowledge_alert_marks_existing_and_returns_none_for_unknown() {
        let mut engine = DeviceEngine::new("dev-1".into());
        let t0 = Utc::now();
        let mut b = empty_batch(t0);
        for port in 20..29u16 {
            b.packet_samples.push(PacketAlertSample::SynProbe {
                src_ip: "203.0.113.5".into(),
                dst_port: port,
                count: 1,
            });
        }
        let out = engine.process_batch(b, "pc", t0);
        let alert_id = out
            .upserted_alerts
            .iter()
            .find(|a| a.kind == AlertKind::PortScan)
            .expect("port scan alert")
            .id
            .clone();
        let acked = engine.acknowledge_alert(&alert_id).expect("existing alert");
        assert!(acked.acknowledged);
        assert_eq!(acked.id, alert_id);
        assert!(engine.acknowledge_alert("alert-id-inexistente").is_none());
    }

    #[test]
    fn acknowledged_alert_stays_acked_in_cooldown_and_reopens_after() {
        let mut engine = DeviceEngine::new("dev-1".into());
        let t0 = Utc::now();

        let make_batch = |now: DateTime<Utc>| {
            let mut b = empty_batch(now);
            for port in 20..28u16 {
                b.packet_samples.push(PacketAlertSample::SynProbe {
                    src_ip: "203.0.113.7".into(),
                    dst_port: port,
                    count: 1,
                });
            }
            b
        };

        let out = engine.process_batch(make_batch(t0), "pc", t0);
        let alert = out
            .upserted_alerts
            .iter()
            .find(|a| a.kind == AlertKind::PortScan)
            .expect("port scan alert")
            .clone();
        assert!(!alert.acknowledged);
        let acked = engine.acknowledge_alert(&alert.id).expect("alert to ack");
        assert!(acked.acknowledged);

        // Inside the cooldown the alert stays acknowledged.
        let t1 = t0 + Duration::seconds(10);
        let out1 = engine.process_batch(make_batch(t1), "pc", t1);
        let in_cooldown = out1
            .upserted_alerts
            .iter()
            .find(|a| a.kind == AlertKind::PortScan)
            .expect("alert within cooldown");
        assert!(
            in_cooldown.acknowledged,
            "alert must stay acked inside cooldown"
        );

        // After the cooldown a recurrence reopens the alert.
        let t2 = t0 + Duration::seconds(ALERT_COOLDOWN_SECS + 10);
        let out2 = engine.process_batch(make_batch(t2), "pc", t2);
        let reopened = out2
            .upserted_alerts
            .iter()
            .find(|a| a.kind == AlertKind::PortScan)
            .expect("alert after cooldown");
        assert_eq!(reopened.id, alert.id);
        assert!(!reopened.acknowledged, "alert must reopen after cooldown");
    }
}
