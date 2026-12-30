use artha_common::classifier::is_virtual_docker_iface;
use artha_common::{
    DnsObservation, FlowDelta, FlowDirection, PacketAlertSample, Protocol, TlsSniObservation,
};
use std::collections::HashMap;
use std::ffi::CStr;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const MAX_FLOWS: usize = 10_000;
const MAX_ARP_ENTRIES: usize = 2_048;
const MAX_UDP_TRACKED: usize = 4_096;
const MAX_DNS_OBS: usize = 512;
const MAX_TLS_OBS: usize = 512;
const UDP_RECENT_OUTBOUND_TTL: Duration = Duration::from_secs(30);

const ETH_P_IP: u16 = 0x0800;
const ETH_P_ARP: u16 = 0x0806;
const ETH_P_IPV6: u16 = 0x86DD;
const ETH_P_VLAN: u16 = 0x8100;
const ETH_P_QINQ: u16 = 0x88A8;

const TCP_FIN: u8 = 0x01;
const TCP_SYN: u8 = 0x02;
const TCP_PSH: u8 = 0x08;
const TCP_ACK: u8 = 0x10;
const TCP_URG: u8 = 0x20;

const PACKET_OUTGOING: u8 = 4;

fn parse_dns_name(data: &[u8], offset: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    let mut pos = offset;
    let mut consumed = None;
    let mut hops = 0;
    loop {
        let n = *data.get(pos)?;
        if n & 0xc0 == 0xc0 {
            if hops >= 16 {
                return None;
            }
            let b = *data.get(pos + 1)?;
            let target = (((n & 0x3f) as usize) << 8) | b as usize;
            if consumed.is_none() {
                consumed = Some(pos + 2)
            }
            pos = target;
            hops += 1;
            continue;
        }
        if n & 0xc0 != 0 || n > 63 {
            return None;
        }
        pos += 1;
        if n == 0 {
            break;
        }
        let end = pos.checked_add(n as usize)?;
        labels.push(std::str::from_utf8(data.get(pos..end)?).ok()?.to_string());
        pos = end;
        if labels.len() > 127 {
            return None;
        }
    }
    Some((labels.join("."), consumed.unwrap_or(pos)))
}

fn parse_dns_message(src_ip: String, dst_ip: String, data: &[u8]) -> Option<DnsObservation> {
    if data.len() < 12 {
        return None;
    }
    let flags = u16::from_be_bytes([data[2], data[3]]);
    let qd = u16::from_be_bytes([data[4], data[5]]) as usize;
    if qd == 0 {
        return None;
    }
    let an = u16::from_be_bytes([data[6], data[7]]) as usize;
    let mut off = 12;
    let (query_name, next) = parse_dns_name(data, off)?;
    off = next.checked_add(4)?;
    let query_type = u16::from_be_bytes([*data.get(next)?, *data.get(next + 1)?]);
    let _class = u16::from_be_bytes([*data.get(next + 2)?, *data.get(next + 3)?]);
    for _ in 1..qd {
        let (_, p) = parse_dns_name(data, off)?;
        off = p.checked_add(4)?;
    }
    let mut resolved_ips = Vec::new();
    for _ in 0..an {
        let (_, p) = parse_dns_name(data, off)?;
        if p + 10 > data.len() {
            return None;
        }
        let ty = u16::from_be_bytes([data[p], data[p + 1]]);
        let rdlen = u16::from_be_bytes([data[p + 8], data[p + 9]]) as usize;
        let start = p + 10;
        let end = start.checked_add(rdlen)?;
        let r = data.get(start..end)?;
        if ty == 1 && rdlen == 4 {
            resolved_ips.push(Ipv4Addr::new(r[0], r[1], r[2], r[3]).to_string())
        } else if ty == 28 && rdlen == 16 {
            let mut b = [0u8; 16];
            b.copy_from_slice(r);
            resolved_ips.push(Ipv6Addr::from(b).to_string())
        }
        off = end;
    }
    Some(DnsObservation {
        query_name,
        query_type,
        resolved_ips,
        is_response: flags & 0x8000 != 0,
        is_nxdomain: flags & 0x800f == 0x8003,
        src_ip,
        dst_ip,
    })
}

fn parse_tls_sni(data: &[u8]) -> Option<Option<String>> {
    if data.len() < 9 || data[0] != 0x16 || data[1] != 0x03 || data[5] != 0x01 {
        return None;
    }
    let mut p: usize;
    // ClientHello fields after the fixed 34-byte version/random prefix.
    p = 9 + 34;
    let sid = *data.get(p)? as usize;
    p += 1 + sid;
    let cs = u16::from_be_bytes([*data.get(p)?, *data.get(p + 1)?]) as usize;
    p += 2 + cs;
    let cm = *data.get(p)? as usize;
    p += 1 + cm;
    if p == data.len() {
        return Some(None);
    }
    let ext = u16::from_be_bytes([*data.get(p)?, *data.get(p + 1)?]) as usize;
    p += 2;
    let end = p.checked_add(ext)?.min(data.len());
    while p + 4 <= end {
        let ty = u16::from_be_bytes([data[p], data[p + 1]]);
        let len = u16::from_be_bytes([data[p + 2], data[p + 3]]) as usize;
        p += 4;
        let e = p.checked_add(len)?;
        if e > end {
            return None;
        }
        if ty == 0 && len >= 5 && data[p + 2] == 0x00 {
            let name_len = u16::from_be_bytes([data[p + 3], data[p + 4]]) as usize;
            if p + 5 + name_len > e {
                return None;
            }
            let n = data.get(p + 5..p + 5 + name_len)?;
            return Some(Some(std::str::from_utf8(n).ok()?.to_string()));
        }
        p = e;
    }
    Some(None)
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct FlowMapKey {
    protocol: Protocol,
    local_ip: String,
    local_port: u16,
    remote_ip: String,
    remote_port: u16,
}

#[derive(Default)]
struct SnifferBuffer {
    flows: HashMap<FlowMapKey, FlowDelta>,
    syn_probes: HashMap<(String, u16), u32>,
    stealth_tcp: HashMap<(String, u16, &'static str), u32>,
    unsolicited_udp: HashMap<(String, u16), u32>,
    icmp_counts: HashMap<String, u32>,
    arp_conflicts: Vec<PacketAlertSample>,
    dns_observations: Vec<DnsObservation>,
    tls_observations: Vec<TlsSniObservation>,
}

pub struct SnifferDrain {
    pub flow_deltas: Vec<FlowDelta>,
    pub packet_samples: Vec<PacketAlertSample>,
    pub dns_observations: Vec<DnsObservation>,
    pub tls_observations: Vec<TlsSniObservation>,
}

pub struct PacketSniffer {
    buffer: Arc<Mutex<SnifferBuffer>>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl PacketSniffer {
    /// Attempts to start a pure-Rust AF_PACKET sniffer.
    /// Returns Ok(None) cleanly if CAP_NET_RAW / root privileges are absent (EPERM / EACCES).
    pub fn try_start() -> io::Result<Option<Self>> {
        let proto = (libc::ETH_P_ALL as u16).to_be() as libc::c_int;
        let fd = unsafe { libc::socket(libc::AF_PACKET, libc::SOCK_RAW, proto) };
        if fd < 0 {
            let err = io::Error::last_os_error();
            if matches!(err.raw_os_error(), Some(libc::EPERM) | Some(libc::EACCES)) {
                return Ok(None);
            }
            return Err(err);
        }

        let tv = libc::timeval {
            tv_sec: 0,
            tv_usec: 250_000,
        };
        unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                &tv as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::timeval>() as libc::socklen_t,
            );
        }

        let buffer = Arc::new(Mutex::new(SnifferBuffer::default()));
        let stop = Arc::new(AtomicBool::new(false));
        let buf_clone = Arc::clone(&buffer);
        let stop_clone = Arc::clone(&stop);

        let handle = thread::Builder::new()
            .name("artha-sniffer".into())
            .spawn(move || run_sniffer_loop(fd, buf_clone, stop_clone))?;

        Ok(Some(Self {
            buffer,
            stop,
            handle: Some(handle),
        }))
    }

    pub fn drain(&self) -> SnifferDrain {
        let mut guard = self.buffer.lock().unwrap_or_else(|e| e.into_inner());
        let flow_deltas: Vec<FlowDelta> = guard.flows.drain().map(|(_, v)| v).collect();
        let mut packet_samples = Vec::new();

        for ((src_ip, dst_port), count) in guard.syn_probes.drain() {
            packet_samples.push(PacketAlertSample::SynProbe {
                src_ip,
                dst_port,
                count,
            });
        }
        for ((src_ip, dst_port, flags_label), count) in guard.stealth_tcp.drain() {
            packet_samples.push(PacketAlertSample::StealthTcp {
                src_ip,
                dst_port,
                flags_label: flags_label.to_string(),
                count,
            });
        }
        for ((src_ip, dst_port), count) in guard.unsolicited_udp.drain() {
            packet_samples.push(PacketAlertSample::UnsolicitedUdp {
                src_ip,
                dst_port,
                count,
            });
        }
        for (src_ip, count) in guard.icmp_counts.drain() {
            packet_samples.push(PacketAlertSample::IcmpFlood { src_ip, count });
        }
        packet_samples.append(&mut guard.arp_conflicts);

        SnifferDrain {
            flow_deltas,
            packet_samples,
            dns_observations: std::mem::take(&mut guard.dns_observations),
            tls_observations: std::mem::take(&mut guard.tls_observations),
        }
    }
}

impl Drop for PacketSniffer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn run_sniffer_loop(fd: libc::c_int, buffer: Arc<Mutex<SnifferBuffer>>, stop: Arc<AtomicBool>) {
    let mut pkt = vec![0u8; 2048];
    let mut ifname_cache: HashMap<i32, String> = HashMap::new();
    let mut arp_seen: HashMap<(String, String), String> = HashMap::new();
    let mut recent_udp_outbound: HashMap<(String, u16), Instant> = HashMap::new();
    let mut last_prune = Instant::now();

    while !stop.load(Ordering::Relaxed) {
        let mut sll: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
        let mut addr_len = std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t;

        let n = unsafe {
            libc::recvfrom(
                fd,
                pkt.as_mut_ptr() as *mut libc::c_void,
                pkt.len(),
                0,
                &mut sll as *mut _ as *mut libc::sockaddr,
                &mut addr_len,
            )
        };

        if n <= 0 {
            continue;
        }

        let ifindex = sll.sll_ifindex;
        let iface = ifname_cache.entry(ifindex).or_insert_with(|| {
            lookup_iface_name(ifindex).unwrap_or_else(|| format!("if{ifindex}"))
        });
        if iface == "lo" {
            continue;
        }

        let outgoing = sll.sll_pkttype == PACKET_OUTGOING;
        let frame = &pkt[..n as usize];
        let Some(parsed) = parse_ethernet_frame(frame) else {
            continue;
        };

        if last_prune.elapsed() > Duration::from_secs(10) {
            let now = Instant::now();
            recent_udp_outbound.retain(|_, ts| now.duration_since(*ts) <= UDP_RECENT_OUTBOUND_TTL);
            last_prune = now;
        }

        let mut guard = buffer.lock().unwrap_or_else(|e| e.into_inner());
        match parsed {
            ParsedPacket::Tcp {
                src_ip,
                dst_ip,
                src_port,
                dst_port,
                flags,
                len,
                tls_sni,
            } => {
                let (local_ip, local_port, remote_ip, remote_port, direction) = if outgoing {
                    (src_ip, src_port, dst_ip, dst_port, FlowDirection::Outbound)
                } else {
                    (dst_ip, dst_port, src_ip, src_port, FlowDirection::Inbound)
                };

                record_flow(
                    &mut guard.flows,
                    Protocol::Tcp,
                    local_ip,
                    local_port,
                    remote_ip,
                    remote_port,
                    direction,
                    len,
                    outgoing,
                    (flags & TCP_SYN) != 0,
                    (flags & TCP_ACK) != 0,
                );

                if !outgoing && !is_local_or_multicast(src_ip) {
                    if let Some(label) = classify_stealth_tcp_flags(flags) {
                        *guard
                            .stealth_tcp
                            .entry((src_ip.to_string(), dst_port, label))
                            .or_insert(0) += 1;
                    } else if (flags & TCP_SYN) != 0 && (flags & TCP_ACK) == 0 {
                        *guard
                            .syn_probes
                            .entry((src_ip.to_string(), dst_port))
                            .or_insert(0) += 1;
                    }
                }

                if outgoing && !is_local_or_multicast(dst_ip) {
                    if let Some(sni) = tls_sni {
                        if guard.tls_observations.len() < MAX_TLS_OBS {
                            guard.tls_observations.push(TlsSniObservation {
                                local_ip: local_ip.to_string(),
                                local_port,
                                remote_ip: remote_ip.to_string(),
                                remote_port,
                                sni,
                                is_tls: true,
                            });
                        }
                    }
                }
            }
            ParsedPacket::Udp {
                src_ip,
                dst_ip,
                src_port,
                dst_port,
                len,
                dns,
            } => {
                let (local_ip, local_port, remote_ip, remote_port, direction) = if outgoing {
                    (src_ip, src_port, dst_ip, dst_port, FlowDirection::Outbound)
                } else {
                    (dst_ip, dst_port, src_ip, src_port, FlowDirection::Inbound)
                };

                record_flow(
                    &mut guard.flows,
                    Protocol::Udp,
                    local_ip,
                    local_port,
                    remote_ip,
                    remote_port,
                    direction,
                    len,
                    outgoing,
                    false,
                    false,
                );

                if outgoing {
                    if recent_udp_outbound.len() < MAX_UDP_TRACKED {
                        recent_udp_outbound.insert((dst_ip.to_string(), src_port), Instant::now());
                    }
                } else if !is_local_or_multicast(src_ip)
                    && !matches!(dst_port, 68 | 5353 | 1900 | 41641)
                {
                    let key = (src_ip.to_string(), dst_port);
                    let seen_out = recent_udp_outbound
                        .get(&key)
                        .map(|ts| ts.elapsed() <= UDP_RECENT_OUTBOUND_TTL)
                        .unwrap_or(false);
                    if !seen_out {
                        *guard.unsolicited_udp.entry(key).or_insert(0) += 1;
                    }
                }

                if let Some(obs) = dns {
                    if guard.dns_observations.len() < MAX_DNS_OBS {
                        guard.dns_observations.push(obs);
                    }
                }
            }
            ParsedPacket::Icmp { src_ip } => {
                if !outgoing && !is_local_or_multicast(src_ip) {
                    *guard.icmp_counts.entry(src_ip.to_string()).or_insert(0) += 1;
                }
            }
            ParsedPacket::Arp {
                sender_ip,
                sender_mac,
            } => {
                if !is_virtual_docker_iface(iface)
                    && sender_ip != Ipv4Addr::UNSPECIFIED
                    && sender_mac != "00:00:00:00:00:00"
                {
                    let key = (iface.clone(), sender_ip.to_string());
                    if let Some(old_mac) = arp_seen.get(&key) {
                        if old_mac != &sender_mac {
                            guard.arp_conflicts.push(PacketAlertSample::ArpConflict {
                                ip: sender_ip.to_string(),
                                old_mac: old_mac.clone(),
                                new_mac: sender_mac.clone(),
                                interface: iface.clone(),
                            });
                        }
                    } else if arp_seen.len() >= MAX_ARP_ENTRIES {
                        arp_seen.clear();
                    }
                    arp_seen.insert(key, sender_mac);
                }
            }
        }
    }

    unsafe {
        libc::close(fd);
    }
}

#[allow(clippy::too_many_arguments)]
fn record_flow(
    flows: &mut HashMap<FlowMapKey, FlowDelta>,
    protocol: Protocol,
    local_ip: IpAddr,
    local_port: u16,
    remote_ip: IpAddr,
    remote_port: u16,
    direction: FlowDirection,
    len: u64,
    outgoing: bool,
    syn: bool,
    ack: bool,
) {
    if flows.len() >= MAX_FLOWS {
        return;
    }
    let key = FlowMapKey {
        protocol,
        local_ip: local_ip.to_string(),
        local_port,
        remote_ip: remote_ip.to_string(),
        remote_port,
    };
    let entry = flows.entry(key).or_insert_with(|| FlowDelta {
        protocol,
        local_ip: local_ip.to_string(),
        local_port,
        remote_ip: remote_ip.to_string(),
        remote_port,
        direction,
        bytes_tx: 0,
        bytes_rx: 0,
        packets_tx: 0,
        packets_rx: 0,
        seen_syn: false,
        seen_ack: false,
    });
    if outgoing {
        entry.bytes_tx = entry.bytes_tx.saturating_add(len);
        entry.packets_tx = entry.packets_tx.saturating_add(1);
    } else {
        entry.bytes_rx = entry.bytes_rx.saturating_add(len);
        entry.packets_rx = entry.packets_rx.saturating_add(1);
    }
    entry.seen_syn |= syn;
    entry.seen_ack |= ack;
}

fn is_local_or_multicast(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback() || v4.is_multicast() || v4.is_unspecified() || v4.is_broadcast()
        }
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_multicast() || v6.is_unspecified(),
    }
}

fn classify_stealth_tcp_flags(flags: u8) -> Option<&'static str> {
    let masked = flags & 0x3F;
    if masked == 0 {
        Some("NULL")
    } else if masked == TCP_FIN {
        Some("FIN")
    } else if (masked & (TCP_FIN | TCP_PSH | TCP_URG)) == (TCP_FIN | TCP_PSH | TCP_URG) {
        Some("XMAS")
    } else {
        None
    }
}

fn lookup_iface_name(ifindex: i32) -> Option<String> {
    if ifindex <= 0 {
        return None;
    }
    let mut buf = [0i8; libc::IF_NAMESIZE];
    let ptr = unsafe { libc::if_indextoname(ifindex as libc::c_uint, buf.as_mut_ptr()) };
    if ptr.is_null() {
        return None;
    }
    let cstr = unsafe { CStr::from_ptr(buf.as_ptr()) };
    cstr.to_str().ok().map(|s| s.to_string())
}

#[derive(Debug, PartialEq, Eq)]
pub enum ParsedPacket {
    Tcp {
        src_ip: IpAddr,
        dst_ip: IpAddr,
        src_port: u16,
        dst_port: u16,
        flags: u8,
        len: u64,
        tls_sni: Option<Option<String>>,
    },
    Udp {
        src_ip: IpAddr,
        dst_ip: IpAddr,
        src_port: u16,
        dst_port: u16,
        len: u64,
        dns: Option<DnsObservation>,
    },
    Icmp {
        src_ip: IpAddr,
    },
    Arp {
        sender_ip: Ipv4Addr,
        sender_mac: String,
    },
}

pub fn parse_ethernet_frame(frame: &[u8]) -> Option<ParsedPacket> {
    if frame.len() < 14 {
        return None;
    }
    let mut ethertype = u16::from_be_bytes([frame[12], frame[13]]);
    let mut offset = 14usize;

    // Handle 802.1Q / QinQ VLAN tags.
    while matches!(ethertype, ETH_P_VLAN | ETH_P_QINQ) {
        if frame.len() < offset + 4 {
            return None;
        }
        ethertype = u16::from_be_bytes([frame[offset + 2], frame[offset + 3]]);
        offset += 4;
    }

    let payload = &frame[offset..];
    match ethertype {
        ETH_P_IP => parse_ipv4(payload, frame.len() as u64),
        ETH_P_IPV6 => parse_ipv6(payload, frame.len() as u64),
        ETH_P_ARP => parse_arp(payload),
        _ => None,
    }
}

fn parse_ipv4(data: &[u8], frame_len: u64) -> Option<ParsedPacket> {
    if data.len() < 20 {
        return None;
    }
    let version = data[0] >> 4;
    if version != 4 {
        return None;
    }
    let ihl = ((data[0] & 0x0F) as usize) * 4;
    if ihl < 20 || data.len() < ihl {
        return None;
    }
    // Skip non-initial IP fragments.
    let frag_offset = u16::from_be_bytes([data[6], data[7]]) & 0x1FFF;
    if frag_offset != 0 {
        return None;
    }
    let proto = data[9];
    let src_ip = IpAddr::V4(Ipv4Addr::new(data[12], data[13], data[14], data[15]));
    let dst_ip = IpAddr::V4(Ipv4Addr::new(data[16], data[17], data[18], data[19]));
    let l4 = &data[ihl..];

    parse_l4(proto, src_ip, dst_ip, l4, frame_len)
}

fn parse_ipv6(data: &[u8], frame_len: u64) -> Option<ParsedPacket> {
    if data.len() < 40 {
        return None;
    }
    let version = data[0] >> 4;
    if version != 6 {
        return None;
    }
    let next_header = data[6];
    let mut src_bytes = [0u8; 16];
    let mut dst_bytes = [0u8; 16];
    src_bytes.copy_from_slice(&data[8..24]);
    dst_bytes.copy_from_slice(&data[24..40]);
    let src_ip = IpAddr::V6(Ipv6Addr::from(src_bytes));
    let dst_ip = IpAddr::V6(Ipv6Addr::from(dst_bytes));
    let l4 = &data[40..];

    parse_l4(next_header, src_ip, dst_ip, l4, frame_len)
}

fn parse_l4(
    proto: u8,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    l4: &[u8],
    frame_len: u64,
) -> Option<ParsedPacket> {
    match proto {
        6 => {
            if l4.len() < 14 {
                return None;
            }
            let src_port = u16::from_be_bytes([l4[0], l4[1]]);
            let dst_port = u16::from_be_bytes([l4[2], l4[3]]);
            let flags = l4[13];
            let tcp_hdr_len = ((l4[12] >> 4) as usize) * 4;
            let tls_sni = if tcp_hdr_len >= 20 && l4.len() > tcp_hdr_len && l4[tcp_hdr_len] == 0x16
            {
                parse_tls_sni(&l4[tcp_hdr_len..])
            } else {
                None
            };
            Some(ParsedPacket::Tcp {
                src_ip,
                dst_ip,
                src_port,
                dst_port,
                flags,
                len: frame_len,
                tls_sni,
            })
        }
        17 => {
            if l4.len() < 8 {
                return None;
            }
            let src_port = u16::from_be_bytes([l4[0], l4[1]]);
            let dst_port = u16::from_be_bytes([l4[2], l4[3]]);
            let dns = if (src_port == 53 || dst_port == 53) && l4.len() > 8 {
                parse_dns_message(src_ip.to_string(), dst_ip.to_string(), &l4[8..])
            } else {
                None
            };
            Some(ParsedPacket::Udp {
                src_ip,
                dst_ip,
                src_port,
                dst_port,
                len: frame_len,
                dns,
            })
        }
        1 | 58 => Some(ParsedPacket::Icmp { src_ip }),
        _ => None,
    }
}

fn parse_arp(data: &[u8]) -> Option<ParsedPacket> {
    if data.len() < 28 {
        return None;
    }
    let hw_len = data[4];
    let proto_len = data[5];
    if hw_len != 6 || proto_len != 4 {
        return None;
    }
    let sender_mac = format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        data[8], data[9], data[10], data[11], data[12], data[13]
    );
    let sender_ip = Ipv4Addr::new(data[14], data[15], data[16], data[17]);
    Some(ParsedPacket::Arp {
        sender_ip,
        sender_mac,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_query_and_compression_loop_are_bounded() {
        let mut msg = vec![0u8; 12];
        msg[5] = 1;
        msg.extend_from_slice(&[
            3, b'w', b'w', b'w', 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0, 0, 1, 0, 1,
        ]);
        let parsed = parse_dns_message("192.0.2.1".into(), "8.8.8.8".into(), &msg).unwrap();
        assert_eq!(parsed.query_name, "www.example");
        assert_eq!(parsed.query_type, 1);
        assert!(!parsed.is_response);
        let mut looped = vec![0u8; 12];
        looped[5] = 1;
        looped.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1]);
        assert!(parse_dns_message("a".into(), "b".into(), &looped).is_none());
    }

    #[test]
    fn tls_client_hello_without_sni_is_recorded_as_tls() {
        let mut body = vec![3, 3];
        body.extend_from_slice(&[0; 32]);
        body.extend_from_slice(&[0, 0, 2, 0x13, 1, 1, 0, 0, 2, 0, 0]);
        let mut hello = vec![1, 0, 0, body.len() as u8];
        hello.extend(body);
        let mut record = vec![0x16, 3, 1, 0, (hello.len() + 4) as u8];
        record.extend(hello);
        assert_eq!(parse_tls_sni(&record), Some(None));
    }

    fn dns_header(flags: u16, qd: u16, an: u16) -> Vec<u8> {
        let mut v = vec![0x12, 0x34];
        v.extend_from_slice(&flags.to_be_bytes());
        v.extend_from_slice(&qd.to_be_bytes());
        v.extend_from_slice(&an.to_be_bytes());
        v.extend_from_slice(&[0, 0, 0, 0]); // NS and AR counts
        v
    }

    fn dns_name_bytes(name: &str) -> Vec<u8> {
        let mut v = Vec::new();
        for label in name.split('.') {
            v.push(label.len() as u8);
            v.extend_from_slice(label.as_bytes());
        }
        v.push(0);
        v
    }

    fn build_udp_frame(
        src: [u8; 4],
        dst: [u8; 4],
        src_port: u16,
        dst_port: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut frame = build_eth_header(ETH_P_IP, false);
        frame.extend(build_ipv4_header(17, src, dst));
        frame.extend_from_slice(&src_port.to_be_bytes());
        frame.extend_from_slice(&dst_port.to_be_bytes());
        frame.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        frame.extend_from_slice(&[0, 0]); // checksum not validated
        frame.extend_from_slice(payload);
        frame
    }

    fn build_tcp_frame(dst: [u8; 4], payload: &[u8]) -> Vec<u8> {
        let mut frame = build_eth_header(ETH_P_IP, false);
        frame.extend(build_ipv4_header(6, [192, 168, 1, 10], dst));
        let mut tcp = vec![0u8; 20];
        tcp[0..2].copy_from_slice(&51000u16.to_be_bytes());
        tcp[2..4].copy_from_slice(&443u16.to_be_bytes());
        tcp[12] = 0x50; // data offset: 5 words (20 bytes)
        tcp[13] = TCP_PSH | TCP_ACK;
        frame.extend(tcp);
        frame.extend_from_slice(payload);
        frame
    }

    fn build_client_hello(sni: Option<&str>) -> Vec<u8> {
        let mut body = vec![3, 3];
        body.extend_from_slice(&[0; 32]); // random
        body.extend_from_slice(&[0, 0, 2, 0x13, 0x01, 1, 0]); // empty session id, one suite, null compression
        let mut exts = Vec::new();
        if let Some(host) = sni {
            let mut list = vec![0u8]; // name type: host_name
            list.extend_from_slice(&(host.len() as u16).to_be_bytes());
            list.extend_from_slice(host.as_bytes());
            let mut sn_data = (list.len() as u16).to_be_bytes().to_vec();
            sn_data.extend(list);
            exts.extend_from_slice(&[0, 0]); // extension type: server_name
            exts.extend_from_slice(&(sn_data.len() as u16).to_be_bytes());
            exts.extend(sn_data);
        }
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend(exts);
        let mut hs = vec![1];
        hs.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        hs.extend(body);
        let mut rec = vec![0x16, 3, 1];
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend(hs);
        rec
    }

    #[test]
    fn dns_query_over_full_ethernet_frame() {
        let mut msg = dns_header(0x0100, 1, 0);
        msg.extend(dns_name_bytes("www.example"));
        msg.extend_from_slice(&[0, 1, 0, 1]);
        let frame = build_udp_frame([192, 168, 1, 10], [8, 8, 8, 8], 54000, 53, &msg);
        match parse_ethernet_frame(&frame) {
            Some(ParsedPacket::Udp {
                dns: Some(obs),
                src_port,
                dst_port,
                ..
            }) => {
                assert_eq!((src_port, dst_port), (54000, 53));
                assert_eq!(obs.query_name, "www.example");
                assert_eq!(obs.query_type, 1);
                assert!(!obs.is_response);
                assert!(!obs.is_nxdomain);
                assert_eq!(obs.src_ip, "192.168.1.10");
                assert_eq!(obs.dst_ip, "8.8.8.8");
                assert!(obs.resolved_ips.is_empty());
            }
            other => panic!("unexpected packet: {other:?}"),
        }
    }

    #[test]
    fn dns_response_with_compression_pointer_resolves_a_and_aaaa() {
        let mut msg = dns_header(0x8180, 1, 2);
        msg.extend(dns_name_bytes("www.example")); // question name at offset 12
        msg.extend_from_slice(&[0, 1, 0, 1]);
        let answers: [(u16, Vec<u8>); 2] = [
            (1, vec![93, 184, 216, 34]),
            (
                28,
                Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)
                    .octets()
                    .to_vec(),
            ),
        ];
        for (rtype, rdata) in answers {
            msg.extend_from_slice(&[0xC0, 0x0C]);
            msg.extend_from_slice(&rtype.to_be_bytes());
            msg.extend_from_slice(&[0, 1]); // class IN
            msg.extend_from_slice(&[0, 0, 0x01, 0x2c]); // TTL 300
            msg.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            msg.extend(rdata);
        }
        let frame = build_udp_frame([8, 8, 8, 8], [192, 168, 1, 10], 53, 54000, &msg);
        match parse_ethernet_frame(&frame) {
            Some(ParsedPacket::Udp { dns: Some(obs), .. }) => {
                assert!(obs.is_response);
                assert!(!obs.is_nxdomain);
                assert_eq!(obs.query_name, "www.example");
                assert_eq!(
                    obs.resolved_ips,
                    vec!["93.184.216.34".to_string(), "2001:db8::1".to_string()]
                );
            }
            other => panic!("unexpected packet: {other:?}"),
        }
    }

    #[test]
    fn dns_compression_pointer_loop_and_zero_questions_are_rejected() {
        // Question name is a pointer back to itself at offset 12.
        let mut looped = dns_header(0x8180, 1, 0);
        looped.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1]);
        let frame = build_udp_frame([8, 8, 8, 8], [192, 168, 1, 10], 53, 54000, &looped);
        match parse_ethernet_frame(&frame) {
            Some(ParsedPacket::Udp { dns, .. }) => assert!(dns.is_none()),
            other => panic!("unexpected packet: {other:?}"),
        }

        let no_questions = dns_header(0x8180, 0, 0);
        let frame = build_udp_frame([8, 8, 8, 8], [192, 168, 1, 10], 53, 54000, &no_questions);
        match parse_ethernet_frame(&frame) {
            Some(ParsedPacket::Udp { dns, .. }) => assert!(dns.is_none()),
            other => panic!("unexpected packet: {other:?}"),
        }
    }

    #[test]
    fn dns_nxdomain_response_is_flagged() {
        let mut msg = dns_header(0x8183, 1, 0);
        msg.extend(dns_name_bytes("nope.invalid"));
        msg.extend_from_slice(&[0, 1, 0, 1]);
        let frame = build_udp_frame([8, 8, 8, 8], [192, 168, 1, 10], 53, 54000, &msg);
        match parse_ethernet_frame(&frame) {
            Some(ParsedPacket::Udp { dns: Some(obs), .. }) => {
                assert!(obs.is_response);
                assert!(obs.is_nxdomain);
                assert_eq!(obs.query_name, "nope.invalid");
                assert!(obs.resolved_ips.is_empty());
            }
            other => panic!("unexpected packet: {other:?}"),
        }
    }

    #[test]
    fn tls_client_hello_with_sni_over_full_ethernet_frame() {
        let frame = build_tcp_frame(
            [151, 101, 1, 140],
            &build_client_hello(Some("api.steampowered.com")),
        );
        match parse_ethernet_frame(&frame) {
            Some(ParsedPacket::Tcp {
                tls_sni, dst_port, ..
            }) => {
                assert_eq!(dst_port, 443);
                assert_eq!(tls_sni, Some(Some("api.steampowered.com".to_string())));
            }
            other => panic!("unexpected packet: {other:?}"),
        }
    }

    #[test]
    fn tls_client_hello_without_sni_over_full_ethernet_frame() {
        let frame = build_tcp_frame([151, 101, 1, 140], &build_client_hello(None));
        match parse_ethernet_frame(&frame) {
            Some(ParsedPacket::Tcp { tls_sni, .. }) => assert_eq!(tls_sni, Some(None)),
            other => panic!("unexpected packet: {other:?}"),
        }
    }

    fn build_eth_header(ethertype: u16, vlan: bool) -> Vec<u8> {
        let mut v = vec![0u8; 12]; // dst + src MAC
        if vlan {
            v.extend_from_slice(&ETH_P_VLAN.to_be_bytes());
            v.extend_from_slice(&0x0001u16.to_be_bytes()); // VLAN ID 1
        }
        v.extend_from_slice(&ethertype.to_be_bytes());
        v
    }

    fn build_ipv4_header(proto: u8, src: [u8; 4], dst: [u8; 4]) -> Vec<u8> {
        let mut v = vec![0u8; 20];
        v[0] = 0x45; // v4, IHL=5 (20 bytes)
        v[9] = proto;
        v[12..16].copy_from_slice(&src);
        v[16..20].copy_from_slice(&dst);
        v
    }

    #[test]
    fn test_parse_ipv4_tcp_syn_and_stealth() {
        let mut frame = build_eth_header(ETH_P_IP, false);
        frame.extend(build_ipv4_header(6, [203, 0, 113, 5], [192, 168, 1, 10]));
        let mut tcp = vec![0u8; 20];
        tcp[0..2].copy_from_slice(&50000u16.to_be_bytes());
        tcp[2..4].copy_from_slice(&22u16.to_be_bytes());
        tcp[13] = TCP_SYN;
        frame.extend(tcp);

        match parse_ethernet_frame(&frame) {
            Some(ParsedPacket::Tcp {
                src_ip,
                dst_ip,
                src_port,
                dst_port,
                flags,
                ..
            }) => {
                assert_eq!(src_ip.to_string(), "203.0.113.5");
                assert_eq!(dst_ip.to_string(), "192.168.1.10");
                assert_eq!(src_port, 50000);
                assert_eq!(dst_port, 22);
                assert_eq!(flags, TCP_SYN);
                assert_eq!(classify_stealth_tcp_flags(flags), None);
            }
            other => panic!("unexpected packet: {other:?}"),
        }

        assert_eq!(classify_stealth_tcp_flags(0), Some("NULL"));
        assert_eq!(classify_stealth_tcp_flags(TCP_FIN), Some("FIN"));
        assert_eq!(
            classify_stealth_tcp_flags(TCP_FIN | TCP_PSH | TCP_URG),
            Some("XMAS")
        );
    }

    #[test]
    fn test_parse_vlan_ipv4_udp_game_packet() {
        let mut frame = build_eth_header(ETH_P_IP, true);
        frame.extend(build_ipv4_header(17, [192, 168, 1, 10], [187, 45, 12, 99]));
        let mut udp = vec![0u8; 8];
        udp[0..2].copy_from_slice(&3659u16.to_be_bytes());
        udp[2..4].copy_from_slice(&54122u16.to_be_bytes());
        frame.extend(udp);

        match parse_ethernet_frame(&frame) {
            Some(ParsedPacket::Udp {
                src_ip,
                dst_ip,
                src_port,
                dst_port,
                ..
            }) => {
                assert_eq!(src_ip.to_string(), "192.168.1.10");
                assert_eq!(dst_ip.to_string(), "187.45.12.99");
                assert_eq!(src_port, 3659);
                assert_eq!(dst_port, 54122);
            }
            other => panic!("unexpected packet: {other:?}"),
        }
    }

    #[test]
    fn test_parse_ipv6_tcp() {
        let mut frame = build_eth_header(ETH_P_IPV6, false);
        let mut ip6 = vec![0u8; 40];
        ip6[0] = 0x60;
        ip6[6] = 6; // TCP
        ip6[23] = 1; // ::1
        ip6[39] = 2; // ::2
        frame.extend(ip6);
        let mut tcp = vec![0u8; 20];
        tcp[0..2].copy_from_slice(&12345u16.to_be_bytes());
        tcp[2..4].copy_from_slice(&443u16.to_be_bytes());
        tcp[13] = TCP_ACK;
        frame.extend(tcp);

        match parse_ethernet_frame(&frame) {
            Some(ParsedPacket::Tcp {
                src_ip,
                dst_ip,
                src_port,
                dst_port,
                ..
            }) => {
                assert_eq!(src_ip.to_string(), "::1");
                assert_eq!(dst_ip.to_string(), "::2");
                assert_eq!(src_port, 12345);
                assert_eq!(dst_port, 443);
            }
            other => panic!("unexpected packet: {other:?}"),
        }
    }

    #[test]
    fn test_parse_arp() {
        let mut frame = build_eth_header(ETH_P_ARP, false);
        let mut arp = vec![0u8; 28];
        arp[4] = 6;
        arp[5] = 4;
        arp[8..14].copy_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01]);
        arp[14..18].copy_from_slice(&[192, 168, 0, 1]);
        frame.extend(arp);

        match parse_ethernet_frame(&frame) {
            Some(ParsedPacket::Arp {
                sender_ip,
                sender_mac,
            }) => {
                assert_eq!(sender_ip, Ipv4Addr::new(192, 168, 0, 1));
                assert_eq!(sender_mac, "aa:bb:cc:dd:ee:01");
            }
            other => panic!("unexpected packet: {other:?}"),
        }
    }

    #[test]
    fn malformed_and_edge_frames_are_handled() {
        assert!(parse_ethernet_frame(&[0u8; 13]).is_none());

        let mut vlan_truncated = vec![0u8; 12];
        vlan_truncated.extend_from_slice(&ETH_P_VLAN.to_be_bytes());
        vlan_truncated.extend_from_slice(&[0, 0]);
        assert!(parse_ethernet_frame(&vlan_truncated).is_none());

        let mut fragmented = build_eth_header(ETH_P_IP, false);
        let mut ip_frag = build_ipv4_header(17, [192, 168, 1, 10], [8, 8, 8, 8]);
        ip_frag[6] = 0;
        ip_frag[7] = 1; // frag_offset != 0
        fragmented.extend(ip_frag);
        fragmented.extend_from_slice(&[0u8; 8]);
        assert!(parse_ethernet_frame(&fragmented).is_none());

        let mut ipv6_truncated = build_eth_header(ETH_P_IPV6, false);
        ipv6_truncated.extend_from_slice(&[0x60u8; 39]);
        assert!(parse_ethernet_frame(&ipv6_truncated).is_none());

        let mut arp_bad_hw = build_eth_header(ETH_P_ARP, false);
        let mut arp = vec![0u8; 28];
        arp[4] = 5;
        arp[5] = 4;
        arp_bad_hw.extend(arp);
        assert!(parse_ethernet_frame(&arp_bad_hw).is_none());

        let mut icmp4 = build_eth_header(ETH_P_IP, false);
        icmp4.extend(build_ipv4_header(1, [203, 0, 113, 5], [192, 168, 1, 10]));
        match parse_ethernet_frame(&icmp4) {
            Some(ParsedPacket::Icmp { src_ip }) => assert_eq!(src_ip.to_string(), "203.0.113.5"),
            other => panic!("unexpected packet: {other:?}"),
        }

        let mut icmp6 = build_eth_header(ETH_P_IPV6, false);
        let mut ip6 = vec![0u8; 40];
        ip6[0] = 0x60;
        ip6[6] = 58; // ICMPv6
        ip6[23] = 1;
        ip6[39] = 2;
        icmp6.extend(ip6);
        match parse_ethernet_frame(&icmp6) {
            Some(ParsedPacket::Icmp { src_ip }) => assert_eq!(src_ip.to_string(), "::1"),
            other => panic!("unexpected packet: {other:?}"),
        }
    }

    #[test]
    fn sniffer_drain_empties_buffer_and_respects_observation_caps() {
        assert_eq!(MAX_DNS_OBS, 512);
        assert_eq!(MAX_TLS_OBS, 512);
        let mut buf = SnifferBuffer::default();
        buf.dns_observations.push(DnsObservation {
            query_name: "example.test".into(),
            query_type: 1,
            resolved_ips: vec!["203.0.113.7".into()],
            is_response: true,
            is_nxdomain: false,
            src_ip: "8.8.8.8".into(),
            dst_ip: "192.168.1.10".into(),
        });
        buf.tls_observations.push(TlsSniObservation {
            local_ip: "192.168.1.10".into(),
            local_port: 51000,
            remote_ip: "151.101.1.140".into(),
            remote_port: 443,
            sni: Some("example.test".into()),
            is_tls: true,
        });
        buf.icmp_counts.insert("203.0.113.5".into(), 3);
        buf.arp_conflicts.push(PacketAlertSample::ArpConflict {
            ip: "192.168.0.1".into(),
            old_mac: "aa:bb:cc:dd:ee:01".into(),
            new_mac: "aa:bb:cc:dd:ee:02".into(),
            interface: "wlp0s20f3".into(),
        });
        let sniffer = PacketSniffer {
            buffer: Arc::new(Mutex::new(buf)),
            stop: Arc::new(AtomicBool::new(false)),
            handle: None,
        };
        let first = sniffer.drain();
        assert_eq!(first.dns_observations.len(), 1);
        assert_eq!(first.tls_observations.len(), 1);
        assert_eq!(first.packet_samples.len(), 2);
        let second = sniffer.drain();
        assert!(second.dns_observations.is_empty());
        assert!(second.tls_observations.is_empty());
        assert!(second.packet_samples.is_empty());
        assert!(second.flow_deltas.is_empty());
    }
}
