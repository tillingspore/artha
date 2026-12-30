use artha_common::classifier::{classify_ip, is_virtual_docker_iface};
use artha_common::{ArpEntry, DeviceInfo, IpScope, LanHostEntry, LanSubnetMap};
use chrono::{DateTime, TimeDelta, Utc};
use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

const OBSERVATION_WINDOW: TimeDelta = TimeDelta::seconds(120);

#[derive(Debug)]
pub struct CrossNodeArpConflict {
    pub subnet: String,
    pub ip: String,
    pub observations: Vec<(String, String)>,
}

#[derive(Default)]
pub struct LanMapStore {
    devices: BTreeMap<String, DeviceObservation>,
    maps: Vec<LanSubnetMap>,
    active_conflicts: BTreeSet<(String, String)>,
}

struct DeviceObservation {
    info: DeviceInfo,
    subnets: BTreeSet<(Ipv4Addr, u8)>,
    neighbors: BTreeMap<Ipv4Addr, Neighbor>,
}

struct Neighbor {
    macs: BTreeSet<String>,
    seen: DateTime<Utc>,
}

#[derive(Default)]
struct Subnet {
    gateways: BTreeSet<Ipv4Addr>,
    nodes: Vec<String>,
    hosts: BTreeMap<Ipv4Addr, Host>,
}

#[derive(Default)]
struct Host {
    gateway: bool,
    node_hostname: Option<String>,
    seen_by: BTreeSet<String>,
    observations: BTreeSet<(String, String)>,
    last_seen: Option<DateTime<Utc>>,
}

impl Host {
    fn seen(&mut self, by: &str, time: DateTime<Utc>) {
        self.seen_by.insert(by.into());
        self.last_seen = self.last_seen.max(Some(time));
    }
}

fn parse_subnet(cidr: &str) -> Option<(Ipv4Addr, u8)> {
    let (ip, prefix) = cidr.split_once('/')?;
    let ip: Ipv4Addr = ip.parse().ok()?;
    let prefix: u8 = prefix.parse().ok()?;
    (prefix <= 32 && lan_ip(ip)).then(|| {
        let mask = u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0);
        (Ipv4Addr::from(u32::from(ip) & mask), prefix)
    })
}

fn lan_ip(ip: Ipv4Addr) -> bool {
    classify_ip(ip.into()) == IpScope::Lan
}

fn parse_mac(mac: &str) -> Option<String> {
    let mac = mac.trim();
    let valid = mac.len() == 17
        && mac.split(':').count() == 6
        && mac
            .split(':')
            .all(|part| part.len() == 2 && part.bytes().all(|b| b.is_ascii_hexdigit()));
    (valid && mac != "00:00:00:00:00:00").then(|| mac.to_ascii_lowercase())
}

impl LanMapStore {
    pub fn register(&mut self, info: DeviceInfo) {
        let subnets = info
            .subnets
            .iter()
            .filter_map(|cidr| parse_subnet(cidr))
            .collect();
        let mut neighbors = BTreeMap::new();
        if info.online {
            if let (Some(ip), Some(mac)) = (
                info.gateway_ip.as_deref().and_then(|ip| ip.parse().ok()),
                info.gateway_mac.as_deref().and_then(parse_mac),
            ) {
                neighbors.insert(
                    ip,
                    Neighbor {
                        macs: BTreeSet::from([mac]),
                        seen: info.last_seen,
                    },
                );
            }
        }
        self.devices.insert(
            info.id.clone(),
            DeviceObservation {
                info,
                subnets,
                neighbors,
            },
        );
    }

    pub fn observe(&mut self, device_id: &str, entries: &[ArpEntry], now: DateTime<Utc>) {
        if let Some(device) = self.devices.get_mut(device_id) {
            if device.subnets.is_empty() || now < device.info.last_seen {
                return;
            }
            let mut neighbors: BTreeMap<Ipv4Addr, BTreeSet<String>> = BTreeMap::new();
            for entry in entries
                .iter()
                .filter(|e| !is_virtual_docker_iface(&e.interface))
            {
                if let (Ok(ip), Some(mac)) = (entry.ip.parse(), parse_mac(&entry.mac)) {
                    if lan_ip(ip) {
                        neighbors.entry(ip).or_default().insert(mac);
                    }
                }
            }
            device.neighbors.extend(
                neighbors
                    .into_iter()
                    .map(|(ip, macs)| (ip, Neighbor { macs, seen: now })),
            );
            device.info.last_seen = now;
        }
    }

    pub fn maps(&self) -> &[LanSubnetMap] {
        &self.maps
    }

    pub fn refresh(&mut self, now: DateTime<Utc>) -> (bool, Vec<CrossNodeArpConflict>) {
        let mut subnets: BTreeMap<(Ipv4Addr, u8), Subnet> = BTreeMap::new();
        for (id, device) in &mut self.devices {
            let seen = device.info.last_seen;
            device
                .neighbors
                .retain(|_, neighbor| now - neighbor.seen <= OBSERVATION_WINDOW);
            let gateway = device
                .info
                .gateway_ip
                .as_deref()
                .and_then(|ip| ip.parse::<Ipv4Addr>().ok());
            for &(network, prefix) in &device.subnets {
                let contains = |ip: Ipv4Addr| {
                    lan_ip(ip)
                        && (u32::from(network) ^ u32::from(ip)).leading_zeros() >= u32::from(prefix)
                };
                let subnet = subnets.entry((network, prefix)).or_default();
                subnet.nodes.push(id.clone());
                for ip in device
                    .info
                    .local_ips
                    .iter()
                    .filter_map(|ip| ip.parse().ok())
                    .filter(|&ip| contains(ip))
                {
                    let host = subnet.hosts.entry(ip).or_default();
                    host.node_hostname
                        .get_or_insert_with(|| device.info.hostname.clone());
                    host.seen(id, seen);
                }
                if let Some(ip) = gateway.filter(|&ip| contains(ip)) {
                    subnet.gateways.insert(ip);
                    let host = subnet.hosts.entry(ip).or_default();
                    host.gateway = true;
                    host.seen(id, seen);
                }
                for (&ip, neighbor) in device.neighbors.iter().filter(|(ip, _)| contains(**ip)) {
                    let host = subnet.hosts.entry(ip).or_default();
                    host.seen(id, neighbor.seen);
                    host.observations
                        .extend(neighbor.macs.iter().map(|mac| (id.clone(), mac.clone())));
                }
            }
        }

        let mut maps = Vec::new();
        let mut conflicts = Vec::new();
        let mut active = BTreeSet::new();
        for ((network, prefix), data) in subnets {
            let subnet = format!("{network}/{prefix}");
            let mut hosts = Vec::new();
            let mut conflict_count = 0;
            for (ip, host) in data.hosts {
                let ip = ip.to_string();
                let macs: BTreeSet<_> = host
                    .observations
                    .iter()
                    .map(|(_, mac)| mac.clone())
                    .collect();
                let mac_conflict = macs.len() > 1;
                if mac_conflict {
                    conflict_count += 1;
                    let reporters: BTreeSet<_> =
                        host.observations.iter().map(|(id, _)| id).collect();
                    if reporters.len() >= 2 {
                        let key = (subnet.clone(), ip.clone());
                        if !self.active_conflicts.contains(&key) {
                            conflicts.push(CrossNodeArpConflict {
                                subnet: subnet.clone(),
                                ip: ip.clone(),
                                observations: host.observations.into_iter().collect(),
                            });
                        }
                        active.insert(key);
                    }
                }
                hosts.push(LanHostEntry {
                    ip,
                    macs: macs.into_iter().collect(),
                    mac_conflict,
                    is_gateway: host.gateway,
                    is_artha_node: host.node_hostname.is_some(),
                    node_hostname: host.node_hostname,
                    seen_by: host.seen_by.into_iter().collect(),
                    last_seen: host.last_seen.unwrap_or(now),
                });
            }
            maps.push(LanSubnetMap {
                subnet,
                gateway_ip: data.gateways.first().map(ToString::to_string),
                nodes: data.nodes,
                hosts,
                conflict_count,
            });
        }
        maps.sort_by(|a, b| {
            (b.conflict_count > 0)
                .cmp(&(a.conflict_count > 0))
                .then_with(|| a.subnet.cmp(&b.subnet))
        });
        let changed = self.maps != maps;
        self.maps = maps;
        self.active_conflicts = active;
        (changed, conflicts)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aggregates_nodes_and_deduplicates_fresh_arp_conflicts() {
        let now = Utc::now();
        let mut store = LanMapStore::default();
        for (id, ip) in [("a", "192.168.0.10"), ("b", "192.168.0.11")] {
            store.register(DeviceInfo {
                id: id.into(),
                hostname: format!("host-{id}"),
                local_ips: vec![ip.into()],
                subnets: vec!["192.168.0.0/24".into()],
                gateway_ip: Some("192.168.0.1".into()),
                last_seen: now,
                ..Default::default()
            });
        }
        let arp = |ip: &str, mac: &str, interface: &str| ArpEntry {
            ip: ip.into(),
            mac: mac.into(),
            interface: interface.into(),
        };
        store.observe(
            "a",
            &[
                arp("192.168.0.1", "00:11:22:33:44:AA", "eth0"),
                arp("192.168.0.2", "00:11:22:33:44:bb", "docker0"),
                arp("192.168.0.3", "00:00:00:00:00:00", "eth0"),
            ],
            now,
        );
        store.observe("b", &[arp("192.168.0.1", "00:11:22:33:44:bb", "eth0")], now);
        let (changed, conflicts) = store.refresh(now);
        assert!(changed);
        assert_eq!(conflicts.len(), 1);
        let map = &store.maps()[0];
        assert_eq!(map.nodes, ["a", "b"]);
        assert_eq!(map.conflict_count, 1);
        assert_eq!(map.hosts.len(), 3);
        assert!(map.hosts[0].is_gateway && map.hosts[0].mac_conflict);
        assert_eq!(map.hosts[0].seen_by, ["a", "b"]);
        assert!(map.hosts[1].is_artha_node);
        assert_eq!(map.hosts[1].node_hostname.as_deref(), Some("host-a"));
        assert_eq!(
            map.hosts[0].macs,
            ["00:11:22:33:44:aa", "00:11:22:33:44:bb"]
        );
        store.observe("b", &[], now + TimeDelta::seconds(119));
        assert!(store.refresh(now + TimeDelta::seconds(119)).1.is_empty());
        assert_eq!(store.maps()[0].conflict_count, 1);
        store.refresh(now + TimeDelta::seconds(121));
        assert_eq!(store.maps()[0].conflict_count, 0);
    }
}
