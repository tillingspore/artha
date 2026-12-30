use artha_common::classifier::{extract_game_display_name, normalize_ip_str};
use artha_common::{Protocol, SocketSnapshot};
use std::collections::HashMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

#[derive(Debug, Clone)]
struct ProcessMeta {
    pid: u32,
    process_name: String,
    display_name: String,
    cmdline: String,
}

pub fn collect_sockets() -> Vec<SocketSnapshot> {
    let inode_map = build_inode_process_map();
    let mut results = Vec::new();

    for (path, protocol) in [
        ("/proc/net/tcp", Protocol::Tcp),
        ("/proc/net/tcp6", Protocol::Tcp),
        ("/proc/net/udp", Protocol::Udp),
        ("/proc/net/udp6", Protocol::Udp),
    ] {
        if let Ok(contents) = fs::read_to_string(path) {
            let is_v6 = path.ends_with('6');
            results.extend(parse_proc_net_table(&contents, protocol, is_v6, &inode_map));
        }
    }

    results
}

fn parse_proc_net_table(
    contents: &str,
    protocol: Protocol,
    is_v6: bool,
    inode_map: &HashMap<u64, ProcessMeta>,
) -> Vec<SocketSnapshot> {
    let mut out = Vec::new();
    for line in contents.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 10 {
            continue;
        }
        let Some((local_ip, local_port)) = parse_addr_port(fields[1], is_v6) else {
            continue;
        };
        let Some((remote_ip, remote_port)) = parse_addr_port(fields[2], is_v6) else {
            continue;
        };
        let state = decode_socket_state(fields[3], protocol).to_string();
        let uid = fields[7].parse::<u32>().unwrap_or(0);
        let inode = fields[9].parse::<u64>().unwrap_or(0);

        let meta = if inode != 0 {
            inode_map.get(&inode)
        } else {
            None
        };

        let (exe_path, exe_deleted) = meta
            .and_then(|m| read_exe_path(Path::new("/proc"), m.pid))
            .unwrap_or((None, false));
        out.push(SocketSnapshot {
            protocol,
            local_ip: normalize_ip_str(&local_ip.to_string()),
            local_port,
            remote_ip: normalize_ip_str(&remote_ip.to_string()),
            remote_port,
            state,
            inode,
            pid: meta.map(|m| m.pid),
            process_name: meta.map(|m| m.process_name.clone()),
            display_name: meta.map(|m| m.display_name.clone()),
            cmdline: meta.map(|m| m.cmdline.clone()),
            uid,
            exe_path,
            exe_deleted,
        });
    }
    out
}

fn read_exe_path(root: &Path, pid: u32) -> Option<(Option<String>, bool)> {
    let path = fs::read_link(root.join(pid.to_string()).join("exe"))
        .ok()?
        .to_string_lossy()
        .into_owned();
    Some(parse_exe_target(&path))
}

fn parse_exe_target(path: &str) -> (Option<String>, bool) {
    let deleted = path.ends_with(" (deleted)");
    let clean = path.strip_suffix(" (deleted)").unwrap_or(path).to_string();
    (Some(clean), deleted)
}

#[cfg(test)]
mod exe_tests {
    use super::*;
    #[test]
    fn deleted_suffix_is_detected_and_removed() {
        assert_eq!(
            parse_exe_target("/tmp/payload (deleted)"),
            (Some("/tmp/payload".into()), true)
        );
    }
}

fn parse_addr_port(token: &str, is_v6: bool) -> Option<(IpAddr, u16)> {
    let (ip_hex, port_hex) = token.split_once(':')?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    let ip = if is_v6 {
        parse_proc_ipv6(ip_hex)?
    } else {
        parse_proc_ipv4(ip_hex)?
    };
    Some((ip, port))
}

fn parse_proc_ipv4(hex: &str) -> Option<IpAddr> {
    if hex.len() != 8 {
        return None;
    }
    // /proc/net/tcp stores IPv4 addresses as host-endian 32-bit hex (little-endian on x86_64).
    let val = u32::from_str_radix(hex, 16).ok()?;
    let bytes = val.to_le_bytes();
    Some(IpAddr::V4(Ipv4Addr::from(bytes)))
}

fn parse_proc_ipv6(hex: &str) -> Option<IpAddr> {
    if hex.len() != 32 {
        return None;
    }
    let mut bytes = [0u8; 16];
    for i in 0..4 {
        let word = u32::from_str_radix(&hex[i * 8..(i + 1) * 8], 16).ok()?;
        let le = word.to_le_bytes();
        bytes[i * 4..(i + 1) * 4].copy_from_slice(&le);
    }
    let v6 = Ipv6Addr::from(bytes);
    if let Some(v4) = v6.to_ipv4_mapped() {
        Some(IpAddr::V4(v4))
    } else {
        Some(IpAddr::V6(v6))
    }
}

fn decode_socket_state(hex_state: &str, protocol: Protocol) -> &'static str {
    match protocol {
        Protocol::Tcp => match hex_state {
            "01" => "ESTABLISHED",
            "02" => "SYN_SENT",
            "03" => "SYN_RECV",
            "04" => "FIN_WAIT1",
            "05" => "FIN_WAIT2",
            "06" => "TIME_WAIT",
            "07" => "CLOSE",
            "08" => "CLOSE_WAIT",
            "09" => "LAST_ACK",
            "0A" | "0a" => "LISTEN",
            "0B" | "0b" => "CLOSING",
            _ => "UNKNOWN",
        },
        Protocol::Udp => match hex_state {
            "01" => "ESTABLISHED",
            "07" => "UNCONN",
            _ => "UNKNOWN",
        },
        Protocol::Icmp => "RAW",
    }
}

fn build_inode_process_map() -> HashMap<u64, ProcessMeta> {
    let mut map = HashMap::new();
    let Ok(proc_entries) = fs::read_dir("/proc") else {
        return map;
    };

    for entry in proc_entries.flatten() {
        let file_name = entry.file_name();
        let Some(name_str) = file_name.to_str() else {
            continue;
        };
        let Ok(pid) = name_str.parse::<u32>() else {
            continue;
        };
        let proc_dir = entry.path();
        let fd_dir = proc_dir.join("fd");
        let Ok(fds) = fs::read_dir(&fd_dir) else {
            // PermissionDenied or process exited — skip silently.
            continue;
        };

        let mut cached_meta: Option<ProcessMeta> = None;

        for fd in fds.flatten() {
            let Ok(target) = fs::read_link(fd.path()) else {
                continue;
            };
            let Some(target_str) = target.to_str() else {
                continue;
            };
            if let Some(inode) = parse_socket_inode(target_str) {
                let meta = cached_meta.get_or_insert_with(|| read_process_meta(&proc_dir, pid));
                map.insert(inode, meta.clone());
            }
        }
    }

    map
}

fn parse_socket_inode(link: &str) -> Option<u64> {
    link.strip_prefix("socket:[")
        .and_then(|s| s.strip_suffix(']'))
        .and_then(|num| num.parse::<u64>().ok())
}

fn read_process_meta(proc_dir: &Path, pid: u32) -> ProcessMeta {
    let comm = fs::read_to_string(proc_dir.join("comm"))
        .map(|s| s.trim().to_string())
        .unwrap_or_default();

    let cmdline = fs::read(proc_dir.join("cmdline"))
        .map(|bytes| {
            let joined = bytes
                .split(|b| *b == 0)
                .filter(|seg| !seg.is_empty())
                .map(|seg| String::from_utf8_lossy(seg).into_owned())
                .collect::<Vec<_>>()
                .join(" ");
            // Cap cmdline length to keep telemetry compact.
            if joined.len() > 512 {
                joined[..512].to_string()
            } else {
                joined
            }
        })
        .unwrap_or_default();

    let process_name = if !comm.is_empty() {
        comm.clone()
    } else if let Ok(exe) = fs::read_link(proc_dir.join("exe")) {
        exe.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("desconhecido")
            .to_string()
    } else {
        "desconhecido".to_string()
    };

    let display_name = extract_game_display_name(&process_name, &cmdline);

    ProcessMeta {
        pid,
        process_name,
        display_name,
        cmdline,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_proc_net_tcp_and_udp() {
        let tcp_sample = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:A27B 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 1830176 1 000000004f939564 100 0 0 10 0
   1: 0A01A8C0:C000 FA26BE23:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 999999 1 000000004f939565 100 0 0 10 0
";
        let mut map = HashMap::new();
        map.insert(
            999999,
            ProcessMeta {
                pid: 4242,
                process_name: "steam".into(),
                display_name: "steam".into(),
                cmdline: "/usr/bin/steam".into(),
            },
        );
        let parsed = parse_proc_net_table(tcp_sample, Protocol::Tcp, false, &map);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].local_ip, "127.0.0.1");
        assert_eq!(parsed[0].local_port, 0xA27B);
        assert_eq!(parsed[0].state, "LISTEN");
        assert_eq!(parsed[1].local_ip, "192.168.1.10");
        assert_eq!(parsed[1].remote_ip, "35.190.38.250");
        assert_eq!(parsed[1].remote_port, 443);
        assert_eq!(parsed[1].state, "ESTABLISHED");
        assert_eq!(parsed[1].pid, Some(4242));
    }

    #[test]
    fn test_parse_proc_net_tcp6_mapped_ipv4() {
        let tcp6_sample = "\
  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0000000000000000FFFF00000A01A8C0:9C40 0000000000000000FFFF000008080808:01BB 01 00000000:00000000 00:00000000 00000000 1000 0 12345 1 0 100 0 0 10 0
";
        let parsed = parse_proc_net_table(tcp6_sample, Protocol::Tcp, true, &HashMap::new());
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].local_ip, "192.168.1.10");
        assert_eq!(parsed[0].local_port, 0x9C40);
        assert_eq!(parsed[0].remote_ip, "8.8.8.8");
        assert_eq!(parsed[0].remote_port, 443);
    }

    #[test]
    fn test_parse_proc_net_udp() {
        let udp_sample = "\
   sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
 2443: 00000000:0E4B 00000000:0000 07 00000000:00000000 00:00000000 00000000  1000        0 24192 2 00000000c8cc383d 0
";
        let parsed = parse_proc_net_table(udp_sample, Protocol::Udp, false, &HashMap::new());
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].local_ip, "0.0.0.0");
        assert_eq!(parsed[0].local_port, 3659);
        assert_eq!(parsed[0].state, "UNCONN");
    }

    #[test]
    fn test_parse_socket_inode() {
        assert_eq!(parse_socket_inode("socket:[1830176]"), Some(1830176));
        assert_eq!(parse_socket_inode("anon_inode:[eventfd]"), None);
        assert_eq!(parse_socket_inode("/dev/null"), None);
    }

    #[test]
    fn test_parse_proc_net_skips_malformed_lines() {
        let sample = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: short line
   1: ZZZZ:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000 1000 0 55 1 0
   2: 0100007F:1GGG 00000000:0000 0A 00000000:00000000 00:00000000 00000000 1000 0 66 1 0
   3: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000 1000 0 77 1 0
";
        let parsed = parse_proc_net_table(sample, Protocol::Tcp, false, &HashMap::new());
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].local_ip, "127.0.0.1");
        assert_eq!(parsed[0].local_port, 0x1F90);
        assert_eq!(parsed[0].inode, 77);
    }

    #[test]
    fn test_parse_exe_target_normal_path() {
        assert_eq!(
            parse_exe_target("/usr/bin/curl"),
            (Some("/usr/bin/curl".into()), false)
        );
    }
}
