use artha_common::ArpEntry;
use std::fs;

pub fn collect_arp_table() -> Vec<ArpEntry> {
    let Ok(contents) = fs::read_to_string("/proc/net/arp") else {
        return Vec::new();
    };
    parse_proc_arp(&contents)
}

pub fn parse_proc_arp(contents: &str) -> Vec<ArpEntry> {
    let mut entries = Vec::new();
    for line in contents.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 6 {
            continue;
        }
        let ip = fields[0].trim();
        let flags = fields[2].trim();
        let mac = fields[3].trim().to_ascii_lowercase();
        let interface = fields[5].trim();

        // Skip incomplete entries (flags 0x0 or zero MAC).
        if flags == "0x0" || mac == "00:00:00:00:00:00" || mac.is_empty() {
            continue;
        }
        entries.push(ArpEntry {
            ip: ip.to_string(),
            mac,
            interface: interface.to_string(),
        });
    }
    entries
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_proc_arp() {
        let sample = "\
IP address       HW type     Flags       HW address            Mask     Device
192.168.0.1      0x1         0x2         AA:BB:CC:DD:EE:01     *        wlp0s20f3
192.168.0.55     0x1         0x0         00:00:00:00:00:00     *        wlp0s20f3
172.22.0.2       0x1         0x2         fe:60:a4:2a:e0:f4     *        br-aea9f4b90ea5
";
        let entries = parse_proc_arp(sample);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].ip, "192.168.0.1");
        assert_eq!(entries[0].mac, "aa:bb:cc:dd:ee:01");
        assert_eq!(entries[0].interface, "wlp0s20f3");
        assert_eq!(entries[1].ip, "172.22.0.2");
    }
}
