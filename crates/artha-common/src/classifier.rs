use crate::models::{IpScope, PeerHint, ProcessCategory, Protocol};
use std::net::IpAddr;

pub fn classify_ip(ip: IpAddr) -> IpScope {
    match ip {
        IpAddr::V4(v4) => {
            if v4.is_unspecified() {
                return IpScope::Unspecified;
            }
            if v4.is_loopback() {
                return IpScope::Loopback;
            }
            if v4.is_multicast() || v4.is_broadcast() {
                return IpScope::Multicast;
            }
            let octets = v4.octets();
            // Tailscale / CGNAT: 100.64.0.0/10
            if octets[0] == 100 && (64..=127).contains(&octets[1]) {
                return IpScope::OverlayVpn;
            }
            if v4.is_private() || v4.is_link_local() {
                return IpScope::Lan;
            }
            IpScope::Public
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return classify_ip(IpAddr::V4(mapped));
            }
            if v6.is_unspecified() {
                return IpScope::Unspecified;
            }
            if v6.is_loopback() {
                return IpScope::Loopback;
            }
            if v6.is_multicast() {
                return IpScope::Multicast;
            }
            let segments = v6.segments();
            // Tailscale IPv6 ULA prefix: fd7a:115c:a1e0::/48
            if segments[0] == 0xfd7a && segments[1] == 0x115c && segments[2] == 0xa1e0 {
                return IpScope::OverlayVpn;
            }
            // Unique local fc00::/7 or link-local fe80::/10
            if (segments[0] & 0xfe00) == 0xfc00 || (segments[0] & 0xffc0) == 0xfe80 {
                return IpScope::Lan;
            }
            IpScope::Public
        }
    }
}

pub fn normalize_ip_str(raw: &str) -> String {
    match raw.parse::<IpAddr>() {
        Ok(IpAddr::V6(v6)) => match v6.to_ipv4_mapped() {
            Some(v4) => v4.to_string(),
            None => v6.to_string(),
        },
        Ok(ip) => ip.to_string(),
        Err(_) => raw.to_string(),
    }
}

pub fn is_virtual_docker_iface(iface: &str) -> bool {
    let lower = iface.to_ascii_lowercase();
    lower == "docker0"
        || lower.starts_with("docker")
        || lower.starts_with("br-")
        || lower.starts_with("veth")
        || lower.starts_with("virbr")
        || lower.starts_with("cni")
}

pub fn extract_game_display_name(comm: &str, cmdline: &str) -> String {
    let normalized = cmdline.replace('\\', "/");

    // First look for Steam game directory: steamapps/common/<Game Name>/...
    let lower = normalized.to_ascii_lowercase();
    if let Some(idx) = lower.find("steamapps/common/") {
        let rest = &normalized[idx + "steamapps/common/".len()..];
        if let Some(game_folder) = rest.split('/').next() {
            let trimmed = game_folder.trim();
            if !trimmed.is_empty() && !trimmed.to_ascii_lowercase().starts_with("proton") {
                return trimmed.to_string();
            }
        }
    }

    // Next look for a .exe executable name inside Wine/Proton command line
    for token in normalized.split(|c: char| c.is_whitespace() || c == '\0') {
        let cleaned = token.trim_matches(|c| c == '"' || c == '\'');
        let tok_lower = cleaned.to_ascii_lowercase();
        if tok_lower.ends_with(".exe") {
            let file = cleaned.rsplit('/').next().unwrap_or(cleaned);
            let file_lower = file.to_ascii_lowercase();
            // Skip Windows/Wine helper executables when possible
            if matches!(
                file_lower.as_str(),
                "wine64-preloader"
                    | "wineserver.exe"
                    | "explorer.exe"
                    | "services.exe"
                    | "plugplay.exe"
                    | "svchost.exe"
                    | "winedevice.exe"
                    | "rpcss.exe"
                    | "tabtip.exe"
                    | "conhost.exe"
                    | "cmd.exe"
                    | "steam.exe"
                    | "unitycrashhandler64.exe"
                    | "crashreportclient.exe"
            ) {
                continue;
            }
            if !file.is_empty() {
                return file.to_string();
            }
        }
    }

    // Fall back to comm if present
    let comm_trimmed = comm.trim();
    if !comm_trimmed.is_empty() {
        comm_trimmed.to_string()
    } else {
        "desconhecido".to_string()
    }
}

pub fn classify_process(
    process_name: Option<&str>,
    display_name: Option<&str>,
    cmdline: Option<&str>,
) -> ProcessCategory {
    let p = process_name.unwrap_or("").to_ascii_lowercase();
    let d = display_name.unwrap_or("").to_ascii_lowercase();
    let c = cmdline.unwrap_or("").to_ascii_lowercase();

    let combined = format!("{p} {d} {c}");

    // Games & launchers
    if combined.contains("steamapps/common/")
        || combined.contains("proton")
        || combined.contains("lutris")
        || combined.contains("heroic")
        || d.ends_with(".exe")
        || matches!(
            p.as_str(),
            "steam"
                | "steamwebhelper"
                | "wineserver"
                | "wine-preloader"
                | "wine64-preloader"
                | "cs2"
                | "dota2"
                | "tf_linux64"
                | "hl2_linux"
                | "minecraft"
                | "robloxplayerbeta"
                | "gamescope"
                | "mangohud"
        )
        || combined.contains("minecraft")
        || combined.contains("unrealengine")
        || combined.contains("unityplayer")
        || combined.contains("godot")
        || combined.contains("retroarch")
    {
        return ProcessCategory::Game;
    }

    // Browsers
    if [
        "firefox",
        "chromium",
        "chrome",
        "brave",
        "vivaldi",
        "zen-bin",
        "librewolf",
        "edge",
        "opera",
        "electron",
        "webkit",
    ]
    .iter()
    .any(|k| p.contains(k) || d.contains(k))
    {
        return ProcessCategory::Browser;
    }

    // Containers & virtualization
    if [
        "dockerd",
        "containerd",
        "docker-proxy",
        "podman",
        "buildkitd",
        "qemu",
        "libvirt",
    ]
    .iter()
    .any(|k| p.contains(k))
    {
        return ProcessCategory::Container;
    }

    // Dev tools & IDEs
    if [
        "code", "cursor", "orca", "node", "python", "cargo", "rustc", "git", "nvim", "vim", "agy",
        "claude", "codex", "java", "go",
    ]
    .iter()
    .any(|k| p == *k || p.starts_with(k))
    {
        return ProcessCategory::DevTool;
    }

    // System services
    if [
        "systemd",
        "sshd",
        "networkmanager",
        "wpa_supplicant",
        "avahi",
        "dbus",
        "cups",
        "ntpd",
        "chronyd",
        "dhcp",
        "resolved",
        "tailscaled",
        "wireguard",
        "pipewire",
        "polkit",
        "udisks",
    ]
    .iter()
    .any(|k| p.contains(k))
    {
        return ProcessCategory::System;
    }

    // Network apps / chat / voice
    if [
        "discord",
        "telegram",
        "slack",
        "teams",
        "zoom",
        "spotify",
        "qbittorrent",
        "transmission",
        "deluge",
        "obs",
        "curl",
        "wget",
        "ssh",
        "scp",
        "rsync",
        "syncthing",
    ]
    .iter()
    .any(|k| p.contains(k))
    {
        return ProcessCategory::NetworkApp;
    }

    ProcessCategory::Other
}

pub fn is_cloud_or_relay_rdns(rdns: &str) -> bool {
    let lower = rdns.to_ascii_lowercase();
    const CLOUD_MARKERS: &[&str] = &[
        "amazonaws.com",
        "compute.amazonaws",
        "googleusercontent.com",
        "1e100.net",
        "google.com",
        "cloudflare",
        "fastly",
        "akamai",
        "akamaitechnologies",
        "azure",
        "microsoft.com",
        "cloudfront.net",
        "valve",
        "steam",
        "valvesoftware",
        "riotgames",
        "epicgames",
        "ea.com",
        "ubisoft",
        "blizzard",
        "digitalocean",
        "ovh",
        "hetzner",
        "linode",
        "vultr",
        "oraclecloud",
        "fly.io",
        "render.com",
        "vercel",
        "netlify",
        "heroku",
        "discord",
        "github",
        "apple.com",
        "icloud.com",
        "fbcdn",
        "meta.com",
        "tiktok",
        "cdn",
        "relay",
        "edge",
        "hosting",
        "vps",
        "datacenter",
        "colocation",
        "static",
    ];
    CLOUD_MARKERS.iter().any(|m| lower.contains(m))
}

pub fn is_residential_rdns(rdns: &str) -> bool {
    let lower = rdns.to_ascii_lowercase();
    const ISP_MARKERS: &[&str] = &[
        "virtua.com.br",
        "velox",
        "claro",
        "vivo",
        "timbrasil",
        "oi.net.br",
        "netvirtua",
        "brisanet",
        "algar",
        "copel",
        "comcast",
        "verizon",
        "att.net",
        "spectrum",
        "charter",
        "cox.net",
        "cable",
        "broadband",
        "dsl",
        "ftth",
        "fiber",
        "fibra",
        "dynamic",
        "dyn.",
        "dhcp",
        "pool.",
        "res.",
        "customer",
        "client",
        "home",
        "user.",
        "cpe.",
        "ppp",
        "dial",
    ];
    ISP_MARKERS.iter().any(|m| lower.contains(m))
}

pub fn classify_peer_hint(
    scope: IpScope,
    rdns: Option<&str>,
    protocol: Protocol,
    remote_port: u16,
    category: ProcessCategory,
) -> PeerHint {
    match scope {
        IpScope::Loopback | IpScope::Unspecified => return PeerHint::Localhost,
        IpScope::Lan | IpScope::Multicast => return PeerHint::LocalNetwork,
        IpScope::OverlayVpn => return PeerHint::OverlayPeer,
        IpScope::Public => {}
    }

    if let Some(host) = rdns {
        if is_cloud_or_relay_rdns(host) {
            return PeerHint::CloudOrRelay;
        }
        if is_residential_rdns(host) {
            return PeerHint::DirectPeerCandidate;
        }
    }

    // Standard web/DNS/NTP ports are typically servers or relays, not direct peers.
    if matches!(remote_port, 53 | 80 | 123 | 443 | 853 | 8080 | 8443) {
        return PeerHint::CloudOrRelay;
    }

    // High ephemeral UDP ports on games outside known cloud rDNS are strong direct P2P peer candidates.
    if protocol == Protocol::Udp && category == ProcessCategory::Game && remote_port >= 1024 {
        return PeerHint::DirectPeerCandidate;
    }

    if category == ProcessCategory::Game && remote_port > 1024 && remote_port != 27015 {
        return PeerHint::DirectPeerCandidate;
    }

    PeerHint::Unknown
}

pub fn is_sensitive_inbound_port(port: u16) -> Option<&'static str> {
    match port {
        22 => Some("SSH"),
        23 => Some("Telnet"),
        445 => Some("SMB"),
        2375 | 2376 => Some("Docker API"),
        3306 => Some("MySQL"),
        3389 => Some("RDP"),
        5432 => Some("PostgreSQL"),
        5900..=5905 => Some("VNC"),
        6379 => Some("Redis"),
        27017 => Some("MongoDB"),
        _ => None,
    }
}

pub fn is_suspicious_outbound_port(port: u16) -> Option<&'static str> {
    match port {
        4444 => Some("Porta comum de reverse shell (Metasploit)"),
        1337 => Some("Porta frequentemente usada por backdoors/C2"),
        31337 => Some("Porta histórica de trojan/backdoor"),
        6667 => Some("IRC (possível botnet C2 ou chat não criptografado)"),
        9001 | 9050 => Some("Rede Tor"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_classify_ip_scopes() {
        assert_eq!(classify_ip("127.0.0.1".parse().unwrap()), IpScope::Loopback);
        assert_eq!(classify_ip("::1".parse().unwrap()), IpScope::Loopback);
        assert_eq!(
            classify_ip("0.0.0.0".parse().unwrap()),
            IpScope::Unspecified
        );
        assert_eq!(classify_ip("192.168.1.10".parse().unwrap()), IpScope::Lan);
        assert_eq!(classify_ip("10.0.0.5".parse().unwrap()), IpScope::Lan);
        assert_eq!(classify_ip("172.18.0.1".parse().unwrap()), IpScope::Lan);
        assert_eq!(
            classify_ip("100.64.0.10".parse().unwrap()),
            IpScope::OverlayVpn
        );
        assert_eq!(
            classify_ip("fd7a:115c:a1e0::10".parse().unwrap()),
            IpScope::OverlayVpn
        );
        assert_eq!(
            classify_ip("224.0.0.251".parse().unwrap()),
            IpScope::Multicast
        );
        assert_eq!(
            classify_ip("35.190.38.250".parse().unwrap()),
            IpScope::Public
        );
        assert_eq!(
            classify_ip("::ffff:8.8.8.8".parse().unwrap()),
            IpScope::Public
        );
        assert_eq!(normalize_ip_str("::ffff:192.168.0.1"), "192.168.0.1");
    }

    #[test]
    fn test_extract_game_display_name_wine_and_steam() {
        let steam_cmd = "Z:\\home\\alice\\.local\\share\\Steam\\steamapps\\common\\Elden Ring\\Game\\eldenring.exe -eac";
        assert_eq!(
            extract_game_display_name("wine64-preloader", steam_cmd),
            "Elden Ring"
        );

        let wine_cmd = "C:\\Games\\HollowKnight\\hollow_knight.exe --fullscreen";
        assert_eq!(
            extract_game_display_name("MainThread", wine_cmd),
            "hollow_knight.exe"
        );

        assert_eq!(
            extract_game_display_name("cs2", "/opt/cs2/cs2 -steam"),
            "cs2"
        );
    }

    #[test]
    fn test_classify_process_and_peer_hint() {
        let cat = classify_process(
            Some("wine64-preloader"),
            Some("Elden Ring"),
            Some("/steamapps/common/Elden Ring/Game/eldenring.exe"),
        );
        assert_eq!(cat, ProcessCategory::Game);

        assert_eq!(
            classify_peer_hint(IpScope::Public, None, Protocol::Udp, 3659, cat),
            PeerHint::DirectPeerCandidate
        );
        assert_eq!(
            classify_peer_hint(
                IpScope::Public,
                Some("ec2-54-232-1-2.sa-east-1.compute.amazonaws.com"),
                Protocol::Udp,
                3659,
                cat
            ),
            PeerHint::CloudOrRelay
        );
        assert_eq!(
            classify_peer_hint(
                IpScope::Public,
                Some("187-10-20-30.dsl.telesp.net.br"),
                Protocol::Tcp,
                50000,
                ProcessCategory::Other
            ),
            PeerHint::DirectPeerCandidate
        );
        assert_eq!(
            classify_peer_hint(
                IpScope::Public,
                None,
                Protocol::Tcp,
                443,
                ProcessCategory::Game
            ),
            PeerHint::CloudOrRelay
        );
        assert_eq!(
            classify_peer_hint(
                IpScope::OverlayVpn,
                None,
                Protocol::Udp,
                41641,
                ProcessCategory::System
            ),
            PeerHint::OverlayPeer
        );
    }

    #[test]
    fn test_docker_iface_filter() {
        assert!(is_virtual_docker_iface("br-aea9f4b90ea5"));
        assert!(is_virtual_docker_iface("docker0"));
        assert!(is_virtual_docker_iface("veth124f5ee"));
        assert!(!is_virtual_docker_iface("wlp0s20f3"));
        assert!(!is_virtual_docker_iface("enp8s0"));
    }
}
