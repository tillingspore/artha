use serde::Deserialize;
use std::{fs, net::IpAddr, path::Path};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThreatMatch {
    pub indicator: String,
    pub source: String,
    pub reason: String,
}

#[derive(Debug, Clone)]
struct Entry {
    indicator: String,
    source: String,
    reason: String,
    network: Option<(IpAddr, u8)>,
}

#[derive(Debug, Clone, Default)]
pub struct ThreatIntelDb {
    entries: Vec<Entry>,
}

#[derive(Deserialize)]
struct JsonEntry {
    indicator: String,
    source: Option<String>,
    reason: Option<String>,
}

impl ThreatIntelDb {
    pub fn empty() -> Self {
        Self::default()
    }
    pub fn from_file(path: impl AsRef<Path>) -> std::io::Result<Self> {
        let path = path.as_ref();
        let content = fs::read_to_string(path)?;
        if path
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("json"))
            || content.trim_start().starts_with('[')
        {
            Self::from_json(&content)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
        } else {
            Ok(Self::from_text(&content, "local"))
        }
    }
    pub fn from_text(content: &str, default_source: &str) -> Self {
        let mut db = Self::empty();
        for line in content
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
        {
            let (value, source, reason) = if let Some((a, b)) = line.split_once(',') {
                let (c, d) = b.split_once(',').unwrap_or((b, ""));
                (
                    a.trim(),
                    if c.trim().is_empty() {
                        default_source
                    } else {
                        c.trim()
                    },
                    d.trim(),
                )
            } else if let Some((a, b)) = line.split_once('#') {
                (a.trim(), default_source, b.trim())
            } else {
                (line, default_source, "")
            };
            db.push(value, source, reason);
        }
        db
    }
    pub fn from_json(content: &str) -> Result<Self, String> {
        let values: Vec<JsonEntry> = serde_json::from_str(content).map_err(|e| e.to_string())?;
        let mut db = Self::empty();
        for e in values {
            db.push(
                &e.indicator,
                e.source.as_deref().unwrap_or("local"),
                e.reason.as_deref().unwrap_or(""),
            );
        }
        Ok(db)
    }
    fn push(&mut self, indicator: &str, source: &str, reason: &str) {
        let indicator = indicator.trim().trim_end_matches('.').to_ascii_lowercase();
        if indicator.is_empty() {
            return;
        }
        let network = parse_network(&indicator);
        self.entries.push(Entry {
            indicator,
            source: source.to_string(),
            reason: reason.to_string(),
            network,
        });
    }
    pub fn len(&self) -> usize {
        self.entries.len()
    }
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
    pub fn match_ip(&self, ip: &IpAddr) -> Option<ThreatMatch> {
        self.entries
            .iter()
            .find(|e| e.network.is_some_and(|(n, p)| in_network(*ip, n, p)))
            .map(as_match)
    }
    pub fn match_domain(&self, domain: &str) -> Option<ThreatMatch> {
        let domain = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        self.entries
            .iter()
            .find(|e| {
                e.network.is_none()
                    && (domain == e.indicator || domain.ends_with(&format!(".{}", e.indicator)))
            })
            .map(as_match)
    }
}
fn as_match(e: &Entry) -> ThreatMatch {
    ThreatMatch {
        indicator: e.indicator.clone(),
        source: e.source.clone(),
        reason: e.reason.clone(),
    }
}
fn parse_network(s: &str) -> Option<(IpAddr, u8)> {
    let (ip, p) = s.split_once('/').map_or((s, None), |(a, b)| (a, Some(b)));
    let ip: IpAddr = ip.parse().ok()?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    let prefix = p.map_or(Some(max), |v| v.parse::<u8>().ok())?;
    (prefix <= max).then_some((ip, prefix))
}
fn in_network(ip: IpAddr, net: IpAddr, prefix: u8) -> bool {
    match (ip, net) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            prefix == 0 || u32::from(a) >> (32 - prefix) == u32::from(b) >> (32 - prefix)
        }
        (IpAddr::V6(a), IpAddr::V6(b)) => {
            prefix == 0 || u128::from(a) >> (128 - prefix) == u128::from(b) >> (128 - prefix)
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn matches_ip_cidr_and_domain() {
        let d = ThreatIntelDb::from_text(
            "203.0.113.7\n192.0.2.0/24\n2001:db8::/32\nExample.invalid",
            "test",
        );
        assert!(d.match_ip(&"203.0.113.7".parse().unwrap()).is_some());
        assert!(d.match_ip(&"192.0.2.9".parse().unwrap()).is_some());
        assert!(d.match_ip(&"2001:db8::1".parse().unwrap()).is_some());
        assert_eq!(
            d.match_domain("A.EXAMPLE.INVALID.").unwrap().indicator,
            "example.invalid"
        );
        assert_eq!(d.len(), 4);
    }
    #[test]
    fn parses_text_and_json() {
        let d =
            ThreatIntelDb::from_text("# hi\na.invalid # reason\nb.invalid,feed,why", "fallback");
        assert_eq!(d.match_domain("a.invalid").unwrap().reason, "reason");
        assert_eq!(d.match_domain("b.invalid").unwrap().source, "feed");
        let j =
            ThreatIntelDb::from_json("[{\"indicator\":\"x.invalid\",\"source\":\"s\"}]").unwrap();
        assert_eq!(j.len(), 1);
    }
    #[test]
    fn loads_from_temporary_txt_and_json_files() {
        let dir = std::env::temp_dir();
        let pid = std::process::id();
        let txt = dir.join(format!("artha-intel-{pid}.txt"));
        let json = dir.join(format!("artha-intel-{pid}.json"));
        std::fs::write(
            &txt,
            "# comment\n203.0.113.66,feed1,motivo1\nbad-file.invalid\n",
        )
        .unwrap();
        std::fs::write(
            &json,
            r#"[{"indicator":"json.invalid","source":"feed2","reason":"why"}]"#,
        )
        .unwrap();
        let from_txt = ThreatIntelDb::from_file(&txt).unwrap();
        assert_eq!(from_txt.len(), 2);
        assert_eq!(
            from_txt
                .match_ip(&"203.0.113.66".parse().unwrap())
                .unwrap()
                .source,
            "feed1"
        );
        assert_eq!(
            from_txt.match_domain("bad-file.invalid").unwrap().source,
            "local"
        );
        let from_json = ThreatIntelDb::from_file(&json).unwrap();
        assert_eq!(from_json.len(), 1);
        assert_eq!(
            from_json.match_domain("json.invalid").unwrap().reason,
            "why"
        );
        let _ = std::fs::remove_file(&txt);
        let _ = std::fs::remove_file(&json);
    }
    #[test]
    fn loads_example_config_with_three_indicators() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../config/threat-intel.example.txt");
        let db = ThreatIntelDb::from_file(&path).unwrap();
        assert_eq!(db.len(), 3);
        assert!(db.match_ip(&"203.0.113.66".parse().unwrap()).is_some());
        assert!(db.match_ip(&"198.51.100.42".parse().unwrap()).is_some());
        assert!(db.match_domain("malware-test.invalid").is_some());
    }
    #[test]
    fn malformed_json_is_rejected() {
        assert!(ThreatIntelDb::from_json("[{\"indicator\":").is_err());
        let path = std::env::temp_dir().join(format!("artha-bad-{}.json", std::process::id()));
        std::fs::write(&path, "[{").unwrap();
        assert!(ThreatIntelDb::from_file(&path).is_err());
        let _ = std::fs::remove_file(&path);
    }
}
