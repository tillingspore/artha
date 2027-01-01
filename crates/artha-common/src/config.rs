use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::io::ErrorKind;
use std::path::Path;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeExposure {
    #[default]
    Auto,
    Public,
    Private,
    Overlay,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnforcementMode {
    #[default]
    Passive,
    Manual,
    Auto,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct HubConfig {
    pub bind: Option<String>,
    pub db: Option<String>,
    pub static_dir: Option<String>,
    pub token: Option<String>,
    pub threat_intel: Option<String>,
    pub rdns: Option<bool>,
    pub notify: Option<bool>,
    pub cloudflare_only: Option<bool>,
    pub cloudflare_bypass_localhost: Option<bool>,
    pub trusted_proxies: Option<Vec<String>>,
    pub cloudflare_access_email_domain: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct AgentFileConfig {
    pub hub_url: Option<String>,
    pub token: Option<String>,
    pub device_name: Option<String>,
    pub device_id: Option<String>,
    pub poll_ms: Option<u64>,
    pub pcap: Option<bool>,
    pub auth: Option<bool>,
    pub exposure: Option<NodeExposure>,
    pub enforcement: Option<EnforcementMode>,
    #[serde(default)]
    pub allowlist: Option<Vec<String>>,
    pub tags: Option<Vec<String>>,
}

#[derive(Debug, Default, Deserialize)]
pub struct ArthaConfig {
    #[serde(default)]
    pub hub: HubConfig,
    #[serde(default)]
    pub agent: AgentFileConfig,
}

impl ArthaConfig {
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let contents = std::fs::read_to_string(path)
            .with_context(|| format!("Falha ao ler {}", path.display()))?;
        Self::from_toml_str(&contents)
            .with_context(|| format!("Configuração inválida em {}", path.display()))
    }

    pub fn from_toml_str(s: &str) -> Result<Self> {
        Ok(toml::from_str(s)?)
    }

    pub fn load(path: Option<&Path>) -> Result<Self> {
        if let Some(path) = path {
            return Self::from_file(path);
        }
        match Self::from_file("artha.toml") {
            Err(err)
                if err
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|io| io.kind() == ErrorKind::NotFound) =>
            {
                Ok(Self::default())
            }
            result => result,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn absent_sections_and_fields_use_defaults() {
        let cfg = ArthaConfig::from_toml_str("[hub]\nnotify = false").unwrap();
        assert_eq!(cfg.hub.notify, Some(false));
        assert!(cfg.hub.bind.is_none());
        assert!(cfg.agent.exposure.is_none());
        assert_eq!(NodeExposure::default(), NodeExposure::Auto);
        assert_eq!(EnforcementMode::default(), EnforcementMode::Passive);
    }

    #[test]
    fn parses_allowlist_and_enforcement_modes() {
        let manual = ArthaConfig::from_toml_str(
            "[agent]\nenforcement = \"manual\"\nallowlist = [\"203.0.113.10\", \"10.20.0.0/16\"]",
        )
        .unwrap();
        assert_eq!(manual.agent.enforcement, Some(EnforcementMode::Manual));
        assert_eq!(
            manual.agent.allowlist,
            Some(vec!["203.0.113.10".into(), "10.20.0.0/16".into()])
        );

        let auto = ArthaConfig::from_toml_str("[agent]\nenforcement = \"auto\"").unwrap();
        assert_eq!(auto.agent.enforcement, Some(EnforcementMode::Auto));
    }

    #[test]
    fn example_parses_from_file() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../config/artha.example.toml");
        let cfg = ArthaConfig::from_file(path).unwrap();
        assert_eq!(cfg.hub.cloudflare_only, Some(true));
        assert_eq!(cfg.agent.exposure, Some(NodeExposure::Public));
        assert_eq!(cfg.agent.enforcement, Some(EnforcementMode::Passive));
        assert!(ArthaConfig::from_toml_str("[agent]\nexposure = 'invalid'").is_err());
    }
}
