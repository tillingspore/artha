mod arp_watch;
mod auth_watch;
mod firewall;
mod packet_sniffer;
mod proc_net;
mod transport;

use anyhow::Result;
use artha_common::config::{ArthaConfig, EnforcementMode, NodeExposure};
use clap::{ArgAction, Parser};
use std::path::PathBuf;
use tracing_subscriber::EnvFilter;
use transport::{default_hostname, load_or_create_device_id, run_agent, AgentConfig};

#[derive(Parser, Debug)]
#[command(
    name = "artha-agent",
    about = "Agente de monitoramento em tempo real do Artha"
)]
struct Cli {
    /// Caminho do arquivo TOML
    #[arg(long, env = "ARTHA_CONFIG")]
    config: Option<PathBuf>,

    /// URL WebSocket do Artha Hub
    #[arg(long, env = "ARTHA_HUB_URL")]
    hub_url: Option<String>,

    /// Token opcional de autenticação para o Hub
    #[arg(long, env = "ARTHA_TOKEN")]
    token: Option<String>,

    /// Nome amigável deste dispositivo
    #[arg(long, env = "ARTHA_DEVICE_NAME")]
    device_name: Option<String>,

    /// ID persistente deste dispositivo
    #[arg(long, env = "ARTHA_DEVICE_ID")]
    device_id: Option<String>,

    /// Intervalo de coleta em milissegundos
    #[arg(long, env = "ARTHA_POLL_MS")]
    poll_ms: Option<u64>,

    /// Desativa captura profunda AF_PACKET
    #[arg(long, action = ArgAction::SetTrue)]
    no_pcap: bool,
    #[arg(long, env = "ARTHA_PCAP", num_args = 0..=1, default_missing_value = "true")]
    pcap: Option<bool>,

    /// Desativa monitoramento de logs de autenticação via journalctl
    #[arg(long, action = ArgAction::SetTrue)]
    no_auth: bool,
    #[arg(long, env = "ARTHA_AUTH", num_args = 0..=1, default_missing_value = "true")]
    auth: Option<bool>,

    #[arg(long, env = "ARTHA_EXPOSURE", value_parser = ["auto", "public", "private", "overlay"])]
    exposure: Option<String>,
    #[arg(long, env = "ARTHA_ENFORCEMENT", value_parser = ["passive", "manual", "auto"])]
    enforcement: Option<String>,
    #[arg(long, env = "ARTHA_ALLOWLIST", value_delimiter = ',')]
    allowlist: Option<Vec<String>>,
    #[arg(long = "tag", env = "ARTHA_TAGS", value_delimiter = ',')]
    tags: Option<Vec<String>>,

    /// Remove a tabela nftables inet artha e encerra sem iniciar o agente
    #[arg(long, action = ArgAction::SetTrue)]
    flush_firewall: bool,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();
    if cli.flush_firewall {
        firewall::flush_artha_table(&firewall::SystemNftRunner)?;
        tracing::info!("Tabela nftables inet artha removida");
        return Ok(());
    }
    let file = ArthaConfig::load(cli.config.as_deref())?.agent;
    let exposure = match cli.exposure.as_deref() {
        Some("public") => NodeExposure::Public,
        Some("private") => NodeExposure::Private,
        Some("overlay") => NodeExposure::Overlay,
        Some(_) => NodeExposure::Auto,
        None => file.exposure.unwrap_or_default(),
    };
    let enforcement = match cli.enforcement.as_deref() {
        Some("manual") => EnforcementMode::Manual,
        Some("auto") => EnforcementMode::Auto,
        Some("passive") => EnforcementMode::Passive,
        Some(_) => EnforcementMode::Passive,
        None => file.enforcement.unwrap_or_default(),
    };
    let cfg = AgentConfig {
        hub_url: cli
            .hub_url
            .or(file.hub_url)
            .or_else(|| std::env::var("ARTHA_DEFAULT_HUB_URL").ok())
            .unwrap_or_else(|| "ws://127.0.0.1:8787/ws/agent".into()),
        token: cli.token.or(file.token),
        device_name: cli
            .device_name
            .or(file.device_name)
            .unwrap_or_else(default_hostname),
        device_id: load_or_create_device_id(cli.device_id.or(file.device_id)),
        poll_ms: cli.poll_ms.or(file.poll_ms).unwrap_or(500),
        enable_pcap: !cli.no_pcap && cli.pcap.or(file.pcap).unwrap_or(true),
        enable_auth: !cli.no_auth && cli.auth.or(file.auth).unwrap_or(true),
        exposure,
        enforcement,
        allowlist: cli.allowlist.or(file.allowlist).unwrap_or_default(),
        tags: cli.tags.or(file.tags).unwrap_or_default(),
    };

    run_agent(cfg).await
}
