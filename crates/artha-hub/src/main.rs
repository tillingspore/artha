mod bans;
mod cloudflare;
mod enrichment;
mod lan_map;
mod notifier;
mod reputation;
mod server;
mod state;
mod storage;

use anyhow::Context;
use anyhow::Result;
use artha_common::config::ArthaConfig;
use artha_common::ThreatIntelDb;
use clap::Parser;
use cloudflare::{parse_proxy, CloudflarePolicy};
use server::build_router;
use state::AppState;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use storage::Storage;
use tokio::net::TcpListener;
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;

#[derive(Parser, Debug)]
#[command(
    name = "artha-hub",
    about = "Hub central e Dashboard Web do projeto Artha"
)]
struct Cli {
    #[arg(long, env = "ARTHA_CONFIG")]
    config: Option<PathBuf>,

    /// Endereço IP:porta para escuta HTTP/WebSocket
    #[arg(long, env = "ARTHA_HUB_BIND")]
    bind: Option<SocketAddr>,

    /// Token opcional exigido de agentes em /ws/agent
    #[arg(long, env = "ARTHA_TOKEN")]
    token: Option<String>,

    /// Caminho do banco SQLite
    #[arg(long, env = "ARTHA_DB")]
    db: Option<String>,

    /// Diretório do Dashboard Web compilado (web/dist)
    #[arg(long, env = "ARTHA_STATIC_DIR")]
    static_dir: Option<String>,

    /// Desativa resolução local assíncrona de reverse-DNS (PTR)
    #[arg(long, default_value_t = false)]
    no_rdns: bool,
    #[arg(long, env = "ARTHA_RDNS", num_args = 0..=1, default_missing_value = "true")]
    rdns: Option<bool>,
    #[arg(long, env = "ARTHA_THREAT_INTEL")]
    threat_intel: Option<String>,
    #[arg(long, default_value_t = false)]
    no_notify: bool,
    #[arg(long, env = "ARTHA_NOTIFY", num_args = 0..=1, default_missing_value = "true")]
    notify: Option<bool>,
    #[arg(long, env = "ARTHA_CLOUDFLARE_ONLY", num_args = 0..=1, default_missing_value = "true")]
    cloudflare_only: Option<bool>,
    #[arg(long, env = "ARTHA_CLOUDFLARE_BYPASS_LOCALHOST", num_args = 0..=1, default_missing_value = "true")]
    cloudflare_bypass_localhost: Option<bool>,
    #[arg(
        long = "trusted-proxy",
        env = "ARTHA_TRUSTED_PROXIES",
        value_delimiter = ','
    )]
    trusted_proxies: Option<Vec<String>>,
    #[arg(long, env = "ARTHA_CLOUDFLARE_ACCESS_EMAIL_DOMAIN")]
    cloudflare_access_email_domain: Option<String>,
    #[arg(long, hide = true)]
    print_bind: bool,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();
    let file = ArthaConfig::load(cli.config.as_deref())?.hub;
    let bind = match cli.bind {
        Some(bind) => bind,
        None => file
            .bind
            .as_deref()
            .unwrap_or("127.0.0.1:8787")
            .parse()
            .context("Endereço hub.bind inválido")?,
    };
    if cli.print_bind {
        println!("{bind}");
        return Ok(());
    }
    let token = cli.token.or(file.token);
    let mut cloudflare = CloudflarePolicy {
        enabled: cli
            .cloudflare_only
            .or(file.cloudflare_only)
            .unwrap_or(false),
        bypass_localhost: cli
            .cloudflare_bypass_localhost
            .or(file.cloudflare_bypass_localhost)
            .unwrap_or(false),
        access_email_domain: cli
            .cloudflare_access_email_domain
            .or(file.cloudflare_access_email_domain),
        ..Default::default()
    };
    if let Some(proxies) = cli.trusted_proxies.or(file.trusted_proxies) {
        cloudflare.trusted_proxies = proxies
            .iter()
            .map(|p| parse_proxy(p))
            .collect::<Result<_>>()?;
    }

    if !bind.ip().is_loopback() && token.is_none() {
        warn!(
            "AVISO DE SEGURANÇA: Artha Hub escutando em endereço não-loopback ({}) sem --token! Defina ARTHA_TOKEN para autenticar agentes.",
            bind
        );
    }

    let db = cli
        .db
        .or(file.db)
        .or_else(|| std::env::var("ARTHA_DEFAULT_DB").ok())
        .unwrap_or_else(|| "./artha.db".into());
    let static_dir = cli
        .static_dir
        .or(file.static_dir)
        .or_else(|| std::env::var("ARTHA_DEFAULT_STATIC_DIR").ok())
        .unwrap_or_else(|| "./web/dist".into());
    let storage = Storage::open(&db)?;
    let intel = match cli.threat_intel.or(file.threat_intel) {
        Some(path) => {
            let db = ThreatIntelDb::from_file(path)?;
            info!("Threat intelligence: {} indicadores carregados", db.len());
            Arc::new(db)
        }
        None => Arc::new(ThreatIntelDb::empty()),
    };
    let state = AppState::new_with_cloudflare(
        storage,
        token,
        static_dir,
        !cli.no_rdns && cli.rdns.or(file.rdns).unwrap_or(true),
        intel,
        !cli.no_notify && cli.notify.or(file.notify).unwrap_or(true),
        cloudflare,
    );
    let app = build_router(Arc::clone(&state));

    let listener = TcpListener::bind(bind).await?;
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(1));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tick.tick().await;
            state.expire_lan_observations();
        }
    });
    info!("Artha Hub ativo em http://{}", bind);
    info!("  Dashboard Web: http://{}/", bind);
    info!("  Endpoint Agentes: ws://{}/ws/agent", bind);
    info!("  Modo: PASSIVO (monitoramento e alertas em tempo real)");

    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await?;
    Ok(())
}
