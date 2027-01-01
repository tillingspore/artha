use crate::bans::BanError;
use crate::reputation::normalize_source_ip;
use crate::state::{AppState, SetAllowlistError};
use artha_common::classifier::normalize_ip_str;
use artha_common::config::NodeExposure;
use artha_common::{
    AgentMessage, AlertSeverity, BanScope, HubMessage, IpReputationTier, IpScope, ProcessCategory,
};
use axum::extract::rejection::{JsonRejection, PathRejection};
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, Path, Query, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode, Uri};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use futures_util::{SinkExt, StreamExt};
use serde::Deserialize;
use serde_json::json;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use tower_http::cors::{AllowOrigin, CorsLayer};
use tower_http::services::{ServeDir, ServeFile};
use tracing::{info, warn};

#[derive(Deserialize)]
struct TokenQuery {
    token: Option<String>,
}

#[derive(Deserialize)]
struct ConnectionQuery {
    device_id: Option<String>,
    category: Option<String>,
    search: Option<String>,
    only_external: Option<bool>,
    token: Option<String>,
}

#[derive(Deserialize)]
struct AlertQuery {
    device_id: Option<String>,
    severity: Option<String>,
    unacked_only: Option<bool>,
    token: Option<String>,
}

#[derive(Deserialize)]
struct HistoryQuery {
    device_id: Option<String>,
    limit: Option<usize>,
    token: Option<String>,
}

fn check_auth(state: &AppState, headers: &HeaderMap, query_token: Option<&str>) -> bool {
    let bearer = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer ").map(str::trim));
    state.verify_token(bearer.or(query_token))
}

fn unauthorized_response() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        Json(json!({ "error": "token inválido ou ausente" })),
    )
        .into_response()
}

pub fn build_router(state: Arc<AppState>) -> Router {
    let api = Router::new()
        .route("/api/health", get(health_handler))
        .route("/api/devices", get(devices_handler))
        .route("/api/lan-map", get(lan_map_handler))
        .route("/api/connections", get(connections_handler))
        .route("/api/alerts", get(alerts_handler))
        .route("/api/alerts/{id}/ack", post(ack_alert_handler))
        .route("/api/stats", get(stats_handler))
        .route("/api/history/connections", get(history_handler))
        .route("/api/reputation", get(reputation_list_handler))
        .route("/api/reputation/{ip}", get(reputation_detail_handler))
        .route(
            "/api/reputation/{ip}/allowlist",
            post(reputation_allowlist_handler),
        )
        .route(
            "/api/bans",
            get(bans_list_handler).post(bans_create_handler),
        )
        .route("/api/bans/sync", get(bans_sync_handler))
        .route("/api/bans/{ip}", delete(bans_unban_handler))
        .route("/api/bans/{ip}/unban", post(bans_unban_handler))
        .route("/ws/agent", get(ws_agent_handler))
        .route("/ws/dashboard", get(ws_dashboard_handler));

    let static_path = PathBuf::from(&state.static_dir);
    let index_path = static_path.join("index.html");

    let app = if index_path.exists() {
        api.fallback_service(ServeDir::new(&static_path).fallback(ServeFile::new(index_path)))
    } else {
        api.fallback(get(missing_dashboard_handler))
    };

    let cors = CorsLayer::new()
        .allow_origin(AllowOrigin::list([
            HeaderValue::from_static("http://127.0.0.1:5173"),
            HeaderValue::from_static("http://localhost:5173"),
        ]))
        .allow_methods([Method::GET, Method::POST, Method::DELETE])
        .allow_headers([header::AUTHORIZATION, header::CONTENT_TYPE]);

    app.layer(cors)
        .layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            enforce_cloudflare,
        ))
        .with_state(state)
}

async fn enforce_cloudflare(
    State(state): State<Arc<AppState>>,
    request: Request,
    next: Next,
) -> Response {
    let peer: Option<&ConnectInfo<SocketAddr>> = request.extensions().get();
    let dashboard = request.uri().path() != "/ws/agent";
    match state
        .cloudflare
        .evaluate(peer.map(|p| p.0.ip()), request.headers(), dashboard)
    {
        Ok(_) => next.run(request).await,
        Err(reason) => (StatusCode::FORBIDDEN, Json(json!({ "error": reason }))).into_response(),
    }
}

async fn health_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<TokenQuery>,
) -> impl IntoResponse {
    let auth_required = state.auth_token.is_some();
    let authenticated = check_auth(&state, &headers, q.token.as_deref());
    let mut payload = json!({
        "status": "ok",
        "service": "artha-hub",
        "version": env!("CARGO_PKG_VERSION"),
        "auth_required": auth_required,
        "cloudflare_only": state.cloudflare.enabled,
        "threat_intel_indicators": state.threat_intel.len(),
    });
    if !auth_required || authenticated {
        payload["stats"] = json!(state.compute_stats());
    }
    Json(payload)
}

async fn devices_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<TokenQuery>,
) -> Response {
    if !check_auth(&state, &headers, q.token.as_deref()) {
        return unauthorized_response();
    }
    Json(state.list_devices()).into_response()
}

async fn lan_map_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<TokenQuery>,
) -> Response {
    if !check_auth(&state, &headers, q.token.as_deref()) {
        return unauthorized_response();
    }
    Json(state.lan_map()).into_response()
}

async fn connections_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<ConnectionQuery>,
) -> Response {
    if !check_auth(&state, &headers, q.token.as_deref()) {
        return unauthorized_response();
    }
    let mut list = state.list_connections(q.device_id.as_deref());

    if let Some(cat) = q.category.as_deref() {
        let lower = cat.to_ascii_lowercase();
        list.retain(|c| category_str(c.category) == lower);
    }

    if q.only_external.unwrap_or(false) {
        list.retain(|c| c.ip_scope == IpScope::Public);
    }

    if let Some(search) = q.search.as_deref() {
        let s = search.trim().to_ascii_lowercase();
        if !s.is_empty() {
            list.retain(|c| {
                c.remote_ip.to_ascii_lowercase().contains(&s)
                    || c.local_ip.to_ascii_lowercase().contains(&s)
                    || c.remote_port.to_string().contains(&s)
                    || c.local_port.to_string().contains(&s)
                    || c.process_name
                        .as_deref()
                        .unwrap_or("")
                        .to_ascii_lowercase()
                        .contains(&s)
                    || c.display_name
                        .as_deref()
                        .unwrap_or("")
                        .to_ascii_lowercase()
                        .contains(&s)
                    || c.remote_rdns
                        .as_deref()
                        .unwrap_or("")
                        .to_ascii_lowercase()
                        .contains(&s)
                    || c.remote_domain
                        .as_deref()
                        .unwrap_or("")
                        .to_ascii_lowercase()
                        .contains(&s)
                    || c.exe_path
                        .as_deref()
                        .unwrap_or("")
                        .to_ascii_lowercase()
                        .contains(&s)
            });
        }
    }

    Json(list).into_response()
}

async fn alerts_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<AlertQuery>,
) -> Response {
    if !check_auth(&state, &headers, q.token.as_deref()) {
        return unauthorized_response();
    }
    let mut list = state.list_alerts(q.device_id.as_deref());

    if let Some(sev) = q.severity.as_deref() {
        let lower = sev.to_ascii_lowercase();
        list.retain(|a| severity_str(a.severity) == lower);
    }
    if q.unacked_only.unwrap_or(false) {
        list.retain(|a| !a.acknowledged);
    }

    Json(list).into_response()
}

async fn ack_alert_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(q): Query<TokenQuery>,
) -> Response {
    if !check_auth(&state, &headers, q.token.as_deref()) {
        return unauthorized_response();
    }
    match state.acknowledge_alert(&id) {
        Some(alert) => (StatusCode::OK, Json(alert)).into_response(),
        None => (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "alerta não encontrado", "id": id })),
        )
            .into_response(),
    }
}

async fn stats_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<TokenQuery>,
) -> Response {
    if !check_auth(&state, &headers, q.token.as_deref()) {
        return unauthorized_response();
    }
    Json(state.compute_stats()).into_response()
}

async fn history_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<HistoryQuery>,
) -> Response {
    if !check_auth(&state, &headers, q.token.as_deref()) {
        return unauthorized_response();
    }
    let limit = q.limit.unwrap_or(200).min(1000);
    let entries = state
        .storage
        .load_connection_history(q.device_id.as_deref(), limit)
        .unwrap_or_default();
    Json(entries).into_response()
}

#[derive(Deserialize)]
struct ReputationQuery {
    tier: Option<String>,
    limit: Option<usize>,
}

#[derive(Deserialize)]
struct AllowlistBody {
    allowlisted: bool,
    notes: Option<String>,
}

fn bad_request(message: &str) -> Response {
    (StatusCode::BAD_REQUEST, Json(json!({ "error": message }))).into_response()
}

/// Token da query lido com `TokenQuery`, que ignora os demais parâmetros. Assim um
/// `limit` inválido não impede a autenticação por `?token=`.
fn token_from_uri(uri: &Uri) -> Option<String> {
    Query::<TokenQuery>::try_from_uri(uri)
        .ok()
        .and_then(|Query(q)| q.token)
}

// Em todas as rotas de reputação a autenticação vem primeiro. Extratores falíveis
// (`Path`, `Query`, `Json`) são recebidos como `Result` e tratados só depois de `check_auth`.

async fn reputation_list_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    uri: Uri,
) -> Response {
    if !check_auth(&state, &headers, token_from_uri(&uri).as_deref()) {
        return unauthorized_response();
    }
    let Ok(Query(q)) = Query::<ReputationQuery>::try_from_uri(&uri) else {
        return bad_request("parâmetros inválidos");
    };
    let tier = match q.tier.as_deref() {
        None => None,
        Some(raw) => match IpReputationTier::parse(raw) {
            Some(tier) => Some(tier),
            None => return bad_request("tier inválido"),
        },
    };
    let limit = q.limit.map(|l| l.min(1000));
    Json(state.reputation_list(tier, limit)).into_response()
}

async fn reputation_detail_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    uri: Uri,
    path: Result<Path<String>, PathRejection>,
) -> Response {
    if !check_auth(&state, &headers, token_from_uri(&uri).as_deref()) {
        return unauthorized_response();
    }
    let Ok(Path(ip)) = path else {
        return bad_request("IP inválido");
    };
    let normalized = normalize_ip_str(ip.trim());
    if normalized.parse::<IpAddr>().is_err() {
        return bad_request("IP inválido");
    }
    match state.reputation_detail(&normalized, 100) {
        Ok(Some((entry, events))) => {
            Json(json!({ "entry": entry, "events": events })).into_response()
        }
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "IP sem reputação registrada", "ip": normalized })),
        )
            .into_response(),
        Err(message) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": message })),
        )
            .into_response(),
    }
}

/// O corpo é o último argumento e chega como `Result`, para que a autenticação responda
/// antes de qualquer erro de JSON.
async fn reputation_allowlist_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    uri: Uri,
    path: Result<Path<String>, PathRejection>,
    body: Result<Json<AllowlistBody>, JsonRejection>,
) -> Response {
    if !check_auth(&state, &headers, token_from_uri(&uri).as_deref()) {
        return unauthorized_response();
    }
    let Ok(Path(ip)) = path else {
        return bad_request("IP inválido");
    };
    let Some(normalized) = normalize_source_ip(&ip) else {
        return bad_request("IP inválido ou não suportado");
    };
    let Json(body) = match body {
        Ok(body) => body,
        Err(rejection) => return bad_request(&rejection.body_text()),
    };
    match state.set_ip_allowlist(&normalized, body.allowlisted, body.notes) {
        Ok(entry) => (StatusCode::OK, Json(entry)).into_response(),
        Err(error) => match error {
            SetAllowlistError::Invalid(message) => {
                (StatusCode::BAD_REQUEST, Json(json!({ "error": message }))).into_response()
            }
            SetAllowlistError::CapacityFull(message) => {
                (StatusCode::CONFLICT, Json(json!({ "error": message }))).into_response()
            }
            SetAllowlistError::Storage(message) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": message })),
            )
                .into_response(),
        },
    }
}

#[derive(Deserialize)]
struct BanListQuery {
    active_only: Option<bool>,
    scope: Option<String>,
    limit: Option<usize>,
}

#[derive(Deserialize)]
struct BanSyncQuery {
    since_version: Option<u64>,
    exposure: Option<String>,
    subnets: Option<String>,
}

#[derive(Deserialize)]
struct BanCreateBody {
    ip: String,
    scope: BanScope,
    duration_secs: Option<u64>,
    #[serde(default)]
    reason: String,
}

fn ban_error_response(error: BanError) -> Response {
    if let BanError::Storage(message) = &error {
        warn!("Erro interno de armazenamento em /api/bans: {message}");
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": "erro interno de armazenamento" })),
        )
            .into_response();
    }
    let status = match &error {
        BanError::InvalidInput(_) => StatusCode::BAD_REQUEST,
        BanError::Allowlisted(_) | BanError::CapacityFull(_) => StatusCode::CONFLICT,
        BanError::NotFound(_) => StatusCode::NOT_FOUND,
        BanError::Storage(_) => StatusCode::INTERNAL_SERVER_ERROR,
    };
    (status, Json(json!({ "error": error.message() }))).into_response()
}

fn parse_exposure(raw: &str) -> Option<NodeExposure> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "auto" => Some(NodeExposure::Auto),
        "public" => Some(NodeExposure::Public),
        "private" => Some(NodeExposure::Private),
        "overlay" => Some(NodeExposure::Overlay),
        _ => None,
    }
}

async fn bans_list_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    uri: Uri,
) -> Response {
    if !check_auth(&state, &headers, token_from_uri(&uri).as_deref()) {
        return unauthorized_response();
    }
    let Ok(Query(q)) = Query::<BanListQuery>::try_from_uri(&uri) else {
        return bad_request("parâmetros inválidos");
    };
    let scope = match q.scope.as_deref() {
        None => None,
        Some(raw) => match BanScope::parse(raw) {
            Ok(scope) => Some(scope),
            Err(message) => return bad_request(&message),
        },
    };
    let limit = q.limit.map(|limit| limit.min(5_000));
    Json(state.list_bans(q.active_only.unwrap_or(false), scope.as_ref(), limit)).into_response()
}

async fn bans_create_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    uri: Uri,
    body: Result<Json<BanCreateBody>, JsonRejection>,
) -> Response {
    if !check_auth(&state, &headers, token_from_uri(&uri).as_deref()) {
        return unauthorized_response();
    }
    let Json(body) = match body {
        Ok(body) => body,
        Err(rejection) => return bad_request(&rejection.body_text()),
    };
    match state.create_manual_ban(&body.ip, body.scope, body.duration_secs, &body.reason) {
        Ok(ban) => (StatusCode::OK, Json(ban)).into_response(),
        Err(error) => ban_error_response(error),
    }
}

async fn bans_unban_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    uri: Uri,
    path: Result<Path<String>, PathRejection>,
) -> Response {
    if !check_auth(&state, &headers, token_from_uri(&uri).as_deref()) {
        return unauthorized_response();
    }
    let Ok(Path(ip)) = path else {
        return bad_request("IP inválido");
    };
    match state.unban_ip(&ip) {
        Ok(ban) => (StatusCode::OK, Json(ban)).into_response(),
        Err(error) => ban_error_response(error),
    }
}

async fn bans_sync_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    uri: Uri,
) -> Response {
    if !check_auth(&state, &headers, token_from_uri(&uri).as_deref()) {
        return unauthorized_response();
    }
    let Ok(Query(q)) = Query::<BanSyncQuery>::try_from_uri(&uri) else {
        return bad_request("parâmetros inválidos");
    };
    let exposure = match q.exposure.as_deref() {
        None => NodeExposure::Auto,
        Some(raw) => match parse_exposure(raw) {
            Some(exposure) => exposure,
            None => return bad_request("exposure inválido"),
        },
    };
    let subnets: Vec<String> = q
        .subnets
        .as_deref()
        .map(|raw| {
            raw.split(',')
                .map(|item| item.trim().to_string())
                .filter(|item| !item.is_empty())
                .collect()
        })
        .unwrap_or_default();
    let delta = state.ban_sync_query(q.since_version.unwrap_or(0), exposure, &subnets);
    Json(delta).into_response()
}

async fn ws_agent_handler(
    ws: WebSocketUpgrade,
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<TokenQuery>,
) -> Response {
    if !check_auth(&state, &headers, q.token.as_deref()) {
        warn!("Tentativa de conexão de agente rejeitada: token inválido ou ausente");
        return (StatusCode::UNAUTHORIZED, "token inválido").into_response();
    }

    ws.on_upgrade(move |socket| handle_agent_socket(socket, state))
}

struct AgentRegistration {
    device_id: String,
    session_id: u64,
    exposure: NodeExposure,
    subnets: Vec<String>,
    last_ban_version: u64,
}

async fn send_hub_message(
    sender: &mut futures_util::stream::SplitSink<WebSocket, Message>,
    message: &HubMessage,
) -> bool {
    match serde_json::to_string(message) {
        Ok(payload) => sender.send(Message::Text(payload.into())).await.is_ok(),
        Err(error) => {
            warn!("Falha ao serializar mensagem do hub: {error}");
            true
        }
    }
}

async fn handle_agent_socket(socket: WebSocket, state: Arc<AppState>) {
    let (mut sender, mut receiver) = socket.split();
    let mut ban_rx = state.ban_tx.subscribe();
    let mut registered: Option<AgentRegistration> = None;

    loop {
        tokio::select! {
            ban_event = ban_rx.recv() => {
                match ban_event {
                    Ok(_) => {
                        if let Some(reg) = registered.as_mut() {
                            let delta = state.ban_sync_query(
                                reg.last_ban_version,
                                reg.exposure,
                                &reg.subnets,
                            );
                            reg.last_ban_version = if delta.full_sync { delta.version } else { delta.version.max(reg.last_ban_version) };
                            if (!delta.bans.is_empty() || !delta.revoked_ips.is_empty())
                                && !send_hub_message(&mut sender, &HubMessage::BanSync(delta)).await
                            {
                                break;
                            }
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                        if let Some(reg) = registered.as_mut() {
                            let delta = state.ban_sync_query(
                                reg.last_ban_version,
                                reg.exposure,
                                &reg.subnets,
                            );
                            reg.last_ban_version = if delta.full_sync { delta.version } else { delta.version.max(reg.last_ban_version) };
                            if !send_hub_message(&mut sender, &HubMessage::BanSync(delta)).await {
                                break;
                            }
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
            incoming = receiver.next() => {
                match incoming {
                    Some(Ok(Message::Text(text))) => {
                        match serde_json::from_str::<AgentMessage>(text.as_str()) {
                            Ok(AgentMessage::Register(info)) => {
                                if let Some(reg) = &registered {
                                    if reg.device_id != info.id {
                                        warn!(
                                            "Register duplicado rejeitado: '{}' já registrado nesta conexão (novo: '{}')",
                                            reg.device_id, info.id
                                        );
                                        continue;
                                    }
                                }
                                info!(
                                    "Agente conectado: {} ({}) [deep_packet={}, arp={}, auth={}]",
                                    info.hostname,
                                    info.id,
                                    info.capabilities.deep_packet,
                                    info.capabilities.arp_monitor,
                                    info.capabilities.auth_logs
                                );
                                let device_id = info.id.clone();
                                let exposure = info.exposure;
                                let subnets = info.subnets.clone();
                                let session_id = state.register_device(info);
                                let delta = state.ban_sync_for_device(&device_id, 0);
                                let last_ban_version = delta.version;
                                let has_initial = !delta.bans.is_empty()
                                    || !delta.revoked_ips.is_empty()
                                    || delta.version > 0;
                                registered = Some(AgentRegistration {
                                    device_id,
                                    session_id,
                                    exposure,
                                    subnets,
                                    last_ban_version,
                                });
                                if has_initial
                                    && !send_hub_message(
                                        &mut sender,
                                        &HubMessage::BanSync(delta),
                                    )
                                    .await
                                {
                                    break;
                                }
                            }
                            Ok(AgentMessage::Telemetry(batch)) => {
                                match &registered {
                                    None => {
                                        warn!(
                                            "Telemetria ignorada: recebida antes de Register (device_id='{}')",
                                            batch.device_id
                                        );
                                        continue;
                                    }
                                    Some(reg) if reg.device_id != batch.device_id => {
                                        warn!(
                                            "Telemetria ignorada: device_id '{}' não corresponde ao registrado '{}'",
                                            batch.device_id, reg.device_id
                                        );
                                        continue;
                                    }
                                    Some(_) => {}
                                }
                                state.process_telemetry(batch);
                            }
                            Ok(AgentMessage::Heartbeat { device_id, .. }) => {
                                match &registered {
                                    None => {
                                        warn!(
                                            "Heartbeat ignorado: recebido antes de Register (device_id='{}')",
                                            device_id
                                        );
                                        continue;
                                    }
                                    Some(reg) if reg.device_id != device_id => {
                                        warn!(
                                            "Heartbeat ignorado: device_id '{}' não corresponde ao registrado '{}'",
                                            device_id, reg.device_id
                                        );
                                        continue;
                                    }
                                    Some(_) => {}
                                }
                            }
                            Ok(AgentMessage::BanSyncRequest {
                                device_id,
                                since_version,
                            }) => {
                                let Some(reg) = registered.as_mut() else {
                                    warn!(
                                        "BanSyncRequest ignorado: recebido antes de Register (device_id='{}')",
                                        device_id
                                    );
                                    continue;
                                };
                                if reg.device_id != device_id {
                                    warn!(
                                        "BanSyncRequest ignorado: device_id '{}' não corresponde ao registrado '{}'",
                                        device_id, reg.device_id
                                    );
                                    continue;
                                }
                                let delta = state.ban_sync_query(
                                    since_version,
                                    reg.exposure,
                                    &reg.subnets,
                                );
                                reg.last_ban_version = if delta.full_sync { delta.version } else { reg.last_ban_version.max(delta.version) };
                                if !send_hub_message(&mut sender, &HubMessage::BanSync(delta))
                                    .await
                                {
                                    break;
                                }
                            }
                            Ok(AgentMessage::LocalBlockReport {
                                device_id,
                                ip,
                                duration_secs,
                                reason,
                                timestamp,
                            }) => {
                                let matches = registered
                                    .as_ref()
                                    .map(|reg| reg.device_id == device_id)
                                    .unwrap_or(false);
                                if !matches {
                                    warn!(
                                        "LocalBlockReport ignorado: device_id '{}' ausente ou divergente",
                                        device_id
                                    );
                                    continue;
                                }
                                if let Err(error) = state.report_local_block(
                                    &device_id,
                                    &ip,
                                    duration_secs,
                                    &reason,
                                    timestamp,
                                ) {
                                    warn!(
                                        "Falha ao processar LocalBlockReport de {}: {error}",
                                        device_id
                                    );
                                }
                            }
                            Err(e) => {
                                warn!("Mensagem inválida do agente: {e}");
                            }
                        }
                    }
                    Some(Ok(Message::Ping(payload))) => {
                        if sender.send(Message::Pong(payload)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Close(_))) | None => break,
                    Some(Err(e)) => {
                        warn!("Erro no WebSocket do agente: {e}");
                        break;
                    }
                    Some(Ok(_)) => {}
                }
            }
        }
    }

    if let Some(reg) = registered {
        info!("Agente desconectado: {}", reg.device_id);
        state.mark_device_offline(&reg.device_id, reg.session_id);
    }
}

async fn ws_dashboard_handler(
    ws: WebSocketUpgrade,
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<TokenQuery>,
) -> Response {
    if !check_auth(&state, &headers, q.token.as_deref()) {
        warn!("Tentativa de conexão do dashboard rejeitada: token inválido ou ausente");
        return (StatusCode::UNAUTHORIZED, "token inválido").into_response();
    }
    ws.on_upgrade(move |socket| handle_dashboard_socket(socket, state))
}

async fn handle_dashboard_socket(socket: WebSocket, state: Arc<AppState>) {
    let (mut sender, mut receiver) = socket.split();
    let mut rx = state.tx.subscribe();

    // Send immediate initial snapshot.
    if let Ok(snapshot_json) = serde_json::to_string(&state.snapshot()) {
        if sender
            .send(Message::Text(snapshot_json.into()))
            .await
            .is_err()
        {
            return;
        }
    }

    loop {
        tokio::select! {
            event = rx.recv() => {
                match event {
                    Ok(ev) => {
                        if let Ok(payload) = serde_json::to_string(&ev) {
                            if sender.send(Message::Text(payload.into())).await.is_err() {
                                break;
                            }
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                        // Client fell behind; send a fresh snapshot.
                        if let Ok(snapshot_json) = serde_json::to_string(&state.snapshot()) {
                            if sender.send(Message::Text(snapshot_json.into())).await.is_err() {
                                break;
                            }
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
            incoming = receiver.next() => {
                match incoming {
                    Some(Ok(Message::Ping(data))) => {
                        if sender.send(Message::Pong(data)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Close(_))) | None => break,
                    Some(Err(_)) => break,
                    Some(Ok(_)) => {}
                }
            }
        }
    }
}

async fn missing_dashboard_handler() -> Html<&'static str> {
    Html(
        "<!doctype html><html lang='pt-BR'><head><meta charset='utf-8'><title>Artha Hub</title>\
        <style>body{background:#0b1020;color:#e2e8f0;font-family:system-ui;padding:48px;line-height:1.6}code{background:#1e293b;padding:2px 6px;border-radius:4px}</style></head>\
        <body><h1>Artha Hub está ativo</h1><p>A API e os WebSockets estão rodando, mas <code>web/dist</code> ainda não foi compilado.</p>\
        <p>Execute <code>cd web && npm install && npm run build</code> para habilitar o Dashboard Web.</p></body></html>",
    )
}

fn category_str(c: ProcessCategory) -> &'static str {
    match c {
        ProcessCategory::Game => "game",
        ProcessCategory::Browser => "browser",
        ProcessCategory::System => "system",
        ProcessCategory::DevTool => "dev_tool",
        ProcessCategory::Container => "container",
        ProcessCategory::NetworkApp => "network_app",
        ProcessCategory::Other => "other",
    }
}

fn severity_str(s: AlertSeverity) -> &'static str {
    s.as_str()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::Storage;
    use artha_common::{
        AlertKind, DashboardEvent, DeviceCapabilities, DeviceInfo, FlowDelta, FlowDirection,
        PacketAlertSample, Protocol, SocketSnapshot, TelemetryBatch, TlsSniObservation,
    };
    use chrono::Utc;
    use tokio::net::TcpListener;
    use tokio_tungstenite::connect_async;
    use tokio_tungstenite::tungstenite::Message as TMsg;

    #[tokio::test]
    async fn test_hub_end_to_end_agent_dashboard_and_rest() {
        let storage = Storage::open_in_memory().unwrap();
        let state = AppState::new(
            storage,
            None,
            "/nonexistent/web/dist".into(),
            false,
            Arc::new(artha_common::ThreatIntelDb::empty()),
            false,
        );
        let router = build_router(Arc::clone(&state));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });

        let base_ws = format!("ws://{addr}");

        // 1. Connect dashboard subscriber.
        let (mut dash_ws, _) = connect_async(format!("{base_ws}/ws/dashboard"))
            .await
            .unwrap();
        let snap_msg = dash_ws.next().await.unwrap().unwrap();
        let snap_text = snap_msg.into_text().unwrap();
        let snap_ev: DashboardEvent = serde_json::from_str(snap_text.as_str()).unwrap();
        assert!(matches!(snap_ev, DashboardEvent::Snapshot { .. }));

        // 2. Connect agent and register + send simulated P2P game + port scan.
        let (mut agent_ws, _) = connect_async(format!("{base_ws}/ws/agent")).await.unwrap();
        let now = Utc::now();
        let reg = AgentMessage::Register(DeviceInfo {
            id: "test-pc".into(),
            hostname: "gamer-pc".into(),
            os: "linux".into(),
            arch: "x86_64".into(),
            local_ips: vec!["192.168.1.10".into()],
            capabilities: DeviceCapabilities {
                proc_sockets: true,
                deep_packet: true,
                arp_monitor: true,
                auth_logs: false,
            },
            agent_version: "0.1.0".into(),
            connected_at: now,
            last_seen: now,
            online: true,
            ..DeviceInfo::default()
        });
        agent_ws
            .send(TMsg::Text(serde_json::to_string(&reg).unwrap().into()))
            .await
            .unwrap();

        let mut samples = Vec::new();
        for port in 100..110 {
            samples.push(PacketAlertSample::SynProbe {
                src_ip: "203.0.113.9".into(),
                dst_port: port,
                count: 1,
            });
        }

        let batch = AgentMessage::Telemetry(TelemetryBatch {
            device_id: "test-pc".into(),
            timestamp: now,
            sockets: vec![SocketSnapshot {
                protocol: Protocol::Udp,
                local_ip: "0.0.0.0".into(),
                local_port: 3659,
                remote_ip: "0.0.0.0".into(),
                remote_port: 0,
                state: "UNCONN".into(),
                inode: 55,
                pid: Some(9001),
                process_name: Some("wine64-preloader".into()),
                display_name: Some("Elden Ring".into()),
                cmdline: Some("/steamapps/common/Elden Ring/Game/eldenring.exe".into()),
                uid: 1000,
                exe_path: None,
                exe_deleted: false,
            }],
            flow_deltas: vec![FlowDelta {
                protocol: Protocol::Udp,
                local_ip: "192.168.1.10".into(),
                local_port: 3659,
                remote_ip: "187.45.12.99".into(),
                remote_port: 54122,
                direction: FlowDirection::Outbound,
                bytes_tx: 800,
                bytes_rx: 1200,
                packets_tx: 6,
                packets_rx: 9,
                seen_syn: false,
                seen_ack: false,
            }],
            packet_samples: samples,
            arp_table: vec![],
            auth_events: vec![],
            dns_observations: vec![],
            tls_observations: vec![],
        });
        agent_ws
            .send(TMsg::Text(serde_json::to_string(&batch).unwrap().into()))
            .await
            .unwrap();

        // 3. Wait until dashboard receives AlertUpsert and ConnectionsUpdate.
        let mut saw_alert = false;
        let mut saw_peer = false;
        let mut alert_id = String::new();
        for _ in 0..10 {
            let msg = tokio::time::timeout(std::time::Duration::from_secs(3), dash_ws.next())
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            let ev: DashboardEvent =
                serde_json::from_str(msg.into_text().unwrap().as_str()).unwrap();
            match ev {
                DashboardEvent::AlertUpsert(a) => {
                    saw_alert = true;
                    alert_id = a.id;
                }
                DashboardEvent::ConnectionsUpdate { connections, .. }
                    if connections.iter().any(|c| {
                        c.remote_ip == "187.45.12.99"
                            && c.display_name.as_deref() == Some("Elden Ring")
                    }) =>
                {
                    saw_peer = true;
                }
                _ => {}
            }
            if saw_alert && saw_peer {
                break;
            }
        }
        assert!(saw_alert, "expected PortScan AlertUpsert on dashboard WS");
        assert!(
            saw_peer,
            "expected correlated UDP game peer on dashboard WS"
        );

        // 4. Verify REST state and acknowledge alert.
        let stats = state.compute_stats();
        assert_eq!(stats.devices_online, 1);
        assert_eq!(stats.peer_candidates, 1);
        assert_eq!(stats.active_alerts, 1);

        let acked = state
            .acknowledge_alert(&alert_id)
            .expect("alert should ack");
        assert!(acked.acknowledged);
        assert_eq!(state.compute_stats().active_alerts, 0);

        server_task.abort();
    }

    #[tokio::test]
    async fn test_hub_threat_intel_tls_domain_and_health_endpoint() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let storage = Storage::open_in_memory().unwrap();
        let intel = Arc::new(artha_common::ThreatIntelDb::from_text(
            "steampowered.com",
            "test",
        ));
        let state = AppState::new(
            storage,
            None,
            "/nonexistent/web/dist".into(),
            false,
            intel,
            false,
        );
        let router = build_router(Arc::clone(&state));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });

        let base_ws = format!("ws://{addr}");
        let (mut dash_ws, _) = connect_async(format!("{base_ws}/ws/dashboard"))
            .await
            .unwrap();
        let _snapshot = dash_ws.next().await.unwrap().unwrap();

        let (mut agent_ws, _) = connect_async(format!("{base_ws}/ws/agent")).await.unwrap();
        let now = Utc::now();
        let reg = AgentMessage::Register(DeviceInfo {
            id: "test-pc".into(),
            hostname: "gamer-pc".into(),
            os: "linux".into(),
            arch: "x86_64".into(),
            local_ips: vec!["192.168.1.10".into()],
            capabilities: DeviceCapabilities {
                proc_sockets: true,
                deep_packet: true,
                arp_monitor: true,
                auth_logs: false,
            },
            agent_version: "0.1.0".into(),
            connected_at: now,
            last_seen: now,
            online: true,
            ..DeviceInfo::default()
        });
        agent_ws
            .send(TMsg::Text(serde_json::to_string(&reg).unwrap().into()))
            .await
            .unwrap();

        let batch = AgentMessage::Telemetry(TelemetryBatch {
            device_id: "test-pc".into(),
            timestamp: now,
            sockets: vec![SocketSnapshot {
                protocol: Protocol::Tcp,
                local_ip: "192.168.1.10".into(),
                local_port: 51000,
                remote_ip: "151.101.1.140".into(),
                remote_port: 443,
                state: "ESTABLISHED".into(),
                inode: 77,
                pid: Some(9002),
                process_name: Some("curl".into()),
                display_name: None,
                cmdline: None,
                uid: 1000,
                exe_path: None,
                exe_deleted: false,
            }],
            flow_deltas: vec![],
            packet_samples: vec![],
            arp_table: vec![],
            auth_events: vec![],
            dns_observations: vec![],
            tls_observations: vec![TlsSniObservation {
                local_ip: "192.168.1.10".into(),
                local_port: 51000,
                remote_ip: "151.101.1.140".into(),
                remote_port: 443,
                sni: Some("api.steampowered.com".into()),
                is_tls: true,
            }],
        });
        agent_ws
            .send(TMsg::Text(serde_json::to_string(&batch).unwrap().into()))
            .await
            .unwrap();

        let mut saw_intel_alert = false;
        let mut saw_domain = false;
        for _ in 0..10 {
            let msg = tokio::time::timeout(std::time::Duration::from_secs(3), dash_ws.next())
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            let ev: DashboardEvent =
                serde_json::from_str(msg.into_text().unwrap().as_str()).unwrap();
            match ev {
                DashboardEvent::AlertUpsert(a) => {
                    if a.kind == AlertKind::ThreatIntelMatch {
                        saw_intel_alert = true;
                    }
                }
                DashboardEvent::ConnectionsUpdate { connections, .. }
                    if connections.iter().any(|c| {
                        c.remote_domain.as_deref() == Some("api.steampowered.com")
                            && c.threat_match.as_deref() == Some("steampowered.com")
                    }) =>
                {
                    saw_domain = true;
                }
                _ => {}
            }
            if saw_intel_alert && saw_domain {
                break;
            }
        }
        assert!(
            saw_intel_alert,
            "expected ThreatIntelMatch AlertUpsert from TLS SNI domain"
        );
        assert!(
            saw_domain,
            "expected remote_domain and threat_match on the TLS connection"
        );

        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        stream
            .write_all(
                format!("GET /api/health HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n")
                    .as_bytes(),
            )
            .await
            .unwrap();
        let mut raw = Vec::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(3),
            stream.read_to_end(&mut raw),
        )
        .await
        .unwrap()
        .unwrap();
        let text = String::from_utf8_lossy(&raw).to_string();
        assert!(
            text.starts_with("HTTP/1.1 200"),
            "unexpected response: {text}"
        );
        let body = text.split("\r\n\r\n").nth(1).unwrap_or_default();
        let health: serde_json::Value = serde_json::from_str(body).unwrap();
        assert_eq!(health["threat_intel_indicators"], 1);

        server_task.abort();
    }

    async fn http_call(addr: std::net::SocketAddr, method: &str, path: &str) -> (u16, String) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
        );
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut raw = Vec::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(3),
            stream.read_to_end(&mut raw),
        )
        .await
        .unwrap()
        .unwrap();
        let text = String::from_utf8_lossy(&raw).to_string();
        let status = text
            .lines()
            .next()
            .unwrap_or_default()
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0);
        let body = text
            .split("\r\n\r\n")
            .nth(1)
            .unwrap_or_default()
            .to_string();
        (status, body)
    }

    fn assert_ws_unauthorized(err: tokio_tungstenite::tungstenite::Error) {
        match err {
            tokio_tungstenite::tungstenite::Error::Http(resp) => {
                assert_eq!(resp.status(), 401);
            }
            other => panic!("expected HTTP 401, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn test_ws_agent_requires_valid_token_via_header_or_query() {
        use tokio_tungstenite::tungstenite::client::IntoClientRequest;
        use tokio_tungstenite::tungstenite::http::header::AUTHORIZATION;
        use tokio_tungstenite::tungstenite::http::HeaderValue;

        let storage = Storage::open_in_memory().unwrap();
        let state = AppState::new(
            storage,
            Some("segredo-teste".into()),
            "/nonexistent/web/dist".into(),
            false,
            Arc::new(artha_common::ThreatIntelDb::empty()),
            false,
        );
        let router = build_router(Arc::clone(&state));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        let base_ws = format!("ws://{addr}");

        let err = connect_async(format!("{base_ws}/ws/agent"))
            .await
            .unwrap_err();
        assert_ws_unauthorized(err);

        let err = connect_async(format!("{base_ws}/ws/agent?token=errado"))
            .await
            .unwrap_err();
        assert_ws_unauthorized(err);

        let mut wrong_header = format!("{base_ws}/ws/agent")
            .as_str()
            .into_client_request()
            .unwrap();
        wrong_header
            .headers_mut()
            .insert(AUTHORIZATION, HeaderValue::from_static("Bearer errado"));
        let err = connect_async(wrong_header).await.unwrap_err();
        assert_ws_unauthorized(err);

        let mut header_req = format!("{base_ws}/ws/agent")
            .as_str()
            .into_client_request()
            .unwrap();
        header_req.headers_mut().insert(
            AUTHORIZATION,
            HeaderValue::from_static("Bearer segredo-teste"),
        );
        let (mut ws_h, resp_h) = connect_async(header_req).await.unwrap();
        assert_eq!(resp_h.status(), 101);
        let _ = ws_h.close(None).await;

        let (mut ws_q, resp_q) = connect_async(format!("{base_ws}/ws/agent?token=segredo-teste"))
            .await
            .unwrap();
        assert_eq!(resp_q.status(), 101);
        let _ = ws_q.close(None).await;

        server_task.abort();
    }

    #[tokio::test]
    async fn test_rest_api_integration_filters_ack_history_stats_and_offline() {
        use serde_json::Value;

        let storage = Storage::open_in_memory().unwrap();
        let state = AppState::new(
            storage,
            None,
            "/nonexistent/web/dist".into(),
            false,
            Arc::new(artha_common::ThreatIntelDb::empty()),
            false,
        );
        let router = build_router(Arc::clone(&state));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });

        let (mut agent_ws, _) = connect_async(format!("ws://{addr}/ws/agent"))
            .await
            .unwrap();
        let now = Utc::now();
        let reg = AgentMessage::Register(DeviceInfo {
            id: "rest-pc".into(),
            hostname: "rest-host".into(),
            os: "linux".into(),
            arch: "x86_64".into(),
            local_ips: vec!["192.168.1.10".into()],
            capabilities: DeviceCapabilities {
                proc_sockets: true,
                deep_packet: true,
                arp_monitor: true,
                auth_logs: false,
            },
            agent_version: "0.1.0".into(),
            connected_at: now,
            last_seen: now,
            online: true,
            ..DeviceInfo::default()
        });
        agent_ws
            .send(TMsg::Text(serde_json::to_string(&reg).unwrap().into()))
            .await
            .unwrap();

        let mut samples = Vec::new();
        for port in 100..110 {
            samples.push(PacketAlertSample::SynProbe {
                src_ip: "203.0.113.9".into(),
                dst_port: port,
                count: 1,
            });
        }
        samples.push(PacketAlertSample::SynProbe {
            src_ip: "203.0.113.10".into(),
            dst_port: 443,
            count: 45,
        });

        let batch = AgentMessage::Telemetry(TelemetryBatch {
            device_id: "rest-pc".into(),
            timestamp: now,
            sockets: vec![
                SocketSnapshot {
                    protocol: Protocol::Udp,
                    local_ip: "0.0.0.0".into(),
                    local_port: 3659,
                    remote_ip: "0.0.0.0".into(),
                    remote_port: 0,
                    state: "UNCONN".into(),
                    inode: 55,
                    pid: Some(9001),
                    process_name: Some("wine64-preloader".into()),
                    display_name: Some("Elden Ring".into()),
                    cmdline: Some("/steamapps/common/Elden Ring/Game/eldenring.exe".into()),
                    uid: 1000,
                    exe_path: None,
                    exe_deleted: false,
                },
                SocketSnapshot {
                    protocol: Protocol::Tcp,
                    local_ip: "192.168.1.10".into(),
                    local_port: 51000,
                    remote_ip: "198.51.100.77".into(),
                    remote_port: 443,
                    state: "ESTABLISHED".into(),
                    inode: 77,
                    pid: Some(9002),
                    process_name: Some("curl".into()),
                    display_name: None,
                    cmdline: None,
                    uid: 1000,
                    exe_path: Some("/opt/custom/artha-test-bin".into()),
                    exe_deleted: false,
                },
                SocketSnapshot {
                    protocol: Protocol::Tcp,
                    local_ip: "0.0.0.0".into(),
                    local_port: 22,
                    remote_ip: "0.0.0.0".into(),
                    remote_port: 0,
                    state: "LISTEN".into(),
                    inode: 78,
                    pid: Some(9003),
                    process_name: Some("sshd".into()),
                    display_name: Some("sshd".into()),
                    cmdline: Some("/usr/sbin/sshd".into()),
                    uid: 0,
                    exe_path: None,
                    exe_deleted: false,
                },
            ],
            flow_deltas: vec![FlowDelta {
                protocol: Protocol::Udp,
                local_ip: "192.168.1.10".into(),
                local_port: 3659,
                remote_ip: "187.45.12.99".into(),
                remote_port: 54122,
                direction: FlowDirection::Outbound,
                bytes_tx: 800,
                bytes_rx: 1200,
                packets_tx: 6,
                packets_rx: 9,
                seen_syn: false,
                seen_ack: false,
            }],
            packet_samples: samples,
            arp_table: vec![],
            auth_events: vec![],
            dns_observations: vec![artha_common::DnsObservation {
                query_name: "game.example.test".into(),
                query_type: 1,
                resolved_ips: vec!["187.45.12.99".into()],
                is_response: true,
                is_nxdomain: false,
                src_ip: "192.168.0.1".into(),
                dst_ip: "192.168.1.10".into(),
            }],
            tls_observations: vec![],
        });
        agent_ws
            .send(TMsg::Text(serde_json::to_string(&batch).unwrap().into()))
            .await
            .unwrap();

        // Wait until telemetry is processed and connections are available.
        let mut initial_conns: Option<Vec<Value>> = None;
        for _ in 0..80 {
            let (st, body) = http_call(addr, "GET", "/api/connections").await;
            if st == 200 {
                if let Ok(v) = serde_json::from_str::<Vec<Value>>(&body) {
                    if v.iter().any(|c| c["remote_ip"] == "187.45.12.99") {
                        initial_conns = Some(v);
                        break;
                    }
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        let conns = initial_conns.expect("connections should be available");
        let game = conns
            .iter()
            .find(|c| c["remote_ip"] == "187.45.12.99")
            .expect("game connection");
        assert_eq!(game["category"], "game");
        assert_eq!(game["remote_domain"], "game.example.test");
        assert!(conns
            .iter()
            .any(|c| c["exe_path"] == "/opt/custom/artha-test-bin"));

        // Devices online while WS is connected.
        let (st, body) = http_call(addr, "GET", "/api/devices").await;
        assert_eq!(st, 200);
        let devices: Vec<Value> = serde_json::from_str(&body).unwrap();
        assert!(devices
            .iter()
            .any(|d| d["id"] == "rest-pc" && d["online"] == true));

        // Connection filters.
        let (st, body) = http_call(addr, "GET", "/api/connections?category=game").await;
        assert_eq!(st, 200);
        let game_only: Vec<Value> = serde_json::from_str(&body).unwrap();
        assert!(!game_only.is_empty());
        assert!(game_only.iter().all(|c| c["category"] == "game"));
        assert!(game_only.iter().any(|c| c["remote_ip"] == "187.45.12.99"));

        let (st, body) = http_call(addr, "GET", "/api/connections?only_external=true").await;
        assert_eq!(st, 200);
        let external: Vec<Value> = serde_json::from_str(&body).unwrap();
        assert!(!external.is_empty());
        assert!(external.iter().all(|c| c["ip_scope"] == "public"));

        let (st, body) = http_call(addr, "GET", "/api/connections?search=game.example.test").await;
        assert_eq!(st, 200);
        let by_domain: Vec<Value> = serde_json::from_str(&body).unwrap();
        assert!(
            by_domain
                .iter()
                .any(|c| c["remote_ip"] == "187.45.12.99"
                    && c["remote_domain"] == "game.example.test")
        );

        let (st, body) = http_call(addr, "GET", "/api/connections?search=artha-test-bin").await;
        assert_eq!(st, 200);
        let by_exe: Vec<Value> = serde_json::from_str(&body).unwrap();
        assert!(by_exe
            .iter()
            .any(|c| c["exe_path"] == "/opt/custom/artha-test-bin"));

        // Alerts filters and ack.
        let (st, body) = http_call(addr, "GET", "/api/alerts").await;
        assert_eq!(st, 200);
        let alerts: Vec<Value> = serde_json::from_str(&body).unwrap();
        let critical_id = alerts
            .iter()
            .find(|a| a["severity"] == "critical" && a["acknowledged"] == false)
            .and_then(|a| a["id"].as_str())
            .expect("critical unacked alert")
            .to_string();

        let (st, body) = http_call(addr, "GET", "/api/alerts?severity=critical").await;
        assert_eq!(st, 200);
        let critical: Vec<Value> = serde_json::from_str(&body).unwrap();
        assert!(!critical.is_empty());
        assert!(critical.iter().all(|a| a["severity"] == "critical"));

        let (st, body) = http_call(addr, "POST", &format!("/api/alerts/{critical_id}/ack")).await;
        assert_eq!(st, 200);
        let acked: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(acked["id"], critical_id);
        assert_eq!(acked["acknowledged"], true);

        let (st, _) = http_call(addr, "POST", "/api/alerts/alerta-inexistente/ack").await;
        assert_eq!(st, 404);

        let (st, body) = http_call(addr, "GET", "/api/alerts?unacked_only=true").await;
        assert_eq!(st, 200);
        let unacked: Vec<Value> = serde_json::from_str(&body).unwrap();
        assert!(unacked.iter().all(|a| a["acknowledged"] == false));
        assert!(!unacked.iter().any(|a| a["id"] == critical_id));

        // Connection history persisted in SQLite.
        let (st, body) = http_call(addr, "GET", "/api/history/connections?device_id=rest-pc").await;
        assert_eq!(st, 200);
        let history: Vec<Value> = serde_json::from_str(&body).unwrap();
        assert!(!history.is_empty());
        assert!(history.iter().all(|e| e["device_id"] == "rest-pc"));

        // Stats coherence against REST lists.
        let (st, body) = http_call(addr, "GET", "/api/stats").await;
        assert_eq!(st, 200);
        let stats: Value = serde_json::from_str(&body).unwrap();
        let (_, conns_body) = http_call(addr, "GET", "/api/connections").await;
        let all_conns: Vec<Value> = serde_json::from_str(&conns_body).unwrap();
        let (_, alerts_body) = http_call(addr, "GET", "/api/alerts").await;
        let all_alerts: Vec<Value> = serde_json::from_str(&alerts_body).unwrap();
        assert_eq!(stats["devices_online"], 1);
        assert_eq!(stats["total_devices"], 1);
        assert_eq!(
            stats["active_connections"].as_u64().unwrap() as usize,
            all_conns.len()
        );
        assert_eq!(
            stats["external_connections"].as_u64().unwrap() as usize,
            all_conns
                .iter()
                .filter(|c| c["ip_scope"] == "public")
                .count()
        );
        assert_eq!(
            stats["game_connections"].as_u64().unwrap() as usize,
            all_conns.iter().filter(|c| c["category"] == "game").count()
        );
        assert!(stats["game_connections"].as_u64().unwrap() >= 1);
        assert_eq!(
            stats["active_alerts"].as_u64().unwrap() as usize,
            all_alerts
                .iter()
                .filter(|a| a["acknowledged"] == false)
                .count()
        );
        assert_eq!(
            stats["critical_alerts"].as_u64().unwrap() as usize,
            all_alerts
                .iter()
                .filter(|a| a["acknowledged"] == false && a["severity"] == "critical")
                .count()
        );

        // Closing agent WS marks device offline.
        let _ = agent_ws.close(None).await;
        drop(agent_ws);
        let mut offline = false;
        for _ in 0..80 {
            let (st, body) = http_call(addr, "GET", "/api/devices").await;
            if st == 200 {
                if let Ok(devices) = serde_json::from_str::<Vec<Value>>(&body) {
                    if devices
                        .iter()
                        .any(|d| d["id"] == "rest-pc" && d["online"] == false)
                    {
                        offline = true;
                        break;
                    }
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        assert!(offline, "device should be online=false after WS close");
        server_task.abort();
    }

    async fn raw_http(
        addr: std::net::SocketAddr,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
    ) -> (u16, String, String) {
        raw_http_with_body(addr, method, path, headers, "").await
    }

    async fn raw_http_with_body(
        addr: std::net::SocketAddr,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: &str,
    ) -> (u16, String, String) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Length: {}\r\n",
            body.len()
        );
        for (k, v) in headers {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        req.push_str("\r\n");
        req.push_str(body);
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut raw = Vec::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(3),
            stream.read_to_end(&mut raw),
        )
        .await
        .unwrap()
        .unwrap();
        let text = String::from_utf8_lossy(&raw).to_string();
        let status = text
            .lines()
            .next()
            .unwrap_or_default()
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0);
        let mut parts = text.splitn(2, "\r\n\r\n");
        let head = parts.next().unwrap_or_default().to_string();
        let body = parts.next().unwrap_or_default().to_string();
        (status, head, body)
    }

    fn seed_port_scan(state: &Arc<AppState>, device_id: &str) {
        state.register_device(test_device_info(device_id));
        state.process_telemetry(batch_with_port_scan(device_id));
    }

    #[tokio::test]
    async fn reputation_routes_require_token() {
        let state = AppState::new(
            Storage::open_in_memory().unwrap(),
            Some("segredo-teste".into()),
            "/nonexistent/web/dist".into(),
            false,
            Arc::new(artha_common::ThreatIntelDb::empty()),
            false,
        );
        seed_port_scan(&state, "rep-auth");
        let router = build_router(Arc::clone(&state));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });

        let json_headers = [("Content-Type", "application/json")];
        let (status, _, _) = raw_http(addr, "GET", "/api/reputation", &[]).await;
        assert_eq!(status, 401);
        let (status, _, _) = raw_http(addr, "GET", "/api/reputation/203.0.113.9", &[]).await;
        assert_eq!(status, 401);
        let (status, _, _) = raw_http_with_body(
            addr,
            "POST",
            "/api/reputation/203.0.113.9/allowlist",
            &json_headers,
            r#"{"allowlisted":true}"#,
        )
        .await;
        assert_eq!(status, 401);
        // Sem corpo algum, a autenticação ainda responde antes do erro de JSON.
        let (status, _, _) =
            raw_http(addr, "POST", "/api/reputation/203.0.113.9/allowlist", &[]).await;
        assert_eq!(status, 401);

        let (status, _, _) =
            raw_http(addr, "GET", "/api/reputation?token=segredo-teste", &[]).await;
        assert_eq!(status, 200);
        let (status, _, _) = raw_http(
            addr,
            "GET",
            "/api/reputation/203.0.113.9",
            &[("Authorization", "Bearer segredo-teste")],
        )
        .await;
        assert_eq!(status, 200);
        server_task.abort();
    }

    #[tokio::test]
    async fn reputation_allowlist_reports_conflict_and_storage_failure() {
        let state = AppState::new(
            Storage::open_in_memory().unwrap(),
            None,
            "/nonexistent/web/dist".into(),
            false,
            Arc::new(artha_common::ThreatIntelDb::empty()),
            false,
        );
        state.set_reputation_store_for_test(1);
        state
            .set_ip_allowlist("198.51.100.121", true, None)
            .unwrap();
        let router = build_router(Arc::clone(&state));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        let json_headers = [("Content-Type", "application/json")];

        let (status, _, _) = raw_http_with_body(
            addr,
            "POST",
            "/api/reputation/198.51.100.122/allowlist",
            &json_headers,
            r#"{"allowlisted":true}"#,
        )
        .await;
        assert_eq!(status, 409);

        state
            .storage
            .execute_sql_for_test("DROP TABLE ip_reputation")
            .unwrap();
        let (status, _, _) = raw_http_with_body(
            addr,
            "POST",
            "/api/reputation/198.51.100.121/allowlist",
            &json_headers,
            r#"{"allowlisted":false}"#,
        )
        .await;
        assert_eq!(status, 500);
        server_task.abort();
    }

    #[tokio::test]
    async fn reputation_allowlist_preflight_has_cors_headers() {
        let state = AppState::new(
            Storage::open_in_memory().unwrap(),
            None,
            "/nonexistent/web/dist".into(),
            false,
            Arc::new(artha_common::ThreatIntelDb::empty()),
            false,
        );
        let router = build_router(state);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });

        let (status, headers, _) = raw_http(
            addr,
            "OPTIONS",
            "/api/reputation/198.51.100.1/allowlist",
            &[
                ("Origin", "http://localhost:5173"),
                ("Access-Control-Request-Method", "POST"),
                (
                    "Access-Control-Request-Headers",
                    "authorization, content-type",
                ),
            ],
        )
        .await;
        assert_eq!(status, 200);
        let headers = headers.to_lowercase();
        assert!(headers.contains("access-control-allow-origin: http://localhost:5173"));
        assert!(headers.contains("access-control-allow-headers"));
        assert!(headers.contains("authorization"));
        assert!(headers.contains("content-type"));
        let (status, headers, _) = raw_http(
            addr,
            "OPTIONS",
            "/api/bans/203.0.113.1",
            &[
                ("Origin", "http://localhost:5173"),
                ("Access-Control-Request-Method", "DELETE"),
                ("Access-Control-Request-Headers", "authorization"),
            ],
        )
        .await;
        assert_eq!(status, 200);
        assert!(headers.to_ascii_lowercase().contains("delete"));
        server_task.abort();
    }

    #[tokio::test]
    async fn reputation_api_lists_details_and_allowlist_persists() {
        use serde_json::Value;

        let state = AppState::new(
            Storage::open_in_memory().unwrap(),
            None,
            "/nonexistent/web/dist".into(),
            false,
            Arc::new(artha_common::ThreatIntelDb::empty()),
            false,
        );
        seed_port_scan(&state, "rep-pc");
        let router = build_router(Arc::clone(&state));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        let json_headers = [("Content-Type", "application/json")];

        // Lista e filtros.
        let (status, _, body) = raw_http(addr, "GET", "/api/reputation", &[]).await;
        assert_eq!(status, 200);
        let list: Value = serde_json::from_str(&body).unwrap();
        let entries = list.as_array().unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0]["ip"], "203.0.113.9");
        let tier = entries[0]["tier"].as_str().unwrap().to_string();
        assert_ne!(tier, "clean");

        let (status, _, body) =
            raw_http(addr, "GET", &format!("/api/reputation?tier={tier}"), &[]).await;
        assert_eq!(status, 200);
        assert_eq!(
            serde_json::from_str::<Value>(&body)
                .unwrap()
                .as_array()
                .unwrap()
                .len(),
            1
        );
        let (status, _, body) = raw_http(addr, "GET", "/api/reputation?tier=clean", &[]).await;
        assert_eq!(status, 200);
        assert_eq!(body.trim(), "[]");
        let (status, _, _) = raw_http(addr, "GET", "/api/reputation?tier=nope", &[]).await;
        assert_eq!(status, 400);

        // Detalhe: 200, 400 para IP inválido e 404 para IP desconhecido.
        let (status, _, body) = raw_http(addr, "GET", "/api/reputation/203.0.113.9", &[]).await;
        assert_eq!(status, 200);
        let detail: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(detail["entry"]["ip"], "203.0.113.9");
        let events = detail["events"].as_array().unwrap();
        assert!(!events.is_empty());
        assert_eq!(events[0]["ip"], "203.0.113.9");
        assert_eq!(events[0]["device_id"], "rep-pc");
        let (status, _, _) = raw_http(addr, "GET", "/api/reputation/not-an-ip", &[]).await;
        assert_eq!(status, 400);
        let (status, _, _) = raw_http(addr, "GET", "/api/reputation/198.51.100.99", &[]).await;
        assert_eq!(status, 404);

        // Allowlist com notas persiste no storage e aparece nas consultas seguintes.
        let (status, _, body) = raw_http_with_body(
            addr,
            "POST",
            "/api/reputation/203.0.113.9/allowlist",
            &json_headers,
            r#"{"allowlisted":true,"notes":"scanner de teste"}"#,
        )
        .await;
        assert_eq!(status, 200);
        let updated: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(updated["allowlisted"], true);
        assert_eq!(updated["tier"], "clean");
        assert_eq!(updated["notes"], "scanner de teste");
        let persisted = state.storage.load_ip_reputations().unwrap();
        let stored = persisted.iter().find(|e| e.ip == "203.0.113.9").unwrap();
        assert!(stored.allowlisted);
        assert_eq!(stored.notes.as_deref(), Some("scanner de teste"));

        let (status, _, body) = raw_http(addr, "GET", "/api/reputation/203.0.113.9", &[]).await;
        assert_eq!(status, 200);
        let detail: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(detail["entry"]["allowlisted"], true);
        assert_eq!(detail["entry"]["tier"], "clean");
        assert_eq!(detail["entry"]["notes"], "scanner de teste");

        // Remover da allowlist sem notas preserva as notas e restaura o tier pelo score.
        let (status, _, body) = raw_http_with_body(
            addr,
            "POST",
            "/api/reputation/203.0.113.9/allowlist",
            &json_headers,
            r#"{"allowlisted":false}"#,
        )
        .await;
        assert_eq!(status, 200);
        let restored: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(restored["allowlisted"], false);
        assert_eq!(restored["tier"], tier.as_str());
        assert_eq!(restored["notes"], "scanner de teste");

        // Erros de validação do POST: IP inválido, loopback e JSON malformado.
        let (status, _, _) = raw_http_with_body(
            addr,
            "POST",
            "/api/reputation/not-an-ip/allowlist",
            &json_headers,
            r#"{"allowlisted":true}"#,
        )
        .await;
        assert_eq!(status, 400);
        let (status, _, _) = raw_http_with_body(
            addr,
            "POST",
            "/api/reputation/127.0.0.1/allowlist",
            &json_headers,
            r#"{"allowlisted":true}"#,
        )
        .await;
        assert_eq!(status, 400);
        let (status, _, _) = raw_http_with_body(
            addr,
            "POST",
            "/api/reputation/203.0.113.9/allowlist",
            &json_headers,
            r#"{"allowlisted":"#,
        )
        .await;
        assert_eq!(status, 400);

        // IP novo na allowlist cria entrada limpa com score zero.
        let (status, _, body) = raw_http_with_body(
            addr,
            "POST",
            "/api/reputation/192.0.2.44/allowlist",
            &json_headers,
            r#"{"allowlisted":true}"#,
        )
        .await;
        assert_eq!(status, 200);
        let fresh: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(fresh["score"], 0);
        assert_eq!(fresh["tier"], "clean");
        assert_eq!(fresh["allowlisted"], true);
        server_task.abort();
    }

    #[tokio::test]
    async fn reputation_auth_precedes_extractor_errors() {
        let state = AppState::new(
            Storage::open_in_memory().unwrap(),
            Some("segredo-teste".into()),
            "/nonexistent/web/dist".into(),
            false,
            Arc::new(artha_common::ThreatIntelDb::empty()),
            false,
        );
        state.set_ip_allowlist("2001:db8::1", true, None).unwrap();
        let router = build_router(Arc::clone(&state));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        let json_headers = [("Content-Type", "application/json")];

        // Sem token, nenhum erro de extrator vaza: sempre 401.
        let (status, _, _) = raw_http(addr, "GET", "/api/reputation?limit=notanumber", &[]).await;
        assert_eq!(status, 401);
        let (status, _, _) = raw_http(addr, "GET", "/api/reputation/%FF", &[]).await;
        assert_eq!(status, 401);
        let (status, _, _) = raw_http_with_body(
            addr,
            "POST",
            "/api/reputation/%FF/allowlist",
            &json_headers,
            "{bad json",
        )
        .await;
        assert_eq!(status, 401);

        // Com token válido, os erros de parâmetro viram 400.
        let (status, _, _) = raw_http(
            addr,
            "GET",
            "/api/reputation?limit=notanumber&token=segredo-teste",
            &[],
        )
        .await;
        assert_eq!(status, 400);
        let (status, _, _) = raw_http(
            addr,
            "GET",
            "/api/reputation?limit=notanumber",
            &[("Authorization", "Bearer segredo-teste")],
        )
        .await;
        assert_eq!(status, 400);

        // IPv6 percent-codificado é decodificado e encontrado.
        let (status, _, body) = raw_http(
            addr,
            "GET",
            "/api/reputation/2001%3Adb8%3A%3A1?token=segredo-teste",
            &[],
        )
        .await;
        assert_eq!(status, 200);
        let detail: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(detail["entry"]["ip"], "2001:db8::1");
        server_task.abort();
    }

    #[tokio::test]
    async fn reputation_detail_reports_storage_failure_as_500() {
        let state = AppState::new(
            Storage::open_in_memory().unwrap(),
            None,
            "/nonexistent/web/dist".into(),
            false,
            Arc::new(artha_common::ThreatIntelDb::empty()),
            false,
        );
        seed_port_scan(&state, "rep-r5");
        state
            .storage
            .execute_sql_for_test("DROP TABLE ip_reputation_events")
            .unwrap();
        let router = build_router(Arc::clone(&state));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });

        let (status, _, body) = raw_http(addr, "GET", "/api/reputation/203.0.113.9", &[]).await;
        assert_eq!(status, 500);
        assert!(body.contains("error"));
        assert!(!body.contains("\"events\""));
        server_task.abort();
    }

    fn test_device_info(id: &str) -> DeviceInfo {
        let now = Utc::now();
        DeviceInfo {
            id: id.into(),
            hostname: format!("host-{id}"),
            os: "linux".into(),
            arch: "x86_64".into(),
            local_ips: vec!["192.168.1.10".into()],
            capabilities: DeviceCapabilities {
                proc_sockets: true,
                deep_packet: true,
                arp_monitor: true,
                auth_logs: false,
            },
            agent_version: "0.1.0".into(),
            connected_at: now,
            last_seen: now,
            online: true,
            ..DeviceInfo::default()
        }
    }

    #[tokio::test]
    async fn cloudflare_only_accepts_headers_from_trusted_proxy() {
        use crate::cloudflare::CloudflarePolicy;

        let state = AppState::new_with_cloudflare(
            Storage::open_in_memory().unwrap(),
            None,
            "/nonexistent/web/dist".into(),
            false,
            Arc::new(artha_common::ThreatIntelDb::empty()),
            false,
            CloudflarePolicy {
                enabled: true,
                bypass_localhost: false,
                ..Default::default()
            },
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let router = build_router(state).into_make_service_with_connect_info::<SocketAddr>();
        let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });

        assert_eq!(raw_http(addr, "GET", "/api/health", &[]).await.0, 403);
        let (status, _, body) = raw_http(
            addr,
            "GET",
            "/api/health",
            &[
                ("CF-Connecting-IP", "198.51.100.50"),
                ("CF-Ray", "test-ray"),
            ],
        )
        .await;
        assert_eq!(status, 200);
        let health: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(health["cloudflare_only"], true);
        server.abort();
    }

    #[tokio::test]
    async fn reputation_routes_enforce_cloudflare_only() {
        use crate::cloudflare::CloudflarePolicy;

        let state = AppState::new_with_cloudflare(
            Storage::open_in_memory().unwrap(),
            Some("test-token".into()),
            "/nonexistent/web/dist".into(),
            false,
            Arc::new(artha_common::ThreatIntelDb::empty()),
            false,
            CloudflarePolicy {
                enabled: true,
                bypass_localhost: false,
                trusted_proxies: vec![("127.0.0.1".parse().unwrap(), 32)],
                ..Default::default()
            },
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let router = build_router(state).into_make_service_with_connect_info::<SocketAddr>();
        let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });

        assert_eq!(raw_http(addr, "GET", "/api/reputation", &[]).await.0, 403);
        assert_eq!(
            raw_http(
                addr,
                "GET",
                "/api/reputation",
                &[
                    ("CF-Connecting-IP", "198.51.100.50"),
                    ("CF-Ray", "test-ray"),
                ],
            )
            .await
            .0,
            401
        );
        let (status, _, body) = raw_http(
            addr,
            "GET",
            "/api/reputation",
            &[
                ("CF-Connecting-IP", "198.51.100.50"),
                ("CF-Ray", "test-ray"),
                ("Authorization", "Bearer test-token"),
            ],
        )
        .await;
        assert_eq!(status, 200);
        assert!(serde_json::from_str::<serde_json::Value>(&body).is_ok());
        server.abort();
    }

    #[tokio::test]
    async fn ban_routes_enforce_cloudflare_only() {
        use crate::cloudflare::CloudflarePolicy;
        let state = AppState::new_with_cloudflare(
            Storage::open_in_memory().unwrap(),
            Some("test-token".into()),
            "/nonexistent/web/dist".into(),
            false,
            Arc::new(artha_common::ThreatIntelDb::empty()),
            false,
            CloudflarePolicy {
                enabled: true,
                bypass_localhost: false,
                trusted_proxies: vec![("127.0.0.1".parse().unwrap(), 32)],
                ..Default::default()
            },
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let router = build_router(state).into_make_service_with_connect_info::<SocketAddr>();
        let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let headers = [("Authorization", "Bearer test-token")];
        for path in ["/api/bans", "/api/bans/sync", "/api/bans/203.0.113.1"] {
            assert_eq!(raw_http(addr, "GET", path, &headers).await.0, 403);
        }
        assert_eq!(raw_http(addr, "POST", "/api/bans", &headers).await.0, 403);
        assert_eq!(
            raw_http(addr, "DELETE", "/api/bans/203.0.113.1", &headers)
                .await
                .0,
            403
        );

        let cf_headers = [
            ("Authorization", "Bearer test-token"),
            ("CF-Connecting-IP", "203.0.113.99"),
            ("CF-Ray", "test-ray"),
        ];
        assert_eq!(raw_http(addr, "GET", "/api/bans", &cf_headers).await.0, 200);
        assert_eq!(
            raw_http(addr, "GET", "/api/bans/sync", &cf_headers).await.0,
            200
        );
        let cf_json_headers = [
            ("Authorization", "Bearer test-token"),
            ("CF-Connecting-IP", "203.0.113.99"),
            ("CF-Ray", "test-ray"),
            ("Content-Type", "application/json"),
        ];
        assert_eq!(
            raw_http_with_body(
                addr,
                "POST",
                "/api/bans",
                &cf_json_headers,
                r#"{"ip":"203.0.113.1","scope":"public_nodes","reason":"cf test"}"#,
            )
            .await
            .0,
            200
        );
        assert_eq!(
            raw_http(addr, "DELETE", "/api/bans/203.0.113.1", &cf_headers)
                .await
                .0,
            200
        );
        server.abort();
    }

    #[tokio::test]
    async fn agents_publish_lan_map_and_raise_one_critical_cross_node_alert() {
        use artha_common::{ArpEntry, LanSubnetMap, SecurityAlert};

        let state = AppState::new(
            Storage::open_in_memory().unwrap(),
            Some("test-token".into()),
            "/nonexistent/web/dist".into(),
            false,
            Arc::new(artha_common::ThreatIntelDb::empty()),
            false,
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let router = build_router(Arc::clone(&state));
        let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let (mut dashboard, _) =
            connect_async(format!("ws://{addr}/ws/dashboard?token=test-token"))
                .await
                .unwrap();
        let initial = dashboard
            .next()
            .await
            .unwrap()
            .unwrap()
            .into_text()
            .unwrap();
        assert!(matches!(serde_json::from_str(&initial).unwrap(),
            DashboardEvent::Snapshot { lan_map, .. } if lan_map.is_empty()));
        let mut agents = Vec::new();
        for (id, ip, mac) in [
            ("a", "192.168.0.10", "00:11:22:33:44:55"),
            ("b", "192.168.0.11", "00:11:22:33:44:56"),
        ] {
            let (mut ws, _) = connect_async(format!("ws://{addr}/ws/agent?token=test-token"))
                .await
                .unwrap();
            let mut device = test_device_info(id);
            device.local_ips = vec![ip.into()];
            device.subnets = vec!["192.168.0.0/24".into()];
            device.gateway_ip = Some("192.168.0.1".into());
            let register = serde_json::to_string(&AgentMessage::Register(device)).unwrap();
            ws.send(TMsg::Text(register.into())).await.unwrap();
            let batch = TelemetryBatch {
                device_id: id.into(),
                timestamp: Utc::now(),
                sockets: vec![],
                flow_deltas: vec![],
                packet_samples: vec![],
                arp_table: vec![ArpEntry {
                    ip: "192.168.0.1".into(),
                    mac: mac.into(),
                    interface: "eth0".into(),
                }],
                auth_events: vec![],
                dns_observations: vec![],
                tls_observations: vec![],
            };
            let telemetry = serde_json::to_string(&AgentMessage::Telemetry(batch)).unwrap();
            ws.send(TMsg::Text(telemetry.clone().into())).await.unwrap();
            ws.send(TMsg::Text(telemetry.into())).await.unwrap();
            agents.push(ws);
        }
        tokio::time::timeout(std::time::Duration::from_secs(3), async {
            while let Some(Ok(msg)) = dashboard.next().await {
                let event = serde_json::from_str(msg.to_text().unwrap()).unwrap();
                if matches!(event, DashboardEvent::LanMapUpdate(maps) if maps.iter().any(|m| m.conflict_count > 0)) {
                    return;
                }
            }
            panic!("map update missing");
        }).await.unwrap();

        assert_eq!(http_call(addr, "GET", "/api/lan-map").await.0, 401);
        let (status, body) = http_call(addr, "GET", "/api/lan-map?token=test-token").await;
        assert_eq!(status, 200);
        let maps: Vec<LanSubnetMap> = serde_json::from_str(&body).unwrap();
        let map = &maps[0];
        assert_eq!(map.subnet, "192.168.0.0/24");
        let gateway = map.hosts.iter().find(|host| host.is_gateway).unwrap();
        assert!(gateway.mac_conflict);
        assert_eq!(gateway.seen_by, ["a", "b"]);
        let (status, body) = http_call(addr, "GET", "/api/alerts?token=test-token").await;
        assert_eq!(status, 200);
        let alerts: Vec<SecurityAlert> = serde_json::from_str(&body).unwrap();
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].kind, AlertKind::ArpSpoofing);
        assert_eq!(alerts[0].severity, AlertSeverity::Critical);
        server.abort();
    }

    fn batch_with_port_scan(device_id: &str) -> TelemetryBatch {
        let now = Utc::now();
        let mut samples = Vec::new();
        for port in 100..110u16 {
            samples.push(PacketAlertSample::SynProbe {
                src_ip: "203.0.113.9".into(),
                dst_port: port,
                count: 1,
            });
        }
        TelemetryBatch {
            device_id: device_id.into(),
            timestamp: now,
            sockets: vec![],
            flow_deltas: vec![],
            packet_samples: samples,
            arp_table: vec![],
            auth_events: vec![],
            dns_observations: vec![],
            tls_observations: vec![],
        }
    }

    #[tokio::test]
    async fn test_rest_and_dashboard_require_auth_and_health_omits_stats() {
        use serde_json::Value;
        use tokio_tungstenite::tungstenite::client::IntoClientRequest;
        use tokio_tungstenite::tungstenite::http::header::AUTHORIZATION;
        use tokio_tungstenite::tungstenite::http::HeaderValue;

        let storage = Storage::open_in_memory().unwrap();
        let state = AppState::new(
            storage,
            Some("segredo-teste".into()),
            "/nonexistent/web/dist".into(),
            false,
            Arc::new(artha_common::ThreatIntelDb::empty()),
            false,
        );
        let router = build_router(Arc::clone(&state));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        let base_ws = format!("ws://{addr}");

        // Register an agent and produce an alert so POST ack can return 200.
        let mut agent_req = format!("{base_ws}/ws/agent")
            .as_str()
            .into_client_request()
            .unwrap();
        agent_req.headers_mut().insert(
            AUTHORIZATION,
            HeaderValue::from_static("Bearer segredo-teste"),
        );
        let (mut agent_ws, _) = connect_async(agent_req).await.unwrap();
        agent_ws
            .send(TMsg::Text(
                serde_json::to_string(&AgentMessage::Register(test_device_info("auth-pc")))
                    .unwrap()
                    .into(),
            ))
            .await
            .unwrap();
        agent_ws
            .send(TMsg::Text(
                serde_json::to_string(&AgentMessage::Telemetry(batch_with_port_scan("auth-pc")))
                    .unwrap()
                    .into(),
            ))
            .await
            .unwrap();
        let mut alert_id = String::new();
        for _ in 0..80 {
            let (st, _, body) = raw_http(
                addr,
                "GET",
                "/api/alerts",
                &[("Authorization", "Bearer segredo-teste")],
            )
            .await;
            if st == 200 {
                let list: Vec<Value> = serde_json::from_str(&body).unwrap_or_default();
                if let Some(a) = list.first() {
                    alert_id = a["id"].as_str().unwrap_or_default().to_string();
                    if !alert_id.is_empty() {
                        break;
                    }
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        assert!(!alert_id.is_empty(), "expected an alert from telemetry");

        // Health remains public but omits stats without auth.
        let (st, _, body) = raw_http(addr, "GET", "/api/health", &[]).await;
        assert_eq!(st, 200);
        let health: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(health["status"], "ok");
        assert_eq!(health["auth_required"], true);
        assert_eq!(health["service"], "artha-hub");
        assert!(health.get("version").is_some());
        assert!(health.get("threat_intel_indicators").is_some());
        assert!(
            health.get("stats").is_none(),
            "stats must be omitted when not authed"
        );

        let (st, _, body) = raw_http(
            addr,
            "GET",
            "/api/health",
            &[("Authorization", "Bearer segredo-teste")],
        )
        .await;
        assert_eq!(st, 200);
        let health_authed: Value = serde_json::from_str(&body).unwrap();
        assert!(health_authed.get("stats").is_some());

        let protected = [
            ("GET", "/api/devices"),
            ("GET", "/api/connections"),
            ("GET", "/api/alerts"),
            ("POST", "/api/alerts/qualquer-id/ack"),
            ("GET", "/api/stats"),
            ("GET", "/api/history/connections"),
        ];
        for (method, path) in protected {
            let (st, _, _) = raw_http(addr, method, path, &[]).await;
            assert_eq!(st, 401, "{method} {path} must require auth without token");
            let (st, _, _) = raw_http(
                addr,
                method,
                path,
                &[("Authorization", "Bearer segredo-teste")],
            )
            .await;
            assert_ne!(st, 401, "{method} {path} must accept Bearer token");
        }
        // Query token also works.
        let (st, _, _) = raw_http(addr, "GET", "/api/devices?token=segredo-teste", &[]).await;
        assert_eq!(st, 200);
        // Ack with valid auth returns 200.
        let (st, _, _) = raw_http(
            addr,
            "POST",
            &format!("/api/alerts/{alert_id}/ack"),
            &[("Authorization", "Bearer segredo-teste")],
        )
        .await;
        assert_eq!(st, 200);

        // Dashboard WS requires auth and accepts header or query token.
        let err = connect_async(format!("{base_ws}/ws/dashboard"))
            .await
            .unwrap_err();
        assert_ws_unauthorized(err);
        let err = connect_async(format!("{base_ws}/ws/dashboard?token=errado"))
            .await
            .unwrap_err();
        assert_ws_unauthorized(err);

        let mut dash_req = format!("{base_ws}/ws/dashboard")
            .as_str()
            .into_client_request()
            .unwrap();
        dash_req.headers_mut().insert(
            AUTHORIZATION,
            HeaderValue::from_static("Bearer segredo-teste"),
        );
        let (mut dash_h, resp_h) = connect_async(dash_req).await.unwrap();
        assert_eq!(resp_h.status(), 101);
        let _ = dash_h.close(None).await;
        let (mut dash_q, resp_q) =
            connect_async(format!("{base_ws}/ws/dashboard?token=segredo-teste"))
                .await
                .unwrap();
        assert_eq!(resp_q.status(), 101);
        let _ = dash_q.close(None).await;

        // CORS must not allow arbitrary origins.
        for method in ["OPTIONS", "GET"] {
            let (_, head, _) = raw_http(
                addr,
                method,
                "/api/health",
                &[
                    ("Origin", "https://evil.example"),
                    ("Access-Control-Request-Method", "POST"),
                    ("Access-Control-Request-Headers", "authorization"),
                ],
            )
            .await;
            let lower = head.to_ascii_lowercase();
            assert!(
                !lower.contains("access-control-allow-origin: *"),
                "CORS must not return wildcard origin"
            );
            assert!(
                !lower.contains("evil.example"),
                "CORS must not reflect evil origin"
            );
        }

        let _ = agent_ws.close(None).await;
        server_task.abort();
    }

    #[tokio::test]
    async fn test_telemetry_before_register_is_ignored() {
        let storage = Storage::open_in_memory().unwrap();
        let state = AppState::new(
            storage,
            None,
            "/nonexistent/web/dist".into(),
            false,
            Arc::new(artha_common::ThreatIntelDb::empty()),
            false,
        );
        let router = build_router(Arc::clone(&state));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });

        let (mut ws, _) = connect_async(format!("ws://{addr}/ws/agent"))
            .await
            .unwrap();
        let batch = AgentMessage::Telemetry(batch_with_port_scan("ghost-pc"));
        ws.send(TMsg::Text(serde_json::to_string(&batch).unwrap().into()))
            .await
            .unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;

        assert!(state.list_devices().is_empty(), "no device must be created");
        assert!(
            state.list_connections(None).is_empty(),
            "no connections must be created"
        );
        assert!(
            state.list_alerts(None).is_empty(),
            "no alerts must be created"
        );

        let _ = ws.close(None).await;
        server_task.abort();
    }

    #[tokio::test]
    async fn test_telemetry_with_other_device_id_is_ignored() {
        let storage = Storage::open_in_memory().unwrap();
        let state = AppState::new(
            storage,
            None,
            "/nonexistent/web/dist".into(),
            false,
            Arc::new(artha_common::ThreatIntelDb::empty()),
            false,
        );
        let router = build_router(Arc::clone(&state));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });

        let (mut ws, _) = connect_async(format!("ws://{addr}/ws/agent"))
            .await
            .unwrap();
        let reg = AgentMessage::Register(test_device_info("real-pc"));
        ws.send(TMsg::Text(serde_json::to_string(&reg).unwrap().into()))
            .await
            .unwrap();
        for _ in 0..40 {
            if state.list_devices().iter().any(|d| d.id == "real-pc") {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        let bad = AgentMessage::Telemetry(batch_with_port_scan("other-pc"));
        ws.send(TMsg::Text(serde_json::to_string(&bad).unwrap().into()))
            .await
            .unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;

        let devices = state.list_devices();
        assert_eq!(devices.len(), 1, "only registered device must exist");
        assert_eq!(devices[0].id, "real-pc");
        assert!(state.list_connections(None).is_empty());
        assert!(state.list_alerts(None).is_empty());

        let _ = ws.close(None).await;
        server_task.abort();
    }

    #[tokio::test]
    async fn test_session_generation_prevents_old_close_from_marking_offline() {
        let storage = Storage::open_in_memory().unwrap();
        let state = AppState::new(
            storage,
            None,
            "/nonexistent/web/dist".into(),
            false,
            Arc::new(artha_common::ThreatIntelDb::empty()),
            false,
        );
        let router = build_router(Arc::clone(&state));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });

        let reg = AgentMessage::Register(test_device_info("multi-pc"));
        let reg_text = serde_json::to_string(&reg).unwrap();

        let (mut ws1, _) = connect_async(format!("ws://{addr}/ws/agent"))
            .await
            .unwrap();
        ws1.send(TMsg::Text(reg_text.clone().into())).await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(120)).await;

        let (mut ws2, _) = connect_async(format!("ws://{addr}/ws/agent"))
            .await
            .unwrap();
        ws2.send(TMsg::Text(reg_text.into())).await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(120)).await;

        // Closing the older connection must keep the device online.
        let _ = ws1.close(None).await;
        drop(ws1);
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        let devices = state.list_devices();
        assert_eq!(devices.len(), 1);
        assert!(
            devices[0].online,
            "old session close must not mark device offline"
        );

        // Closing the newest connection marks it offline.
        let _ = ws2.close(None).await;
        drop(ws2);
        let mut offline = false;
        for _ in 0..80 {
            if state
                .list_devices()
                .iter()
                .any(|d| d.id == "multi-pc" && !d.online)
            {
                offline = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        assert!(offline, "new session close must mark device offline");

        server_task.abort();
    }

    #[tokio::test]
    async fn ban_routes_auth_precedes_extractor_errors() {
        let state = AppState::new(
            Storage::open_in_memory().unwrap(),
            Some("segredo-teste".into()),
            "/nonexistent/web/dist".into(),
            false,
            Arc::new(artha_common::ThreatIntelDb::empty()),
            false,
        );
        let router = build_router(Arc::clone(&state));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        let json_headers = [("Content-Type", "application/json")];

        let (status, _, _) = raw_http(addr, "GET", "/api/bans?limit=notanumber", &[]).await;
        assert_eq!(status, 401);
        let (status, _, _) = raw_http(addr, "GET", "/api/bans?scope=bogus", &[]).await;
        assert_eq!(status, 401);
        let (status, _, _) =
            raw_http_with_body(addr, "POST", "/api/bans", &json_headers, "{bad json").await;
        assert_eq!(status, 401);
        let (status, _, _) = raw_http(addr, "POST", "/api/bans/203.0.113.90/unban", &[]).await;
        assert_eq!(status, 401);
        let (status, _, _) = raw_http(addr, "DELETE", "/api/bans/203.0.113.90", &[]).await;
        assert_eq!(status, 401);
        let (status, _, _) = raw_http(addr, "GET", "/api/bans/sync?since_version=bad", &[]).await;
        assert_eq!(status, 401);

        let (status, _, _) = raw_http(
            addr,
            "GET",
            "/api/bans?scope=bogus",
            &[("Authorization", "Bearer segredo-teste")],
        )
        .await;
        assert_eq!(status, 400);
        let (status, _, _) = raw_http(
            addr,
            "GET",
            "/api/bans/sync?exposure=bogus",
            &[("Authorization", "Bearer segredo-teste")],
        )
        .await;
        assert_eq!(status, 400);
        let (status, _, _) = raw_http(addr, "GET", "/api/bans?token=segredo-teste", &[]).await;
        assert_eq!(status, 200);
        server_task.abort();
    }

    #[tokio::test]
    async fn ban_storage_error_response_hides_sqlite_details() {
        let storage = Storage::open_in_memory().unwrap();
        let state = AppState::new(
            storage,
            Some("test-token".into()),
            "/nonexistent/web/dist".into(),
            false,
            Arc::new(artha_common::ThreatIntelDb::empty()),
            false,
        );
        state
            .storage
            .execute_sql_for_test("DROP TABLE network_bans")
            .unwrap();
        let router = build_router(Arc::clone(&state));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let (status, _, body) = raw_http_with_body(
            addr,
            "POST",
            "/api/bans",
            &[
                ("Authorization", "Bearer test-token"),
                ("Content-Type", "application/json"),
            ],
            r#"{"ip":"203.0.113.1","scope":"all_nodes","reason":"secret"}"#,
        )
        .await;
        assert_eq!(status, 500);
        assert_eq!(body, r#"{"error":"erro interno de armazenamento"}"#);
        server.abort();
    }

    #[tokio::test]
    async fn ban_api_create_list_unban_and_sync() {
        use serde_json::Value;

        let state = AppState::new(
            Storage::open_in_memory().unwrap(),
            None,
            "/nonexistent/web/dist".into(),
            false,
            Arc::new(artha_common::ThreatIntelDb::empty()),
            false,
        );
        state
            .set_ip_allowlist("198.51.100.201", true, None)
            .unwrap();
        let router = build_router(Arc::clone(&state));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        let json_headers = [("Content-Type", "application/json")];

        // 200 criação manual.
        let (status, _, body) = raw_http_with_body(
            addr,
            "POST",
            "/api/bans",
            &json_headers,
            r#"{"ip":"203.0.113.201","scope":"public_nodes","duration_secs":300,"reason":"scan"}"#,
        )
        .await;
        assert_eq!(status, 200);
        let ban: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(ban["ip"], "203.0.113.201");
        assert_eq!(ban["scope"], "public_nodes");
        assert_eq!(ban["source"], "manual");
        assert_eq!(ban["active"], true);
        assert_eq!(ban["version"], 1);

        // Outro ban de escopo AllNodes para testar filtro de sync.
        let (status, _, _) = raw_http_with_body(
            addr,
            "POST",
            "/api/bans",
            &json_headers,
            r#"{"ip":"203.0.113.202","scope":"all_nodes","reason":"global"}"#,
        )
        .await;
        assert_eq!(status, 200);

        // 400: IP inválido, loopback, escopo inválido, JSON malformado.
        let (status, _, _) = raw_http_with_body(
            addr,
            "POST",
            "/api/bans",
            &json_headers,
            r#"{"ip":"not-an-ip","scope":"all_nodes","reason":"x"}"#,
        )
        .await;
        assert_eq!(status, 400);
        let (status, _, _) = raw_http_with_body(
            addr,
            "POST",
            "/api/bans",
            &json_headers,
            r#"{"ip":"127.0.0.1","scope":"all_nodes","reason":"x"}"#,
        )
        .await;
        assert_eq!(status, 400);
        let (status, _, _) = raw_http_with_body(
            addr,
            "POST",
            "/api/bans",
            &json_headers,
            r#"{"ip":"203.0.113.203","scope":"bogus","reason":"x"}"#,
        )
        .await;
        assert_eq!(status, 400);
        let (status, _, _) =
            raw_http_with_body(addr, "POST", "/api/bans", &json_headers, "{bad").await;
        assert_eq!(status, 400);

        // 409: IP em allowlist.
        let (status, _, _) = raw_http_with_body(
            addr,
            "POST",
            "/api/bans",
            &json_headers,
            r#"{"ip":"198.51.100.201","scope":"all_nodes","reason":"x"}"#,
        )
        .await;
        assert_eq!(status, 409);

        // Listagem e filtro por escopo.
        let (status, _, body) = raw_http(addr, "GET", "/api/bans", &[]).await;
        assert_eq!(status, 200);
        let list: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(list.as_array().unwrap().len(), 2);
        let (status, _, body) = raw_http(
            addr,
            "GET",
            "/api/bans?scope=public_nodes&active_only=true",
            &[],
        )
        .await;
        assert_eq!(status, 200);
        let list: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(list.as_array().unwrap().len(), 1);
        assert_eq!(list[0]["ip"], "203.0.113.201");

        // Sync: public recebe PublicNodes + AllNodes; private só AllNodes.
        let (status, _, body) = raw_http(addr, "GET", "/api/bans/sync?exposure=public", &[]).await;
        assert_eq!(status, 200);
        let delta: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(delta["version"], 2);
        assert_eq!(delta["bans"].as_array().unwrap().len(), 2);
        let (status, _, body) = raw_http(
            addr,
            "GET",
            "/api/bans/sync?exposure=private&since_version=1",
            &[],
        )
        .await;
        assert_eq!(status, 200);
        let delta: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(delta["bans"].as_array().unwrap().len(), 1);
        assert_eq!(delta["bans"][0]["ip"], "203.0.113.202");

        // DELETE e POST unban: 200 e 404 para IP sem ban.
        let (status, _, body) = raw_http(addr, "DELETE", "/api/bans/203.0.113.201", &[]).await;
        assert_eq!(status, 200);
        let revoked: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(revoked["active"], false);
        assert_eq!(revoked["version"], 3);
        let (status, _, _) = raw_http(addr, "DELETE", "/api/bans/203.0.113.250", &[]).await;
        assert_eq!(status, 404);
        let (status, _, body) = raw_http(addr, "POST", "/api/bans/203.0.113.202/unban", &[]).await;
        assert_eq!(status, 200);
        let revoked: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(revoked["active"], false);
        let (status, _, _) = raw_http(addr, "POST", "/api/bans/203.0.113.251/unban", &[]).await;
        assert_eq!(status, 404);
        let (status, _, _) = raw_http(addr, "POST", "/api/bans/not-an-ip/unban", &[]).await;
        assert_eq!(status, 400);
        server_task.abort();
    }

    #[tokio::test]
    async fn ws_ban_sync_pushes_only_to_matching_exposure() {
        let state = AppState::new(
            Storage::open_in_memory().unwrap(),
            None,
            "/nonexistent/web/dist".into(),
            false,
            Arc::new(artha_common::ThreatIntelDb::empty()),
            false,
        );
        let router = build_router(Arc::clone(&state));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        let base_ws = format!("ws://{addr}");

        let mut pub_dev = test_device_info("public-pc");
        pub_dev.exposure = NodeExposure::Public;
        let mut priv_dev = test_device_info("private-pc");
        priv_dev.exposure = NodeExposure::Private;

        let (mut pub_ws, _) = connect_async(format!("{base_ws}/ws/agent")).await.unwrap();
        pub_ws
            .send(TMsg::Text(
                serde_json::to_string(&AgentMessage::Register(pub_dev.clone()))
                    .unwrap()
                    .into(),
            ))
            .await
            .unwrap();
        let (mut priv_ws, _) = connect_async(format!("{base_ws}/ws/agent")).await.unwrap();
        priv_ws
            .send(TMsg::Text(
                serde_json::to_string(&AgentMessage::Register(priv_dev.clone()))
                    .unwrap()
                    .into(),
            ))
            .await
            .unwrap();
        for _ in 0..80 {
            if state.list_devices().len() == 2 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }

        state
            .create_manual_ban("203.0.113.210", BanScope::PublicNodes, Some(300), "scan")
            .unwrap();

        let msg = tokio::time::timeout(std::time::Duration::from_secs(2), pub_ws.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let parsed: HubMessage = serde_json::from_str(msg.into_text().unwrap().as_str()).unwrap();
        match parsed {
            HubMessage::BanSync(delta) => {
                assert_eq!(delta.bans.len(), 1);
                assert_eq!(delta.bans[0].ip, "203.0.113.210");
                assert_eq!(delta.bans[0].scope, BanScope::PublicNodes);
            }
        }

        // Agente privado não recebe ban de escopo PublicNodes.
        let private_msg =
            tokio::time::timeout(std::time::Duration::from_millis(250), priv_ws.next()).await;
        assert!(
            private_msg.is_err(),
            "private agent must not receive public ban"
        );

        // BanSyncRequest com device_id divergente é ignorado.
        let spoof = AgentMessage::BanSyncRequest {
            device_id: "other-pc".into(),
            since_version: 0,
        };
        pub_ws
            .send(TMsg::Text(serde_json::to_string(&spoof).unwrap().into()))
            .await
            .unwrap();
        let spoof_reply =
            tokio::time::timeout(std::time::Duration::from_millis(250), pub_ws.next()).await;
        assert!(
            spoof_reply.is_err(),
            "spoofed BanSyncRequest must be ignored"
        );

        // Com o device_id correto recebe o delta solicitado.
        let request = AgentMessage::BanSyncRequest {
            device_id: "public-pc".into(),
            since_version: 0,
        };
        pub_ws
            .send(TMsg::Text(serde_json::to_string(&request).unwrap().into()))
            .await
            .unwrap();
        let msg = tokio::time::timeout(std::time::Duration::from_secs(2), pub_ws.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let parsed: HubMessage = serde_json::from_str(msg.into_text().unwrap().as_str()).unwrap();
        match parsed {
            HubMessage::BanSync(delta) => {
                assert_eq!(delta.bans.len(), 1);
                assert_eq!(delta.version, 1);
            }
        }

        state
            .create_manual_ban("203.0.113.211", BanScope::AllNodes, None, "scan")
            .unwrap();
        let first_private = tokio::time::timeout(std::time::Duration::from_secs(2), priv_ws.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let first_private: HubMessage =
            serde_json::from_str(first_private.into_text().unwrap().as_str()).unwrap();
        assert!(
            matches!(first_private, HubMessage::BanSync(ref delta) if delta.bans.iter().any(|ban| ban.ip == "203.0.113.211"))
        );
        state
            .create_manual_ban("203.0.113.211", BanScope::PublicNodes, None, "scan")
            .unwrap();
        let revoke = tokio::time::timeout(std::time::Duration::from_secs(2), priv_ws.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let revoke: HubMessage =
            serde_json::from_str(revoke.into_text().unwrap().as_str()).unwrap();
        assert!(
            matches!(revoke, HubMessage::BanSync(ref delta) if delta.revoked_ips == vec!["203.0.113.211"])
        );

        let spoofed_report = AgentMessage::LocalBlockReport {
            device_id: "other-device".into(),
            ip: "203.0.113.212".into(),
            duration_secs: 60,
            reason: "spoof".into(),
            timestamp: chrono::Utc::now(),
        };
        pub_ws
            .send(TMsg::Text(
                serde_json::to_string(&spoofed_report).unwrap().into(),
            ))
            .await
            .unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert!(state
            .list_bans(false, None, None)
            .iter()
            .all(|ban| ban.ip != "203.0.113.212"));
        let valid_report = AgentMessage::LocalBlockReport {
            device_id: "public-pc".into(),
            ip: "203.0.113.212".into(),
            duration_secs: 60,
            reason: "local block".into(),
            timestamp: chrono::Utc::now(),
        };
        pub_ws
            .send(TMsg::Text(
                serde_json::to_string(&valid_report).unwrap().into(),
            ))
            .await
            .unwrap();
        let pushed_report = tokio::time::timeout(std::time::Duration::from_secs(2), async {
            loop {
                let push = pub_ws.next().await.unwrap().unwrap();
                let push: HubMessage = serde_json::from_str(push.into_text().unwrap().as_str()).unwrap();
                if matches!(push, HubMessage::BanSync(ref delta) if delta.bans.iter().any(|ban| ban.ip == "203.0.113.212")) {
                    break;
                }
            }
        }).await;
        assert!(pushed_report.is_ok());

        let event = state
            .list_bans(false, None, None)
            .into_iter()
            .find(|ban| ban.ip == "203.0.113.212")
            .unwrap();
        for _ in 0..257 {
            let _ = state.ban_tx.send(event.clone());
        }
        let lagged_ban = state
            .create_manual_ban("203.0.113.213", BanScope::PublicNodes, None, "after lag")
            .unwrap();
        let recovered = tokio::time::timeout(std::time::Duration::from_secs(2), async {
            loop {
                let message = pub_ws.next().await.unwrap().unwrap();
                let parsed: HubMessage =
                    serde_json::from_str(message.into_text().unwrap().as_str()).unwrap();
                let HubMessage::BanSync(delta) = parsed;
                if delta.bans.iter().any(|ban| ban.ip == "203.0.113.213") {
                    break delta;
                }
            }
        })
        .await
        .unwrap();
        assert_eq!(recovered.version, lagged_ban.version);

        let _ = pub_ws.close(None).await;
        let _ = priv_ws.close(None).await;
        server_task.abort();
    }
}
