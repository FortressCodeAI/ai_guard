use ai_guard::{
    telemetry::emit_event,
    traps::{
        canaries::{is_canary_path, robots_txt_with_decoys},
        puzzle::build_maze_page,
    },
    ShieldStore,
};
use axum::{
    body::Body,
    extract::{ConnectInfo, Query, State},
    http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use serde::Deserialize;
use std::{
    net::{IpAddr, SocketAddr},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use subtle::ConstantTimeEq;

#[derive(Clone)]
struct AppState {
    store: ShieldStore,
    client: reqwest::Client,
    origin_url: String,
    origin_secret: String,
    admin_token: String,
    quarantine_ttl_secs: u64,
    burst_window_secs: u64,
    burst_limit: u64,
    trust_proxy_headers: bool,
}

#[derive(Deserialize)]
struct ControlRequest {
    reason: Option<String>,
}

#[derive(Deserialize)]
struct MazeQuery {
    cursor: Option<String>,
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn constant_time_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    ab.ct_eq(bb).into()
}

fn authorized_admin(headers: &HeaderMap, expected: &str) -> bool {
    if expected.is_empty() {
        return false;
    }
    let Some(auth) = headers.get("authorization").and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let Some(token) = auth.strip_prefix("Bearer ") else {
        return false;
    };
    constant_time_eq(token.trim(), expected)
}

fn resolve_client_ip(addr: SocketAddr, headers: &HeaderMap, trust_proxy: bool) -> String {
    if trust_proxy {
        if let Some(cf_ip) = headers
            .get("cf-connecting-ip")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<IpAddr>().ok())
        {
            return cf_ip.to_string();
        }
        if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
            if let Some(first) = xff.split(',').next() {
                if let Ok(ip) = first.trim().parse::<IpAddr>() {
                    return ip.to_string();
                }
            }
        }
    }
    addr.ip().to_string()
}

async fn shield_status(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if !authorized_admin(&headers, &state.admin_token) {
        return (StatusCode::UNAUTHORIZED, "unauthorized").into_response();
    }
    let now = now_secs();
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "lockdown": state.store.is_global_lockdown(),
            "active_quarantines": state.store.active_quarantine_count(now),
            "origin_configured": !state.origin_url.is_empty() && !state.origin_secret.is_empty(),
        })),
    )
        .into_response()
}

async fn shield_lockdown(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Option<Json<ControlRequest>>,
) -> Response {
    if !authorized_admin(&headers, &state.admin_token) {
        return (StatusCode::UNAUTHORIZED, "unauthorized").into_response();
    }
    if let Err(err) = state.store.set_global_lockdown(true) {
        return (StatusCode::INTERNAL_SERVER_ERROR, err.to_string()).into_response();
    }
    let reason = payload
        .and_then(|Json(p)| p.reason)
        .unwrap_or_else(|| "manual_kill_switch".into());
    emit_event("global_lockdown_enabled", "global", &reason);
    (
        StatusCode::OK,
        Json(serde_json::json!({ "lockdown": true, "reason": reason })),
    )
        .into_response()
}

async fn shield_unlock(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if !authorized_admin(&headers, &state.admin_token) {
        return (StatusCode::UNAUTHORIZED, "unauthorized").into_response();
    }
    if let Err(err) = state.store.set_global_lockdown(false) {
        return (StatusCode::INTERNAL_SERVER_ERROR, err.to_string()).into_response();
    }
    emit_event("global_lockdown_cleared", "global", "admin_unlock");
    (
        StatusCode::OK,
        Json(serde_json::json!({ "lockdown": false })),
    )
        .into_response()
}

fn maze_response(path: &str, cursor: Option<&str>, state_header: &str) -> Response {
    let maze = build_maze_page(path, cursor);
    (
        StatusCode::OK,
        [
            ("content-type", "application/json"),
            ("x-robots-tag", "noindex, nofollow"),
            ("x-shield-state", state_header),
        ],
        Json(maze),
    )
        .into_response()
}

async fn proxy_or_isolate(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    Query(query): Query<MazeQuery>,
    body: axum::body::Bytes,
) -> Response {
    let ip = resolve_client_ip(addr, &headers, state.trust_proxy_headers);
    let path = uri.path();

    if path == "/robots.txt" {
        return (
            StatusCode::OK,
            [("content-type", "text/plain; charset=utf-8")],
            robots_txt_with_decoys(),
        )
            .into_response();
    }

    // 1. Instant global isolation (zero origin/DB reachability)
    if state.store.is_global_lockdown() {
        emit_event("blocked_by_lockdown", &ip, path);
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            [("x-shield-state", "lockdown")],
            "origin isolated",
        )
            .into_response();
    }

    let now = now_secs();

    // 2. Existing quarantine -> immediate trap without touching origin
    if state.store.get_quarantine(&ip, now).is_some() {
        let _ = state.store.quarantine_ip(&ip, path, now + state.quarantine_ttl_secs);
        return maze_response(path, query.cursor.as_deref(), "quarantined");
    }

    // 3. Canary tripwire -> immediate quarantine + maze
    if is_canary_path(path) {
        let _ = state.store.quarantine_ip(&ip, path, now + state.quarantine_ttl_secs);
        emit_event("canary_quarantined", &ip, path);
        return maze_response(path, query.cursor.as_deref(), "isolated");
    }

    // 4. Burst anomaly detection -> auto-isolate aggressive scanners
    if let Ok((count, exceeded)) = state.store.record_and_check_burst(
        &ip,
        now,
        state.burst_window_secs,
        state.burst_limit,
    ) {
        if exceeded {
            let reason = format!("burst_exceeded:{count}:{}", path);
            let _ = state.store.quarantine_ip(&ip, &reason, now + state.quarantine_ttl_secs);
            emit_event("burst_quarantined", &ip, &reason);
            return maze_response(path, query.cursor.as_deref(), "burst_isolated");
        }
    }

    // 5. Fail closed if origin wiring is incomplete
    if state.origin_url.is_empty() || state.origin_secret.is_empty() {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "origin protection misconfigured",
        )
            .into_response();
    }

    let path_and_query = uri
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/");
    let target = format!("{}{}", state.origin_url.trim_end_matches('/'), path_and_query);

    let mut req = state.client.request(method, &target).body(body);
    if let Ok(secret_val) = HeaderValue::from_str(&state.origin_secret) {
        req = req.header(HeaderName::from_static("x-shield-token"), secret_val);
    }
    req = req.header(HeaderName::from_static("x-shield-client-ip"), &ip);

    for (name, value) in headers.iter() {
        let lower = name.as_str();
        if matches!(
            lower,
            "host" | "x-shield-token" | "x-shield-client-ip" | "connection" | "transfer-encoding"
        ) {
            continue;
        }
        req = req.header(name.clone(), value.clone());
    }

    match req.send().await {
        Ok(upstream) => {
            let status = StatusCode::from_u16(upstream.status().as_u16())
                .unwrap_or(StatusCode::BAD_GATEWAY);
            let resp_headers = upstream.headers().clone();
            let bytes = upstream.bytes().await.unwrap_or_default();

            let mut builder = Response::builder().status(status);
            for (name, value) in resp_headers.iter() {
                let lower = name.as_str();
                if matches!(lower, "transfer-encoding" | "connection") {
                    continue;
                }
                builder = builder.header(name.clone(), value.clone());
            }
            builder
                .body(Body::from(bytes))
                .unwrap_or_else(|_| StatusCode::BAD_GATEWAY.into_response())
        }
        Err(_) => (StatusCode::BAD_GATEWAY, "upstream unavailable").into_response(),
    }
}

async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
    emit_event("shield_shutdown", "server", "sigint_received");
}

#[tokio::main]
async fn main() {
    dotenvy::dotenv().ok();
    ai_guard::telemetry::init_logging();

    let bind_addr: SocketAddr = std::env::var("BIND_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:8080".into())
        .parse()
        .expect("invalid BIND_ADDR");
    let db_path = std::env::var("SHIELD_DB_PATH").unwrap_or_else(|_| "./shield.db".into());
    let store = ShieldStore::open(&db_path).expect("failed to initialize SQLite quarantine store");

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .connect_timeout(Duration::from_secs(5))
        .build()
        .expect("failed to build upstream HTTP client");

    let state = AppState {
        store,
        client,
        origin_url: std::env::var("ORIGIN_URL").unwrap_or_default(),
        origin_secret: std::env::var("ORIGIN_SHARED_SECRET").unwrap_or_default(),
        admin_token: std::env::var("LOCKDOWN_ADMIN_TOKEN").unwrap_or_default(),
        quarantine_ttl_secs: std::env::var("QUARANTINE_TTL_SECS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(86400),
        burst_window_secs: std::env::var("BURST_WINDOW_SECS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(10),
        burst_limit: std::env::var("BURST_LIMIT")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(60),
        trust_proxy_headers: std::env::var("TRUST_PROXY_HEADERS")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false),
    };

    let app = Router::new()
        .route("/_shield/status", get(shield_status))
        .route("/_shield/lockdown", post(shield_lockdown))
        .route("/_shield/unlock", post(shield_unlock))
        .route("/robots.txt", get(proxy_or_isolate))
        .fallback(proxy_or_isolate)
        .with_state(state);

    let listener = tokio::net::TcpListener::bind(bind_addr)
        .await
        .expect("failed to bind shield listener");

    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await
    .expect("shield server error");
}