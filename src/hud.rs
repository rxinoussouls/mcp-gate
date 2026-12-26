use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use axum::body::Bytes;
use axum::extract::{Path, Query, Request, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::broadcast;
use tokio::task::JoinHandle;
use tokio_stream::StreamExt as _;
use tokio_stream::wrappers::BroadcastStream;
use tokio_stream::wrappers::errors::BroadcastStreamRecvError;
use tracing::error;
use uuid::Uuid;

use crate::firewall::FirewallEngine;
use crate::mcp_server::McpGateServer;
use crate::storage::Storage;
use crate::types::HudEvent;
use crate::upstream::UpstreamManager;

const HUD_HTML: &str = include_str!("../assets/hud.html");
const TOKEN_META_PLACEHOLDER: &str = "<!--MCP_GATE_TOKEN_META-->";
pub const AUTH_HEADER_NAME: &str = "x-mcp-gate-token";

pub struct HudState {
    pub server: Arc<McpGateServer>,
    pub storage: Arc<Storage>,
    pub upstream: Arc<UpstreamManager>,
    pub firewall: Arc<FirewallEngine>,
    pub events_tx: broadcast::Sender<HudEvent>,
    pub auth_token: String,
}

impl HudState {
    pub fn new(
        server: Arc<McpGateServer>,
        storage: Arc<Storage>,
        upstream: Arc<UpstreamManager>,
        firewall: Arc<FirewallEngine>,
        events_tx: broadcast::Sender<HudEvent>,
    ) -> Self {
        Self {
            server,
            storage,
            upstream,
            firewall,
            events_tx,
            auth_token: Uuid::new_v4().simple().to_string(),
        }
    }

    pub fn auth_token(&self) -> &str {
        &self.auth_token
    }
}

#[derive(Debug, Deserialize)]
struct FoldedQuery {
    q: Option<String>,
    offset: Option<usize>,
    limit: Option<usize>,
}

pub fn build_router(state: Arc<HudState>) -> Router {
    let api_router = Router::new()
        .route("/state", get(get_state))
        .route("/events", get(get_events))
        .route("/approvals/{id}/approve", post(post_approve))
        .route("/approvals/{id}/deny", post(post_deny))
        .route("/servers/{name}/restart", post(post_restart_server))
        .route("/pins/{server}/{tool}/approve", post(post_approve_pin))
        .route("/folded/{fold_id}", get(get_folded))
        .layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            require_api_auth,
        ));

    let mcp_router =
        Router::new()
            .route("/mcp", post(post_mcp))
            .layer(middleware::from_fn_with_state(
                Arc::clone(&state),
                require_mcp_auth,
            ));

    Router::new()
        .route("/", get(get_index))
        .merge(mcp_router)
        .nest("/api", api_router)
        .layer(middleware::from_fn(require_loopback_host))
        .with_state(state)
}

pub async fn spawn_hud(bind: &str, state: Arc<HudState>) -> Result<SocketAddr> {
    let (addr, _handle) = spawn_hud_with_handle(bind, state).await?;
    Ok(addr)
}

pub async fn spawn_hud_with_handle(
    bind: &str,
    state: Arc<HudState>,
) -> Result<(SocketAddr, JoinHandle<()>)> {
    let listener = tokio::net::TcpListener::bind(bind)
        .await
        .with_context(|| format!("failed to bind HUD server on '{bind}'"))?;
    let addr = listener
        .local_addr()
        .context("failed to determine bound HUD socket address")?;
    let app = build_router(state);

    let handle = tokio::spawn(async move {
        if let Err(err) = axum::serve(listener, app).await {
            error!(error = %err, "HUD HTTP server terminated with error");
        }
    });

    Ok((addr, handle))
}

fn forbidden_json() -> Response {
    (StatusCode::FORBIDDEN, Json(json!({ "error": "forbidden" }))).into_response()
}

fn is_loopback_host(raw: &str) -> bool {
    let host = raw.trim().to_ascii_lowercase();
    if host.is_empty()
        || host
            .bytes()
            .any(|b| b.is_ascii_whitespace() || matches!(b, b'/' | b'\\' | b'@' | b'?' | b'#'))
    {
        return false;
    }

    if host == "[::1]" {
        return true;
    }
    if let Some(port) = host.strip_prefix("[::1]:") {
        return !port.is_empty() && port.parse::<u16>().is_ok();
    }

    match host.split_once(':') {
        None => host == "127.0.0.1" || host == "localhost",
        Some((name, port)) => {
            (name == "127.0.0.1" || name == "localhost")
                && !port.is_empty()
                && port.parse::<u16>().is_ok()
        }
    }
}

fn is_loopback_origin(raw: &str) -> bool {
    let trimmed = raw.trim();
    let lower = trimmed.to_ascii_lowercase();
    let Some(rest) = lower.strip_prefix("http://") else {
        return false;
    };
    is_loopback_host(rest)
}

// Constant-time compare avoids leaking API token prefix timing.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn extract_query_token(query: Option<&str>) -> Option<&str> {
    let q = query?;
    for pair in q.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k == "token"
            && !v.is_empty()
        {
            return Some(v);
        }
    }
    None
}

async fn require_loopback_host(req: Request, next: Next) -> Response {
    let host_ok = req
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .is_some_and(is_loopback_host);

    if !host_ok {
        return forbidden_json();
    }

    next.run(req).await
}

async fn require_api_auth(
    State(state): State<Arc<HudState>>,
    req: Request,
    next: Next,
) -> Response {
    if let Some(origin_val) = req.headers().get(header::ORIGIN) {
        let origin_ok = origin_val.to_str().ok().is_some_and(is_loopback_origin);
        if !origin_ok {
            return forbidden_json();
        }
    }

    let expected = state.auth_token.as_bytes();
    let header_token = req
        .headers()
        .get(AUTH_HEADER_NAME)
        .and_then(|v| v.to_str().ok())
        .map(str::trim);

    let mut authorized = header_token.is_some_and(|tok| constant_time_eq(tok.as_bytes(), expected));

    if !authorized
        && matches!(req.uri().path(), "/events" | "/api/events")
        && let Some(q_tok) = extract_query_token(req.uri().query())
    {
        authorized = constant_time_eq(q_tok.as_bytes(), expected);
    }

    if !authorized {
        return forbidden_json();
    }

    next.run(req).await
}

async fn require_mcp_auth(
    State(state): State<Arc<HudState>>,
    req: Request,
    next: Next,
) -> Response {
    // Native local MCP clients omit Origin and talk over loopback Host directly.
    // Any browser request carrying Origin must come from loopback AND present the session token.
    if let Some(origin_val) = req.headers().get(header::ORIGIN) {
        let origin_ok = origin_val.to_str().ok().is_some_and(is_loopback_origin);
        if !origin_ok {
            return forbidden_json();
        }
        let expected = state.auth_token.as_bytes();
        let header_token = req
            .headers()
            .get(AUTH_HEADER_NAME)
            .and_then(|v| v.to_str().ok())
            .map(str::trim);
        let authorized = header_token.is_some_and(|tok| constant_time_eq(tok.as_bytes(), expected));
        if !authorized {
            return forbidden_json();
        }
    }

    next.run(req).await
}

async fn post_mcp(State(state): State<Arc<HudState>>, body: Bytes) -> Response {
    let payload: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(err) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "jsonrpc": "2.0",
                    "id": null,
                    "error": {
                        "code": -32700,
                        "message": format!("parse error: {err}")
                    }
                })),
            )
                .into_response();
        }
    };

    if let Value::Array(items) = payload {
        if items.is_empty() {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "jsonrpc": "2.0",
                    "id": null,
                    "error": {
                        "code": -32600,
                        "message": "invalid request: empty batch"
                    }
                })),
            )
                .into_response();
        }
        let mut responses = Vec::new();
        for item in items {
            if let Some(resp) = state.server.handle_jsonrpc(item).await {
                responses.push(resp);
            }
        }
        return if responses.is_empty() {
            StatusCode::ACCEPTED.into_response()
        } else {
            (StatusCode::OK, Json(Value::Array(responses))).into_response()
        };
    }

    match state.server.handle_jsonrpc(payload).await {
        Some(resp) => (StatusCode::OK, Json(resp)).into_response(),
        None => StatusCode::ACCEPTED.into_response(),
    }
}

fn escape_html_attr(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

async fn get_index(State(state): State<Arc<HudState>>) -> impl IntoResponse {
    let token_meta = format!(
        r#"<meta name="mcp-gate-token" content="{}">"#,
        escape_html_attr(&state.auth_token)
    );
    let body = HUD_HTML.replacen(TOKEN_META_PLACEHOLDER, &token_meta, 1);

    let mut resp = Html(body).into_response();
    let headers = resp.headers_mut();
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'self' 'unsafe-inline'; frame-ancestors 'none'"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

async fn get_state(State(state): State<Arc<HudState>>) -> impl IntoResponse {
    let metrics = state.server.metrics();
    let servers = state.upstream.health_snapshot();
    let tools = state.upstream.all_tools();
    let pending = state.firewall.list_pending();
    let audit = match state.storage.list_audit(100) {
        Ok(rows) => rows,
        Err(err) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": format!("failed to read audit log: {err}") })),
            );
        }
    };
    let folded = match state.storage.list_folded(50) {
        Ok(rows) => rows,
        Err(err) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": format!("failed to read folded payloads: {err}") })),
            );
        }
    };

    (
        StatusCode::OK,
        Json(json!({
            "metrics": metrics,
            "servers": servers,
            "tools": tools,
            "pending": pending,
            "audit": audit,
            "folded": folded,
        })),
    )
}

async fn get_events(
    State(state): State<Arc<HudState>>,
) -> Sse<impl tokio_stream::Stream<Item = std::result::Result<Event, Infallible>>> {
    let rx = state.events_tx.subscribe();
    let stream = BroadcastStream::new(rx).map(|item| {
        let ev = match item {
            Ok(hud_event) => {
                let data = serde_json::to_string(&hud_event)
                    .unwrap_or_else(|_| r#"{"type":"resync"}"#.to_string());
                Event::default().data(data)
            }
            Err(BroadcastStreamRecvError::Lagged(skipped)) => {
                Event::default().data(json!({ "type": "resync", "skipped": skipped }).to_string())
            }
        };
        Ok::<Event, Infallible>(ev)
    });

    Sse::new(stream).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(15))
            .text("keep-alive"),
    )
}

async fn post_approve(State(state): State<Arc<HudState>>, Path(id): Path<String>) -> Json<Value> {
    let ok = state.firewall.resolve_approval(&id, true);
    Json(json!({ "ok": ok }))
}

async fn post_deny(State(state): State<Arc<HudState>>, Path(id): Path<String>) -> Json<Value> {
    let ok = state.firewall.resolve_approval(&id, false);
    Json(json!({ "ok": ok }))
}

async fn post_restart_server(
    State(state): State<Arc<HudState>>,
    Path(name): Path<String>,
) -> impl IntoResponse {
    match state.upstream.restart_server(&name).await {
        Ok(health) => (StatusCode::OK, Json(json!(health))),
        Err(err) => {
            let msg = format!("{err:#}");
            let status = if msg.contains("unknown upstream server") {
                StatusCode::NOT_FOUND
            } else {
                StatusCode::INTERNAL_SERVER_ERROR
            };
            (status, Json(json!({ "error": msg })))
        }
    }
}

async fn post_approve_pin(
    State(state): State<Arc<HudState>>,
    Path((server, tool)): Path<(String, String)>,
) -> impl IntoResponse {
    match state.upstream.approve_rug_pull(&server, &tool) {
        Ok(ok) => (StatusCode::OK, Json(json!({ "ok": ok }))),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "ok": false, "error": format!("{err:#}") })),
        ),
    }
}

async fn get_folded(
    State(state): State<Arc<HudState>>,
    Path(fold_id): Path<String>,
    Query(query): Query<FoldedQuery>,
) -> impl IntoResponse {
    let payload = match state.storage.get_folded(&fold_id) {
        Ok(Some(p)) => p,
        Ok(None) => {
            return (
                StatusCode::NOT_FOUND,
                Json(json!({ "error": format!("folded payload '{}' not found", fold_id) })),
            );
        }
        Err(err) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": format!("failed to fetch folded payload: {err}") })),
            );
        }
    };

    let q_str = query.q.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let offset = query.offset.unwrap_or(0);
    let limit = query.limit.unwrap_or(50).clamp(1, 200);

    match state.storage.recall_folded(&fold_id, q_str, offset, limit) {
        Ok(chunks) => (
            StatusCode::OK,
            Json(json!({
                "payload": payload,
                "chunks": chunks,
            })),
        ),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("failed to recall folded chunks: {err}") })),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path as StdPath;

    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpStream;

    use crate::config::GateConfig;
    use crate::types::{ApprovalResolution, FoldChunk};

    async fn http_request_raw(
        addr: SocketAddr,
        method: &str,
        path: &str,
        host: &str,
        extra_headers: &[(&str, &str)],
    ) -> (u16, String, String) {
        let mut stream = TcpStream::connect(addr).await.expect("connect hud");
        let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n");
        for (k, v) in extra_headers {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        req.push_str("Content-Length: 0\r\n\r\n");
        stream.write_all(req.as_bytes()).await.expect("write req");

        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).await.expect("read resp");
        let raw = String::from_utf8_lossy(&buf).to_string();
        let (head, body) = raw.split_once("\r\n\r\n").expect("valid http response");
        let status: u16 = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse().ok())
            .expect("http status code");
        (status, head.to_string(), body.to_string())
    }

    async fn http_request_auth(
        addr: SocketAddr,
        method: &str,
        path: &str,
        token: &str,
    ) -> (u16, String) {
        let host = addr.to_string();
        let (status, _, body) =
            http_request_raw(addr, method, path, &host, &[("X-MCP-Gate-Token", token)]).await;
        (status, body)
    }

    async fn build_test_hud() -> (SocketAddr, Arc<HudState>) {
        let cfg = GateConfig::default();
        let storage = Arc::new(Storage::open(StdPath::new(":memory:")).expect("in-memory db"));
        let (events_tx, _rx) = broadcast::channel(64);
        let upstream =
            UpstreamManager::start_all(&cfg, Arc::clone(&storage), events_tx.clone()).await;
        let firewall = Arc::new(
            FirewallEngine::new(cfg.firewall.clone(), 10, events_tx.clone()).expect("firewall"),
        );
        let server = McpGateServer::new(
            cfg,
            Arc::clone(&storage),
            Arc::clone(&upstream),
            Arc::clone(&firewall),
            events_tx.clone(),
        );
        let state = Arc::new(HudState::new(
            server, storage, upstream, firewall, events_tx,
        ));
        let addr = spawn_hud("127.0.0.1:0", Arc::clone(&state))
            .await
            .expect("spawn hud");
        (addr, state)
    }

    #[tokio::test]
    async fn hud_endpoints_work_end_to_end() {
        let (addr, state) = build_test_hud().await;
        let token = state.auth_token();
        let host = addr.to_string();

        let (status, head, html) = http_request_raw(addr, "GET", "/", &host, &[]).await;
        assert_eq!(status, 200);
        assert!(html.contains("MCP-GATE"));
        assert!(html.contains(&format!(
            r#"<meta name="mcp-gate-token" content="{token}">"#
        )));
        let head_lower = head.to_ascii_lowercase();
        assert!(head_lower.contains("x-frame-options: deny"));
        assert!(head_lower.contains("frame-ancestors 'none'"));
        assert!(head_lower.contains("x-content-type-options: nosniff"));

        let (status, body) = http_request_auth(addr, "GET", "/api/state", token).await;
        assert_eq!(status, 200);
        let json_state: Value = serde_json::from_str(&body).expect("valid state json");
        assert_eq!(json_state["metrics"]["exposed_meta_tools"], 4);
        assert!(json_state["servers"].is_array());
        assert!(json_state["tools"].is_array());
        assert!(json_state["pending"].is_array());
        assert!(json_state["audit"].is_array());
        assert!(json_state["folded"].is_array());

        let fw_approve = Arc::clone(&state.firewall);
        let approval_task = tokio::spawn(async move {
            fw_approve
                .request_approval(
                    "shell",
                    "exec",
                    json!({ "cmd": "ls" }),
                    "requires review".to_string(),
                    vec![],
                    false,
                )
                .await
        });

        let pending_id = loop {
            let list = state.firewall.list_pending();
            if let Some(first) = list.first() {
                break first.id.clone();
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        };

        let (status, body) = http_request_auth(
            addr,
            "POST",
            &format!("/api/approvals/{pending_id}/approve"),
            token,
        )
        .await;
        assert_eq!(status, 200);
        let res: Value = serde_json::from_str(&body).expect("approve json");
        assert_eq!(res["ok"], true);
        assert_eq!(
            approval_task.await.expect("join"),
            ApprovalResolution::Approved
        );

        let (status, body) =
            http_request_auth(addr, "POST", "/api/approvals/nonexistent/deny", token).await;
        assert_eq!(status, 200);
        let res: Value = serde_json::from_str(&body).expect("deny json");
        assert_eq!(res["ok"], false);

        let (status, _) =
            http_request_auth(addr, "POST", "/api/servers/missing/restart", token).await;
        assert_eq!(status, 404);

        let (status, body) =
            http_request_auth(addr, "POST", "/api/pins/srv/tool/approve", token).await;
        assert_eq!(status, 200);
        let res: Value = serde_json::from_str(&body).expect("pin json");
        assert_eq!(res["ok"], false);

        let folded = state
            .storage
            .store_folded(
                "logs",
                "read_logs",
                4096,
                0,
                "preview",
                &[
                    FoldChunk {
                        chunk_index: 0,
                        content: "alpha normal boot line".to_string(),
                        byte_offset: 0,
                    },
                    FoldChunk {
                        chunk_index: 1,
                        content: "critical kernel panic in shard 7".to_string(),
                        byte_offset: 22,
                    },
                ],
            )
            .expect("store folded");

        let (status, body) = http_request_auth(
            addr,
            "GET",
            &format!("/api/folded/{}?q=panic", folded.fold_id),
            token,
        )
        .await;
        assert_eq!(status, 200);
        let res: Value = serde_json::from_str(&body).expect("folded json");
        assert_eq!(res["payload"]["fold_id"], folded.fold_id);
        let chunks = res["chunks"].as_array().expect("chunks array");
        assert_eq!(chunks.len(), 1);
        assert_eq!(chunks[0]["chunk_index"], 1);

        let (status, _) = http_request_auth(addr, "GET", "/api/folded/fold_missing", token).await;
        assert_eq!(status, 404);
    }

    #[tokio::test]
    async fn hud_blocks_csrf_missing_token_and_dns_rebinding() {
        let (addr, state) = build_test_hud().await;
        let token = state.auth_token();
        let host = addr.to_string();

        let (status, body) = http_request_raw(addr, "GET", "/api/state", &host, &[])
            .await
            .pipe_status_body();
        assert_eq!(status, 403);
        assert!(body.contains("forbidden"));

        let (status, _) = http_request_raw(
            addr,
            "POST",
            "/api/pins/srv/tool/approve",
            &host,
            &[("X-MCP-Gate-Token", "wrong-token")],
        )
        .await
        .pipe_status_body();
        assert_eq!(status, 403);

        let (status, _) = http_request_raw(addr, "GET", "/", "evil.com", &[])
            .await
            .pipe_status_body();
        assert_eq!(status, 403);

        let (status, _) = http_request_raw(
            addr,
            "GET",
            "/api/state",
            "evil.com:4770",
            &[("X-MCP-Gate-Token", token)],
        )
        .await
        .pipe_status_body();
        assert_eq!(status, 403);

        let (status, _) = http_request_raw(
            addr,
            "POST",
            "/api/pins/srv/tool/approve",
            &host,
            &[
                ("X-MCP-Gate-Token", token),
                ("Origin", "https://attacker.example"),
            ],
        )
        .await
        .pipe_status_body();
        assert_eq!(status, 403);

        let (status, _) = http_request_raw(
            addr,
            "GET",
            "/api/state",
            &host,
            &[
                ("X-MCP-Gate-Token", token),
                ("Origin", &format!("http://localhost:{}", addr.port())),
            ],
        )
        .await
        .pipe_status_body();
        assert_eq!(status, 200);

        let (status, _) = http_request_raw(
            addr,
            "GET",
            &format!("/api/state?token={token}"),
            &host,
            &[],
        )
        .await
        .pipe_status_body();
        assert_eq!(status, 403);
    }

    trait StatusBodyExt {
        fn pipe_status_body(self) -> (u16, String);
    }
    impl StatusBodyExt for (u16, String, String) {
        fn pipe_status_body(self) -> (u16, String) {
            (self.0, self.2)
        }
    }

    #[tokio::test]
    async fn sse_endpoint_streams_live_hud_events() {
        let (addr, state) = build_test_hud().await;
        let token = state.auth_token();

        let mut stream = TcpStream::connect(addr).await.expect("connect sse");
        let req = format!(
            "GET /api/events?token={token} HTTP/1.1\r\nHost: {addr}\r\nAccept: text/event-stream\r\n\r\n"
        );
        stream
            .write_all(req.as_bytes())
            .await
            .expect("write sse req");

        let mut reader = BufReader::new(stream);
        let mut status_line = String::new();
        reader
            .read_line(&mut status_line)
            .await
            .expect("read status line");
        assert!(
            status_line.contains("200"),
            "unexpected status: {status_line}"
        );

        loop {
            let mut header = String::new();
            reader.read_line(&mut header).await.expect("read header");
            if header == "\r\n" || header == "\n" || header.is_empty() {
                break;
            }
        }

        let _ = state.events_tx.send(HudEvent::ApprovalResolved {
            id: "test-123".to_string(),
            resolution: ApprovalResolution::Approved,
        });

        let mut got_event = false;
        let deadline = tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let mut line = String::new();
                let n = reader.read_line(&mut line).await.expect("read sse line");
                if n == 0 {
                    break;
                }
                if line.contains("test-123") && line.contains("approval_resolved") {
                    got_event = true;
                    break;
                }
            }
        })
        .await;

        assert!(deadline.is_ok(), "timed out waiting for SSE event");
        assert!(got_event, "did not observe broadcasted SSE event");
    }
}
