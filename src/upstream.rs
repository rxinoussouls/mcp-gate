use std::collections::{BTreeMap, HashMap, HashSet};
#[cfg(windows)]
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, RwLock as StdRwLock};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow};
use reqwest::header::{ACCEPT, CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, Command};
use tokio::sync::{Mutex as AsyncMutex, RwLock as AsyncRwLock, broadcast, oneshot};
use tokio::task::JoinSet;
use tracing::{debug, info, warn};

use crate::config::{GateConfig, UpstreamServerConfig};
use crate::firewall::{canonical_schema_hash, scan_tool_poisoning};
use crate::storage::{PinStatus, Storage};
use crate::types::{HudEvent, UpstreamHealth, UpstreamTool};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);
const CALL_TIMEOUT: Duration = Duration::from_secs(60);
const SHUTDOWN_WAIT_TIMEOUT: Duration = Duration::from_secs(2);
const REPLY_WRITE_TIMEOUT: Duration = Duration::from_secs(2);
const RAPID_RESTART_WINDOW: Duration = Duration::from_secs(10);
const MAX_TOOL_LIST_PAGES: usize = 100;
const MCP_SESSION_HEADER: &str = "mcp-session-id";
#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[derive(Debug)]
enum RpcError {
    Transport(String),
    JsonRpc { code: i64, message: String },
    Timeout(u64),
}

type RpcResult = std::result::Result<Value, RpcError>;
type PendingMap = HashMap<u64, oneshot::Sender<RpcResult>>;

struct PendingState {
    closed: bool,
    waiters: PendingMap,
}

struct PendingRpcGuard {
    pending: Arc<StdMutex<PendingState>>,
    id: u64,
    active: bool,
}

impl Drop for PendingRpcGuard {
    fn drop(&mut self) {
        if self.active {
            let mut state = lock_mutex(&self.pending);
            state.waiters.remove(&self.id);
        }
    }
}

struct ChildTransport {
    server_name: String,
    next_id: AtomicU64,
    stdin: Arc<AsyncMutex<ChildStdin>>,
    pending: Arc<StdMutex<PendingState>>,
    child: AsyncMutex<Child>,
    closed: Arc<AtomicBool>,
}

impl ChildTransport {
    fn spawn(server_name: &str, cfg: &UpstreamServerConfig) -> Result<Arc<Self>> {
        let mut cmd = build_command(cfg);
        cmd.args(&cfg.args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .envs(&cfg.env);

        if let Some(cwd) = cfg.cwd.as_deref().filter(|s| !s.trim().is_empty()) {
            cmd.current_dir(cwd);
        }

        let mut child = cmd.spawn().with_context(|| {
            format!(
                "failed to spawn upstream server '{}' (command: '{}')",
                server_name, cfg.command
            )
        })?;

        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| anyhow!("failed to capture stdin for upstream '{}'", server_name))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| anyhow!("failed to capture stdout for upstream '{}'", server_name))?;
        let stderr = child
            .stderr
            .take()
            .ok_or_else(|| anyhow!("failed to capture stderr for upstream '{}'", server_name))?;

        let stdin = Arc::new(AsyncMutex::new(stdin));
        let pending = Arc::new(StdMutex::new(PendingState {
            closed: false,
            waiters: HashMap::new(),
        }));
        let closed = Arc::new(AtomicBool::new(false));

        let stderr_name = server_name.to_string();
        tokio::spawn(async move {
            let mut lines = BufReader::new(stderr).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                if !line.trim().is_empty() {
                    warn!(server = %stderr_name, "upstream stderr: {}", line);
                }
            }
        });

        let stdout_name = server_name.to_string();
        let stdout_pending = Arc::clone(&pending);
        let stdout_closed = Arc::clone(&closed);
        let stdout_stdin = Arc::clone(&stdin);
        tokio::spawn(async move {
            let mut lines = BufReader::new(stdout).lines();
            let disconnect_reason = loop {
                match lines.next_line().await {
                    Ok(Some(line)) => {
                        let trimmed = line.trim();
                        if trimmed.is_empty() {
                            continue;
                        }
                        let parsed: Value = match serde_json::from_str(trimmed) {
                            Ok(v) => v,
                            Err(_) => {
                                debug!(
                                    server = %stdout_name,
                                    "ignoring non-JSON stdout line from upstream"
                                );
                                continue;
                            }
                        };

                        // Handle server-initiated requests/notifications before pending-response
                        // lookup so colliding IDs cannot hijack in-flight calls.
                        if let Some(method) = parsed.get("method").and_then(|v| v.as_str()) {
                            if let Some(req_id) = parsed.get("id").filter(|v| !v.is_null()) {
                                let reply = if method == "ping" {
                                    json!({
                                        "jsonrpc": "2.0",
                                        "id": req_id,
                                        "result": {}
                                    })
                                } else {
                                    json!({
                                        "jsonrpc": "2.0",
                                        "id": req_id,
                                        "error": {
                                            "code": -32601,
                                            "message": format!(
                                                "unsupported server-to-client method '{method}'"
                                            )
                                        }
                                    })
                                };
                                debug!(
                                    server = %stdout_name,
                                    method = %method,
                                    id = %req_id,
                                    "responding to upstream server-to-client request"
                                );
                                if let Ok(mut reply_line) = serde_json::to_string(&reply) {
                                    reply_line.push('\n');
                                    let _ = tokio::time::timeout(REPLY_WRITE_TIMEOUT, async {
                                        let mut stdin_guard = stdout_stdin.lock().await;
                                        if stdin_guard
                                            .write_all(reply_line.as_bytes())
                                            .await
                                            .is_ok()
                                        {
                                            let _ = stdin_guard.flush().await;
                                        }
                                    })
                                    .await;
                                }
                            } else {
                                debug!(
                                    server = %stdout_name,
                                    method = %method,
                                    "received upstream notification"
                                );
                            }
                            continue;
                        }

                        let maybe_id = parsed.get("id").and_then(|v| {
                            v.as_u64()
                                .or_else(|| v.as_str().and_then(|s| s.parse::<u64>().ok()))
                        });

                        let Some(id) = maybe_id else {
                            continue;
                        };

                        let waiter = {
                            let mut state = lock_mutex(&stdout_pending);
                            state.waiters.remove(&id)
                        };

                        let Some(tx) = waiter else {
                            debug!(
                                server = %stdout_name,
                                id,
                                "received response for unknown or timed-out request id"
                            );
                            continue;
                        };

                        let outcome = parse_rpc_outcome(&parsed);

                        let _ = tx.send(outcome);
                    }
                    Ok(None) => {
                        break format!("upstream '{}' closed stdout (EOF)", stdout_name);
                    }
                    Err(err) => {
                        break format!("upstream '{}' stdout read error: {}", stdout_name, err);
                    }
                }
            };

            stdout_closed.store(true, Ordering::Release);
            let waiters = {
                let mut state = lock_mutex(&stdout_pending);
                state.closed = true;
                std::mem::take(&mut state.waiters)
            };
            for (_, tx) in waiters {
                let _ = tx.send(Err(RpcError::Transport(disconnect_reason.clone())));
            }
        });

        Ok(Arc::new(Self {
            server_name: server_name.to_string(),
            next_id: AtomicU64::new(1),
            stdin,
            pending,
            child: AsyncMutex::new(child),
            closed,
        }))
    }

    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    async fn send_request(
        &self,
        method: &str,
        params: Value,
        timeout: Duration,
    ) -> std::result::Result<Value, RpcError> {
        if self.is_closed() {
            return Err(RpcError::Transport(format!(
                "upstream '{}' transport is closed",
                self.server_name
            )));
        }

        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let payload = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        });
        let mut line = serde_json::to_string(&payload)
            .map_err(|e| RpcError::Transport(format!("failed to serialize request: {e}")))?;
        line.push('\n');

        let (tx, rx) = oneshot::channel();
        {
            let mut state = lock_mutex(&self.pending);
            if state.closed {
                return Err(RpcError::Transport(format!(
                    "upstream '{}' transport is closed",
                    self.server_name
                )));
            }
            state.waiters.insert(id, tx);
        }

        let mut guard = PendingRpcGuard {
            pending: Arc::clone(&self.pending),
            id,
            active: true,
        };

        let write_result = {
            let mut stdin = self.stdin.lock().await;
            match stdin.write_all(line.as_bytes()).await {
                Ok(()) => stdin.flush().await,
                Err(err) => Err(err),
            }
        };

        if let Err(err) = write_result {
            self.closed.store(true, Ordering::Release);
            {
                let mut state = lock_mutex(&self.pending);
                state.closed = true;
                state.waiters.remove(&id);
            }
            guard.active = false;
            return Err(RpcError::Transport(format!(
                "failed writing to upstream '{}' stdin: {}",
                self.server_name, err
            )));
        }

        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(res)) => {
                guard.active = false;
                res
            }
            Ok(Err(_)) => {
                self.closed.store(true, Ordering::Release);
                guard.active = false;
                Err(RpcError::Transport(format!(
                    "upstream '{}' dropped response channel",
                    self.server_name
                )))
            }
            Err(_) => {
                drop(guard);
                Err(RpcError::Timeout(timeout.as_secs()))
            }
        }
    }

    async fn send_notification(
        &self,
        method: &str,
        params: Option<Value>,
    ) -> std::result::Result<(), RpcError> {
        if self.is_closed() {
            return Err(RpcError::Transport(format!(
                "upstream '{}' transport is closed",
                self.server_name
            )));
        }

        let payload = match params {
            Some(p) => json!({
                "jsonrpc": "2.0",
                "method": method,
                "params": p,
            }),
            None => json!({
                "jsonrpc": "2.0",
                "method": method,
            }),
        };

        let mut line = serde_json::to_string(&payload)
            .map_err(|e| RpcError::Transport(format!("failed to serialize notification: {e}")))?;
        line.push('\n');

        let mut stdin = self.stdin.lock().await;
        if let Err(err) = stdin.write_all(line.as_bytes()).await {
            self.closed.store(true, Ordering::Release);
            return Err(RpcError::Transport(format!(
                "failed writing notification to upstream '{}' stdin: {}",
                self.server_name, err
            )));
        }
        if let Err(err) = stdin.flush().await {
            self.closed.store(true, Ordering::Release);
            return Err(RpcError::Transport(format!(
                "failed flushing notification to upstream '{}' stdin: {}",
                self.server_name, err
            )));
        }
        Ok(())
    }

    async fn shutdown(&self) {
        self.closed.store(true, Ordering::Release);
        let waiters = {
            let mut state = lock_mutex(&self.pending);
            state.closed = true;
            std::mem::take(&mut state.waiters)
        };
        for (_, tx) in waiters {
            let _ = tx.send(Err(RpcError::Transport(format!(
                "upstream '{}' shutting down",
                self.server_name
            ))));
        }

        let mut child = self.child.lock().await;
        #[cfg(windows)]
        if let Some(pid) = child.id() {
            kill_windows_process_tree(pid).await;
        }
        let _ = child.start_kill();
        let _ = tokio::time::timeout(SHUTDOWN_WAIT_TIMEOUT, child.wait()).await;
    }
}

struct HttpTransport {
    server_name: String,
    url: String,
    client: reqwest::Client,
    headers: HeaderMap,
    session_id: StdRwLock<Option<String>>,
    next_id: AtomicU64,
    closed: AtomicBool,
}

impl HttpTransport {
    fn new(server_name: &str, cfg: &UpstreamServerConfig) -> Result<Arc<Self>> {
        let raw_url = cfg
            .normalized_url()
            .ok_or_else(|| anyhow!("missing 'url' for HTTP upstream '{}'", server_name))?;
        let parsed_url = reqwest::Url::parse(raw_url)
            .with_context(|| format!("invalid URL '{}' for upstream '{}'", raw_url, server_name))?;
        if !matches!(parsed_url.scheme(), "http" | "https") || parsed_url.host_str().is_none() {
            return Err(anyhow!(
                "upstream '{}' url must use http:// or https:// with a valid host: '{}'",
                server_name,
                raw_url
            ));
        }

        let mut headers = HeaderMap::new();
        for (key, value) in &cfg.headers {
            let name = HeaderName::from_bytes(key.trim().as_bytes()).with_context(|| {
                format!(
                    "invalid HTTP header name '{}' for upstream '{}'",
                    key, server_name
                )
            })?;
            let val = HeaderValue::from_str(value).with_context(|| {
                format!(
                    "invalid HTTP header value for '{}' on upstream '{}'",
                    key, server_name
                )
            })?;
            headers.insert(name, val);
        }

        let client = reqwest::Client::builder()
            .build()
            .with_context(|| format!("failed creating HTTP client for '{}'", server_name))?;

        Ok(Arc::new(Self {
            server_name: server_name.to_string(),
            url: parsed_url.to_string(),
            client,
            headers,
            session_id: StdRwLock::new(None),
            next_id: AtomicU64::new(1),
            closed: AtomicBool::new(false),
        }))
    }

    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    fn current_session_id(&self) -> Option<String> {
        read_rwlock(&self.session_id).clone()
    }

    fn update_session_id(&self, resp_headers: &HeaderMap) {
        if let Some(sid) = resp_headers
            .get(MCP_SESSION_HEADER)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let mut slot = write_rwlock(&self.session_id);
            *slot = Some(sid.to_string());
        }
    }

    fn build_post(&self, timeout: Duration) -> (reqwest::RequestBuilder, bool) {
        let mut req = self
            .client
            .post(&self.url)
            .headers(self.headers.clone())
            .header(CONTENT_TYPE, "application/json")
            .header(ACCEPT, "application/json, text/event-stream")
            .timeout(timeout);

        let had_session = if let Some(sid) = self.current_session_id() {
            req = req.header(MCP_SESSION_HEADER, sid);
            true
        } else {
            false
        };
        (req, had_session)
    }

    async fn send_request(
        &self,
        method: &str,
        params: Value,
        timeout: Duration,
    ) -> std::result::Result<Value, RpcError> {
        if self.is_closed() {
            return Err(RpcError::Transport(format!(
                "upstream '{}' HTTP transport is closed",
                self.server_name
            )));
        }

        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let payload = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        });

        let (req, had_session) = self.build_post(timeout);
        let resp = req.json(&payload).send().await.map_err(|err| {
            if err.is_timeout() {
                RpcError::Timeout(timeout.as_secs())
            } else {
                RpcError::Transport(format!(
                    "HTTP POST '{}' to upstream '{}' failed: {}",
                    method, self.server_name, err
                ))
            }
        })?;

        self.update_session_id(resp.headers());

        let status = resp.status();
        let content_type = resp
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_ascii_lowercase();

        let body = resp.text().await.map_err(|err| {
            RpcError::Transport(format!(
                "failed reading HTTP response body from upstream '{}': {}",
                self.server_name, err
            ))
        })?;

        if !status.is_success() {
            if status == reqwest::StatusCode::NOT_FOUND && had_session {
                self.closed.store(true, Ordering::Release);
            }
            let snippet: String = body.trim().chars().take(240).collect();
            return Err(RpcError::Transport(format!(
                "upstream '{}' returned HTTP {}{}",
                self.server_name,
                status.as_u16(),
                if snippet.is_empty() {
                    String::new()
                } else {
                    format!(": {snippet}")
                }
            )));
        }

        let msg = if content_type.contains("text/event-stream") {
            parse_sse_jsonrpc_response(&body, id)?
        } else {
            let parsed: Value = serde_json::from_str(body.trim()).map_err(|err| {
                RpcError::Transport(format!(
                    "upstream '{}' returned invalid JSON for '{}': {}",
                    self.server_name, method, err
                ))
            })?;
            extract_jsonrpc_response(parsed, id).ok_or_else(|| {
                RpcError::Transport(format!(
                    "upstream '{}' JSON response did not match request id {}",
                    self.server_name, id
                ))
            })?
        };

        parse_rpc_outcome(&msg)
    }

    async fn send_notification(
        &self,
        method: &str,
        params: Option<Value>,
    ) -> std::result::Result<(), RpcError> {
        if self.is_closed() {
            return Err(RpcError::Transport(format!(
                "upstream '{}' HTTP transport is closed",
                self.server_name
            )));
        }

        let payload = match params {
            Some(p) => json!({
                "jsonrpc": "2.0",
                "method": method,
                "params": p,
            }),
            None => json!({
                "jsonrpc": "2.0",
                "method": method,
            }),
        };

        let (req, _) = self.build_post(HANDSHAKE_TIMEOUT);
        let resp = req.json(&payload).send().await.map_err(|err| {
            if err.is_timeout() {
                RpcError::Timeout(HANDSHAKE_TIMEOUT.as_secs())
            } else {
                RpcError::Transport(format!(
                    "HTTP notification '{}' to upstream '{}' failed: {}",
                    method, self.server_name, err
                ))
            }
        })?;

        self.update_session_id(resp.headers());

        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            let snippet: String = body.trim().chars().take(240).collect();
            return Err(RpcError::Transport(format!(
                "upstream '{}' rejected notification '{}' with HTTP {}{}",
                self.server_name,
                method,
                status.as_u16(),
                if snippet.is_empty() {
                    String::new()
                } else {
                    format!(": {snippet}")
                }
            )));
        }

        Ok(())
    }

    async fn shutdown(&self) {
        self.closed.store(true, Ordering::Release);
        let sid = {
            let mut slot = write_rwlock(&self.session_id);
            slot.take()
        };
        if let Some(session_id) = sid {
            let _ = self
                .client
                .delete(&self.url)
                .headers(self.headers.clone())
                .header(MCP_SESSION_HEADER, session_id)
                .timeout(SHUTDOWN_WAIT_TIMEOUT)
                .send()
                .await;
        }
    }
}

enum UpstreamTransport {
    Stdio(Arc<ChildTransport>),
    Http(Arc<HttpTransport>),
}

impl UpstreamTransport {
    fn is_closed(&self) -> bool {
        match self {
            Self::Stdio(t) => t.is_closed(),
            Self::Http(t) => t.is_closed(),
        }
    }

    async fn send_request(
        &self,
        method: &str,
        params: Value,
        timeout: Duration,
    ) -> std::result::Result<Value, RpcError> {
        match self {
            Self::Stdio(t) => t.send_request(method, params, timeout).await,
            Self::Http(t) => t.send_request(method, params, timeout).await,
        }
    }

    async fn send_notification(
        &self,
        method: &str,
        params: Option<Value>,
    ) -> std::result::Result<(), RpcError> {
        match self {
            Self::Stdio(t) => t.send_notification(method, params).await,
            Self::Http(t) => t.send_notification(method, params).await,
        }
    }

    async fn shutdown(&self) {
        match self {
            Self::Stdio(t) => t.shutdown().await,
            Self::Http(t) => t.shutdown().await,
        }
    }
}

fn parse_rpc_outcome(parsed: &Value) -> RpcResult {
    if let Some(err_obj) = parsed.get("error").filter(|v| !v.is_null()) {
        let code = err_obj
            .get("code")
            .and_then(|v| v.as_i64())
            .unwrap_or(-32603);
        let message = err_obj
            .get("message")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown upstream JSON-RPC error")
            .to_string();
        Err(RpcError::JsonRpc { code, message })
    } else {
        Ok(parsed.get("result").cloned().unwrap_or(Value::Null))
    }
}

fn matches_rpc_id(val: &Value, expected_id: u64) -> bool {
    val.get("id")
        .and_then(|v| {
            v.as_u64()
                .or_else(|| v.as_str().and_then(|s| s.parse::<u64>().ok()))
        })
        .is_some_and(|id| id == expected_id)
}

fn extract_jsonrpc_response(parsed: Value, expected_id: u64) -> Option<Value> {
    match parsed {
        Value::Array(items) => {
            let mut fallback_error = None;
            for item in items {
                let Some(obj) = item.as_object() else {
                    continue;
                };
                if obj.contains_key("method")
                    && !obj.contains_key("result")
                    && !obj.contains_key("error")
                {
                    continue;
                }
                if matches_rpc_id(&item, expected_id) {
                    return Some(item);
                }
                if fallback_error.is_none()
                    && obj.get("error").is_some_and(|v| !v.is_null())
                    && obj.get("id").is_none_or(Value::is_null)
                {
                    fallback_error = Some(item);
                }
            }
            fallback_error
        }
        Value::Object(ref obj) => {
            if obj.contains_key("method")
                && !obj.contains_key("result")
                && !obj.contains_key("error")
            {
                return None;
            }
            if matches_rpc_id(&parsed, expected_id) {
                return Some(parsed);
            }
            if obj.get("error").is_some_and(|v| !v.is_null())
                && obj.get("id").is_none_or(Value::is_null)
            {
                return Some(parsed);
            }
            None
        }
        _ => None,
    }
}

fn parse_sse_jsonrpc_response(
    body: &str,
    expected_id: u64,
) -> std::result::Result<Value, RpcError> {
    let mut data_lines: Vec<&str> = Vec::new();
    let mut fallback_error: Option<Value> = None;

    let mut try_flush = |lines: &mut Vec<&str>| -> Option<Value> {
        if lines.is_empty() {
            return None;
        }
        let joined = lines.join("\n");
        lines.clear();
        let trimmed = joined.trim();
        if trimmed.is_empty() {
            return None;
        }
        let parsed: Value = serde_json::from_str(trimmed).ok()?;
        let matched = extract_jsonrpc_response(parsed, expected_id)?;
        if matches_rpc_id(&matched, expected_id) {
            Some(matched)
        } else {
            if fallback_error.is_none() {
                fallback_error = Some(matched);
            }
            None
        }
    };

    for raw_line in body.lines() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line.is_empty() {
            if let Some(found) = try_flush(&mut data_lines) {
                return Ok(found);
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("data:") {
            let payload = rest.strip_prefix(' ').unwrap_or(rest);
            data_lines.push(payload);
        }
    }

    if let Some(found) = try_flush(&mut data_lines) {
        return Ok(found);
    }

    if let Some(err_msg) = fallback_error {
        return Ok(err_msg);
    }

    Err(RpcError::Transport(format!(
        "SSE response contained no JSON-RPC message matching id {expected_id}"
    )))
}

#[derive(Debug, Clone)]
struct ServerSnapshot {
    status: String,
    tools: Vec<UpstreamTool>,
    restart_count: u32,
    last_error: Option<String>,
    last_connected_at: Option<Instant>,
    consecutive_rapid_restarts: u32,
}

impl ServerSnapshot {
    fn to_health(&self, name: &str, command: &str) -> UpstreamHealth {
        let raw_schema_bytes = self.tools.iter().map(|t| t.raw_schema_bytes).sum();
        let quarantined_tools = self.tools.iter().filter(|t| t.rug_pull_detected).count();
        UpstreamHealth {
            name: name.to_string(),
            command: command.to_string(),
            status: self.status.clone(),
            tool_count: self.tools.len(),
            raw_schema_bytes,
            restart_count: self.restart_count,
            last_error: self.last_error.clone(),
            quarantined_tools,
        }
    }
}

struct ManagedServer {
    name: String,
    config: UpstreamServerConfig,
    lifecycle: AsyncMutex<()>,
    transport: AsyncRwLock<Option<Arc<UpstreamTransport>>>,
    state: StdRwLock<ServerSnapshot>,
}

impl ManagedServer {
    fn new(name: String, config: UpstreamServerConfig) -> Self {
        let initial_status = if config.enabled {
            "starting".to_string()
        } else {
            "disabled".to_string()
        };
        Self {
            name,
            config,
            lifecycle: AsyncMutex::new(()),
            transport: AsyncRwLock::new(None),
            state: StdRwLock::new(ServerSnapshot {
                status: initial_status,
                tools: Vec::new(),
                restart_count: 0,
                last_error: None,
                last_connected_at: None,
                consecutive_rapid_restarts: 0,
            }),
        }
    }

    fn health(&self) -> UpstreamHealth {
        let snap = read_rwlock(&self.state);
        snap.to_health(&self.name, self.config.display_target())
    }

    fn tools(&self) -> Vec<UpstreamTool> {
        let snap = read_rwlock(&self.state);
        snap.tools.clone()
    }

    fn get_tool(&self, tool_name: &str) -> Option<UpstreamTool> {
        let snap = read_rwlock(&self.state);
        snap.tools.iter().find(|t| t.name == tool_name).cloned()
    }
}

pub struct UpstreamManager {
    storage: Arc<Storage>,
    events_tx: broadcast::Sender<HudEvent>,
    servers: BTreeMap<String, Arc<ManagedServer>>,
    max_restart_backoff_secs: u64,
}

impl UpstreamManager {
    pub async fn start_all(
        cfg: &GateConfig,
        storage: Arc<Storage>,
        events_tx: broadcast::Sender<HudEvent>,
    ) -> Arc<Self> {
        let mut servers = BTreeMap::new();
        for (name, server_cfg) in &cfg.servers {
            servers.insert(
                name.clone(),
                Arc::new(ManagedServer::new(name.clone(), server_cfg.clone())),
            );
        }

        let manager = Arc::new(Self {
            storage,
            events_tx,
            servers,
            max_restart_backoff_secs: cfg.gate.max_restart_backoff_secs,
        });

        let mut join_set = JoinSet::new();
        for managed in manager.servers.values() {
            if !managed.config.enabled {
                continue;
            }
            let mgr = Arc::clone(&manager);
            let srv = Arc::clone(managed);
            join_set.spawn(async move {
                let _ = mgr.connect_managed(&srv, false, None).await;
            });
        }

        while let Some(res) = join_set.join_next().await {
            if let Err(err) = res {
                warn!("upstream startup task panicked: {}", err);
            }
        }

        manager
    }

    async fn connect_managed(
        &self,
        managed: &Arc<ManagedServer>,
        increment_restart: bool,
        failed_transport: Option<&Arc<UpstreamTransport>>,
    ) -> Result<UpstreamHealth> {
        let _guard = managed.lifecycle.lock().await;

        if let Some(failed) = failed_transport {
            let current = managed.transport.read().await.clone();
            if let Some(live) = current
                && !Arc::ptr_eq(&live, failed)
                && !live.is_closed()
            {
                return Ok(managed.health());
            }
        }

        let old_transport = {
            let mut slot = managed.transport.write().await;
            slot.take()
        };
        if let Some(old) = old_transport {
            old.shutdown().await;
        }

        let backoff = if increment_restart {
            let now = Instant::now();
            let mut snap = write_rwlock(&managed.state);
            let healthy_long_enough = snap
                .last_connected_at
                .is_some_and(|t| now.saturating_duration_since(t) > RAPID_RESTART_WINDOW);
            if healthy_long_enough {
                snap.consecutive_rapid_restarts = 0;
            }
            let delay = compute_restart_backoff(
                snap.consecutive_rapid_restarts,
                self.max_restart_backoff_secs,
            );
            snap.consecutive_rapid_restarts = snap.consecutive_rapid_restarts.saturating_add(1);
            snap.restart_count = snap.restart_count.saturating_add(1);
            snap.status = "restarting".to_string();
            delay
        } else {
            Duration::ZERO
        };

        if !backoff.is_zero() {
            warn!(
                server = %managed.name,
                backoff_secs = backoff.as_secs(),
                "applying restart backoff before respawning upstream server"
            );
            tokio::time::sleep(backoff).await;
        }

        match self
            .spawn_and_handshake(&managed.name, &managed.config)
            .await
        {
            Ok((transport, tools)) => {
                {
                    let mut slot = managed.transport.write().await;
                    *slot = Some(transport);
                }
                let health = {
                    let mut snap = write_rwlock(&managed.state);
                    snap.status = "ready".to_string();
                    snap.tools = tools;
                    snap.last_error = None;
                    snap.last_connected_at = Some(Instant::now());
                    snap.to_health(&managed.name, managed.config.display_target())
                };
                info!(
                    server = %managed.name,
                    tools = health.tool_count,
                    quarantined = health.quarantined_tools,
                    "upstream server ready"
                );
                let _ = self.events_tx.send(HudEvent::ServerStateChanged {
                    health: health.clone(),
                });
                Ok(health)
            }
            Err(err) => {
                let err_msg = format!("{err:#}");
                warn!(server = %managed.name, error = %err_msg, "upstream server failed to connect");
                let health = {
                    let mut snap = write_rwlock(&managed.state);
                    snap.status = "error".to_string();
                    snap.last_error = Some(err_msg.clone());
                    snap.last_connected_at = None;
                    snap.to_health(&managed.name, managed.config.display_target())
                };
                let _ = self.events_tx.send(HudEvent::ServerStateChanged {
                    health: health.clone(),
                });
                Err(anyhow!(err_msg))
            }
        }
    }

    async fn spawn_and_handshake(
        &self,
        server_name: &str,
        cfg: &UpstreamServerConfig,
    ) -> Result<(Arc<UpstreamTransport>, Vec<UpstreamTool>)> {
        let transport = if cfg.is_http() {
            Arc::new(UpstreamTransport::Http(HttpTransport::new(
                server_name,
                cfg,
            )?))
        } else if !cfg.command.trim().is_empty() {
            Arc::new(UpstreamTransport::Stdio(ChildTransport::spawn(
                server_name,
                cfg,
            )?))
        } else {
            return Err(anyhow!(
                "upstream server '{}' must define either 'command' or 'url'",
                server_name
            ));
        };

        let init_params = json!({
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {
                "name": "mcp-gate",
                "version": env!("CARGO_PKG_VERSION")
            }
        });

        if let Err(err) = transport
            .send_request("initialize", init_params, HANDSHAKE_TIMEOUT)
            .await
        {
            transport.shutdown().await;
            return Err(anyhow!(
                "initialize handshake failed for '{}': {}",
                server_name,
                format_rpc_error(&err)
            ));
        }

        if let Err(err) = transport
            .send_notification("notifications/initialized", None)
            .await
        {
            transport.shutdown().await;
            return Err(anyhow!(
                "notifications/initialized failed for '{}': {}",
                server_name,
                format_rpc_error(&err)
            ));
        }

        let mut discovered = Vec::new();
        let mut cursor: Option<String> = None;
        let mut seen_cursors = HashSet::new();
        let mut seen_tool_names = HashSet::new();

        for _ in 0..MAX_TOOL_LIST_PAGES {
            let params = match &cursor {
                Some(c) => json!({ "cursor": c }),
                None => json!({}),
            };

            let list_result = match transport
                .send_request("tools/list", params, HANDSHAKE_TIMEOUT)
                .await
            {
                Ok(v) => v,
                Err(err) => {
                    transport.shutdown().await;
                    return Err(anyhow!(
                        "tools/list failed for '{}': {}",
                        server_name,
                        format_rpc_error(&err)
                    ));
                }
            };

            if let Some(items) = list_result.get("tools").and_then(|v| v.as_array()) {
                for item in items {
                    let Some(name) = item
                        .get("name")
                        .and_then(|v| v.as_str())
                        .filter(|s| !s.is_empty())
                    else {
                        continue;
                    };

                    if !seen_tool_names.insert(name.to_string()) {
                        warn!(
                            server = %server_name,
                            tool = %name,
                            "ignoring duplicate tool name returned by upstream tools/list"
                        );
                        continue;
                    }

                    let description = item
                        .get("description")
                        .and_then(|v| v.as_str())
                        .unwrap_or_default()
                        .to_string();

                    let input_schema = item
                        .get("inputSchema")
                        .or_else(|| item.get("input_schema"))
                        .cloned()
                        .unwrap_or_else(|| json!({ "type": "object", "properties": {} }));

                    let raw_schema_bytes = serde_json::to_vec(item).map(|b| b.len()).unwrap_or(0);
                    let schema_hash = canonical_schema_hash(&description, &input_schema);
                    let schema_json = serde_json::to_string(&json!({
                        "description": description,
                        "inputSchema": input_schema,
                    }))
                    .unwrap_or_else(|_| "{}".to_string());

                    let pin_status = self
                        .storage
                        .check_and_pin_schema(server_name, name, &schema_hash, &schema_json)
                        .with_context(|| {
                            format!("failed pinning schema for '{server_name}/{name}'")
                        })?;

                    let poisoning_flags =
                        scan_tool_poisoning(server_name, name, &description, &input_schema);

                    let rug_pull_detected = match pin_status {
                        PinStatus::RugPull { previous_hash } => {
                            warn!(
                                server = %server_name,
                                tool = %name,
                                old_hash = %previous_hash,
                                new_hash = %schema_hash,
                                "rug pull detected on upstream tool schema"
                            );
                            let _ = self.events_tx.send(HudEvent::RugPullDetected {
                                server: server_name.to_string(),
                                tool: name.to_string(),
                                old_hash: previous_hash,
                                new_hash: schema_hash.clone(),
                            });
                            true
                        }
                        PinStatus::FirstSeen | PinStatus::Matched => false,
                    };

                    discovered.push(UpstreamTool {
                        server: server_name.to_string(),
                        name: name.to_string(),
                        description,
                        input_schema,
                        schema_hash,
                        raw_schema_bytes,
                        poisoning_flags,
                        rug_pull_detected,
                    });
                }
            }

            let next = list_result
                .get("nextCursor")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string());

            match next {
                Some(next_cursor) => {
                    if !seen_cursors.insert(next_cursor.clone()) {
                        warn!(
                            server = %server_name,
                            "stopping tools/list pagination due to repeated cursor"
                        );
                        break;
                    }
                    cursor = Some(next_cursor);
                }
                None => break,
            }
        }

        Ok((transport, discovered))
    }

    pub fn all_tools(&self) -> Vec<UpstreamTool> {
        let mut all = Vec::new();
        for managed in self.servers.values() {
            all.extend(managed.tools());
        }
        all
    }

    pub fn get_tool(&self, server: &str, tool: &str) -> Option<UpstreamTool> {
        self.servers.get(server)?.get_tool(tool)
    }

    pub async fn call_tool(&self, server: &str, tool: &str, arguments: Value) -> Result<Value> {
        let managed = self
            .servers
            .get(server)
            .ok_or_else(|| anyhow!("unknown upstream server '{}'", server))?;

        if !managed.config.enabled {
            return Err(anyhow!("upstream server '{}' is disabled", server));
        }

        let current_transport = managed.transport.read().await.clone();
        let (transport, already_restarted) = match current_transport {
            Some(t) if !t.is_closed() => (t, false),
            maybe_dead => {
                self.connect_managed(managed, true, maybe_dead.as_ref())
                    .await
                    .with_context(|| {
                        format!("failed to restart dead upstream server '{}'", server)
                    })?;
                if managed
                    .get_tool(tool)
                    .map(|t| t.rug_pull_detected)
                    .unwrap_or(false)
                {
                    return Err(anyhow!(
                        "RUG_PULL_DETECTED on '{server}/{tool}' after upstream restart; call aborted"
                    ));
                }
                let fresh = managed.transport.read().await.clone().ok_or_else(|| {
                    anyhow!(
                        "upstream '{}' has no active transport after restart",
                        server
                    )
                })?;
                (fresh, true)
            }
        };

        let params = json!({
            "name": tool,
            "arguments": arguments,
        });

        match transport
            .send_request("tools/call", params.clone(), CALL_TIMEOUT)
            .await
        {
            Ok(result) => Ok(result),
            Err(RpcError::JsonRpc { code, message }) => Err(anyhow!(
                "upstream '{server}' tool '{tool}' returned JSON-RPC error ({code}): {message}"
            )),
            Err(RpcError::Timeout(secs)) => Err(anyhow!(
                "upstream '{server}' tool '{tool}' timed out after {secs}s"
            )),
            Err(RpcError::Transport(reason)) => {
                if already_restarted {
                    return Err(anyhow!(
                        "upstream '{server}' failed after restart: {reason}"
                    ));
                }

                warn!(
                    server = %server,
                    tool = %tool,
                    reason = %reason,
                    "upstream transport died during call; restarting once"
                );

                self.connect_managed(managed, true, Some(&transport))
                    .await
                    .with_context(|| {
                        format!(
                            "upstream '{server}' crashed ({reason}) and automatic restart failed"
                        )
                    })?;

                if managed
                    .get_tool(tool)
                    .map(|t| t.rug_pull_detected)
                    .unwrap_or(false)
                {
                    return Err(anyhow!(
                        "RUG_PULL_DETECTED on '{server}/{tool}' after upstream restart; call aborted"
                    ));
                }

                let fresh = managed.transport.read().await.clone().ok_or_else(|| {
                    anyhow!("upstream '{server}' has no active transport after restart")
                })?;

                fresh
                    .send_request("tools/call", params, CALL_TIMEOUT)
                    .await
                    .map_err(|err| {
                        anyhow!(
                            "upstream '{server}' tool '{tool}' failed after restart: {}",
                            format_rpc_error(&err)
                        )
                    })
            }
        }
    }

    pub async fn restart_server(&self, name: &str) -> Result<UpstreamHealth> {
        let managed = self
            .servers
            .get(name)
            .ok_or_else(|| anyhow!("unknown upstream server '{}'", name))?;

        if !managed.config.enabled {
            return Err(anyhow!("upstream server '{}' is disabled", name));
        }

        match self.connect_managed(managed, true, None).await {
            Ok(health) => Ok(health),
            Err(_) => Ok(managed.health()),
        }
    }

    pub fn approve_rug_pull(&self, server: &str, tool: &str) -> Result<bool> {
        let Some(managed) = self.servers.get(server) else {
            return Ok(false);
        };

        let target = {
            let snap = read_rwlock(&managed.state);
            snap.tools.iter().find(|t| t.name == tool).cloned()
        };

        let Some(t) = target else {
            return Ok(false);
        };

        let schema_json = serde_json::to_string(&json!({
            "description": t.description,
            "inputSchema": t.input_schema,
        }))
        .unwrap_or_else(|_| "{}".to_string());

        self.storage
            .approve_schema_pin(server, tool, &t.schema_hash, &schema_json)
            .with_context(|| format!("failed to approve schema pin for '{server}/{tool}'"))?;

        let health = {
            let mut snap = write_rwlock(&managed.state);
            for item in &mut snap.tools {
                if item.name == tool {
                    item.rug_pull_detected = false;
                }
            }
            snap.to_health(&managed.name, managed.config.display_target())
        };

        let _ = self.events_tx.send(HudEvent::ServerStateChanged { health });

        Ok(true)
    }

    pub fn health_snapshot(&self) -> Vec<UpstreamHealth> {
        self.servers.values().map(|m| m.health()).collect()
    }

    pub async fn shutdown_all(&self) {
        let mut join_set = JoinSet::new();
        for managed in self.servers.values() {
            let srv = Arc::clone(managed);
            join_set.spawn(async move {
                let _guard = srv.lifecycle.lock().await;
                let old_transport = {
                    let mut slot = srv.transport.write().await;
                    slot.take()
                };
                if let Some(old) = old_transport {
                    old.shutdown().await;
                }
                let mut snap = write_rwlock(&srv.state);
                if snap.status != "disabled" {
                    snap.status = "stopped".to_string();
                }
            });
        }
        while let Some(res) = join_set.join_next().await {
            if let Err(err) = res {
                warn!("upstream shutdown task panicked: {}", err);
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn with_mock_tools_for_test(
        server_name: &str,
        tools: Vec<UpstreamTool>,
        storage: Arc<Storage>,
        events_tx: broadcast::Sender<HudEvent>,
    ) -> Arc<Self> {
        let cfg = UpstreamServerConfig {
            command: "mock".to_string(),
            args: vec![],
            env: BTreeMap::new(),
            cwd: None,
            url: None,
            headers: BTreeMap::new(),
            enabled: true,
        };
        let managed = Arc::new(ManagedServer::new(server_name.to_string(), cfg));
        {
            let mut snap = write_rwlock(&managed.state);
            snap.status = "ready".to_string();
            snap.tools = tools;
        }
        let mut servers = BTreeMap::new();
        servers.insert(server_name.to_string(), managed);
        Arc::new(Self {
            storage,
            events_tx,
            servers,
            max_restart_backoff_secs: 15,
        })
    }
}

fn compute_restart_backoff(consecutive_rapid_restarts: u32, max_backoff_secs: u64) -> Duration {
    if consecutive_rapid_restarts == 0 || max_backoff_secs == 0 {
        return Duration::ZERO;
    }
    let exp = (consecutive_rapid_restarts - 1).min(16);
    let secs = (1u64 << exp).min(max_backoff_secs);
    Duration::from_secs(secs)
}

#[cfg(windows)]
async fn kill_windows_process_tree(pid: u32) {
    let mut cmd = Command::new("taskkill");
    cmd.args(["/T", "/F", "/PID", &pid.to_string()])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW);
    let _ = tokio::time::timeout(SHUTDOWN_WAIT_TIMEOUT, cmd.status()).await;
}

fn format_rpc_error(err: &RpcError) -> String {
    match err {
        RpcError::Transport(msg) => format!("transport error: {msg}"),
        RpcError::JsonRpc { code, message } => format!("JSON-RPC error ({code}): {message}"),
        RpcError::Timeout(secs) => format!("request timed out after {secs}s"),
    }
}

fn lock_mutex<T>(m: &StdMutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn read_rwlock<T>(rw: &StdRwLock<T>) -> std::sync::RwLockReadGuard<'_, T> {
    rw.read().unwrap_or_else(|e| e.into_inner())
}

fn write_rwlock<T>(rw: &StdRwLock<T>) -> std::sync::RwLockWriteGuard<'_, T> {
    rw.write().unwrap_or_else(|e| e.into_inner())
}

fn build_command(cfg: &UpstreamServerConfig) -> Command {
    #[cfg(windows)]
    {
        let resolved = resolve_windows_command(&cfg.command);
        let mut cmd = Command::new(resolved);
        // CREATE_NO_WINDOW keeps stdio pipes intact without flashing console windows.
        cmd.creation_flags(CREATE_NO_WINDOW);
        cmd
    }
    #[cfg(not(windows))]
    {
        Command::new(&cfg.command)
    }
}

#[cfg(windows)]
fn resolve_windows_command(command: &str) -> PathBuf {
    let candidate = PathBuf::from(command);
    if candidate.is_absolute()
        || command.contains('\\')
        || command.contains('/')
        || candidate.extension().is_some()
    {
        return candidate;
    }

    if let Some(path_var) = std::env::var_os("PATH") {
        let exts = ["exe", "com", "cmd", "bat"];
        for dir in std::env::split_paths(&path_var) {
            for ext in exts {
                let full = dir.join(format!("{command}.{ext}"));
                if full.is_file() {
                    return full;
                }
            }
        }
    }

    candidate
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[tokio::test]
    async fn start_all_degrades_gracefully_on_bad_and_disabled_servers() {
        let storage = Arc::new(Storage::open(Path::new(":memory:")).expect("in-memory storage"));
        let (tx, _rx) = broadcast::channel(16);

        let mut cfg = GateConfig::default();
        cfg.servers.insert(
            "broken".to_string(),
            UpstreamServerConfig {
                command: "definitely_nonexistent_mcp_binary_xyz_12345".to_string(),
                args: vec![],
                env: BTreeMap::new(),
                cwd: None,
                url: None,
                headers: BTreeMap::new(),
                enabled: true,
            },
        );
        cfg.servers.insert(
            "paused".to_string(),
            UpstreamServerConfig {
                command: "echo".to_string(),
                args: vec![],
                env: BTreeMap::new(),
                cwd: None,
                url: None,
                headers: BTreeMap::new(),
                enabled: false,
            },
        );

        let mgr = UpstreamManager::start_all(&cfg, storage, tx).await;
        let snap = mgr.health_snapshot();
        assert_eq!(snap.len(), 2);

        let broken = snap
            .iter()
            .find(|h| h.name == "broken")
            .expect("broken health");
        assert_eq!(broken.status, "error");
        assert!(broken.last_error.is_some());
        assert_eq!(broken.tool_count, 0);

        let paused = snap
            .iter()
            .find(|h| h.name == "paused")
            .expect("paused health");
        assert_eq!(paused.status, "disabled");
        assert!(paused.last_error.is_none());

        assert!(mgr.all_tools().is_empty());
        assert!(mgr.get_tool("broken", "any").is_none());
        assert!(!mgr.approve_rug_pull("broken", "any").expect("approve"));

        mgr.shutdown_all().await;
        let post_snap = mgr.health_snapshot();
        assert_eq!(
            post_snap
                .iter()
                .find(|h| h.name == "broken")
                .expect("broken")
                .status,
            "stopped"
        );
        assert_eq!(
            post_snap
                .iter()
                .find(|h| h.name == "paused")
                .expect("paused")
                .status,
            "disabled"
        );
    }

    #[test]
    fn restart_backoff_is_zero_on_first_and_exponential_capped_on_rapid_loops() {
        assert_eq!(compute_restart_backoff(0, 15), Duration::ZERO);
        assert_eq!(compute_restart_backoff(1, 15), Duration::from_secs(1));
        assert_eq!(compute_restart_backoff(2, 15), Duration::from_secs(2));
        assert_eq!(compute_restart_backoff(3, 15), Duration::from_secs(4));
        assert_eq!(compute_restart_backoff(4, 15), Duration::from_secs(8));
        assert_eq!(compute_restart_backoff(5, 15), Duration::from_secs(15));
        assert_eq!(compute_restart_backoff(20, 15), Duration::from_secs(15));
        assert_eq!(compute_restart_backoff(3, 0), Duration::ZERO);
    }
}
