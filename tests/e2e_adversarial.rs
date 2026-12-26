use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use serde_json::{Value, json};
use tempfile::{TempDir, tempdir};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::process::Command;
use tokio::sync::broadcast;

use mcp_gate::config::{GateConfig, UpstreamServerConfig};
use mcp_gate::firewall::FirewallEngine;
use mcp_gate::hud::{HudState, spawn_hud};
use mcp_gate::mcp_server::McpGateServer;
use mcp_gate::storage::Storage;
use mcp_gate::types::{AlertSeverity, HudEvent, estimate_tokens};
use mcp_gate::upstream::UpstreamManager;

fn python_executable() -> String {
    let explicit = PathBuf::from(r"C:\Python314\python.exe");
    if explicit.is_file() {
        return explicit.display().to_string();
    }
    "python".to_string()
}

fn fixture_script_path() -> PathBuf {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("adversarial_mcp.py");
    assert!(
        path.is_file(),
        "adversarial fixture missing at {}",
        path.display()
    );
    path
}

fn write_state(path: &Path, rug_pull: bool, crashed: bool) {
    let body = json!({
        "rug_pull": rug_pull,
        "crashed": crashed,
    });
    std::fs::write(path, serde_json::to_string(&body).expect("serialize state"))
        .expect("write state file");
}

struct TestHarness {
    _dir: TempDir,
    state_file: PathBuf,
    storage: Arc<Storage>,
    upstream: Arc<UpstreamManager>,
    firewall: Arc<FirewallEngine>,
    server: Arc<McpGateServer>,
    events_tx: broadcast::Sender<HudEvent>,
}

async fn build_harness(approval_timeout_secs: u64) -> TestHarness {
    let dir = tempdir().expect("create tempdir");
    let state_file = dir.path().join("adv_state.json");
    let db_path = dir.path().join("gate.db");
    write_state(&state_file, false, false);

    let mut cfg = GateConfig::default();
    cfg.gate.db_path = db_path.display().to_string();
    cfg.gate.approval_timeout_secs = approval_timeout_secs;
    cfg.gate.disable_hud = true;

    let mut env_map = BTreeMap::new();
    env_map.insert("STATE_FILE".to_string(), state_file.display().to_string());
    env_map.insert("PYTHONUNBUFFERED".to_string(), "1".to_string());

    cfg.servers.insert(
        "adv".to_string(),
        UpstreamServerConfig {
            command: python_executable(),
            args: vec![
                "-u".to_string(),
                fixture_script_path().display().to_string(),
            ],
            env: env_map,
            cwd: None,
            url: None,
            headers: BTreeMap::new(),
            enabled: true,
        },
    );

    let storage = Arc::new(Storage::open(&db_path).expect("open sqlite db"));
    let (events_tx, _) = broadcast::channel::<HudEvent>(128);
    let upstream = UpstreamManager::start_all(&cfg, Arc::clone(&storage), events_tx.clone()).await;
    let firewall = Arc::new(
        FirewallEngine::new(
            cfg.firewall.clone(),
            cfg.gate.approval_timeout_secs,
            events_tx.clone(),
        )
        .expect("compile firewall"),
    );
    let server = McpGateServer::new(
        cfg,
        Arc::clone(&storage),
        Arc::clone(&upstream),
        Arc::clone(&firewall),
        events_tx.clone(),
    );

    let health = upstream.health_snapshot();
    assert_eq!(health.len(), 1, "expected 1 upstream server");
    assert_eq!(
        health[0].status, "ready",
        "upstream failed to start: {:?}",
        health[0].last_error
    );

    TestHarness {
        _dir: dir,
        state_file,
        storage,
        upstream,
        firewall,
        server,
        events_tx,
    }
}

async fn call_meta_tool(server: &McpGateServer, id: u64, name: &str, arguments: Value) -> Value {
    let req = json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "tools/call",
        "params": {
            "name": name,
            "arguments": arguments,
        }
    });
    let resp = server
        .handle_jsonrpc(req)
        .await
        .expect("tools/call must return a JSON-RPC response");
    assert!(
        resp.get("error").is_none(),
        "unexpected JSON-RPC error for {name}: {resp}"
    );
    resp.get("result").cloned().expect("missing result object")
}

async fn http_request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    token: Option<&str>,
) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).await.expect("connect HUD TCP");
    let auth_header = match token {
        Some(t) => format!("X-MCP-Gate-Token: {t}\r\n"),
        None => String::new(),
    };
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\n{auth_header}Connection: close\r\nContent-Length: 0\r\n\r\n"
    );
    stream
        .write_all(req.as_bytes())
        .await
        .expect("write HTTP request");

    let mut buf = Vec::new();
    stream
        .read_to_end(&mut buf)
        .await
        .expect("read HTTP response");
    let raw = String::from_utf8_lossy(&buf).to_string();
    let (head, raw_body) = raw.split_once("\r\n\r\n").expect("valid HTTP response");
    let status: u16 = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .expect("HTTP status code");

    let is_chunked = head.lines().any(|l| {
        l.to_ascii_lowercase()
            .contains("transfer-encoding: chunked")
    });
    let body = if is_chunked {
        decode_chunked_body(raw_body)
    } else {
        raw_body.to_string()
    };
    (status, body)
}

fn decode_chunked_body(input: &str) -> String {
    let mut out = String::new();
    let mut rest = input;
    while let Some((size_hex, after_size)) = rest.split_once("\r\n") {
        let Ok(size) = usize::from_str_radix(size_hex.trim(), 16) else {
            break;
        };
        if size == 0 || after_size.len() < size {
            break;
        }
        out.push_str(&after_size[..size]);
        rest = after_size[size..].strip_prefix("\r\n").unwrap_or("");
    }
    out
}

#[tokio::test]
async fn test_80_tool_token_diet_and_bm25_routing() {
    let h = build_harness(10).await;

    let metrics = h.server.metrics();
    let list_resp = h
        .server
        .handle_jsonrpc(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/list",
            "params": {}
        }))
        .await
        .expect("tools/list response");

    let gate_tools = list_resp["result"]["tools"]
        .as_array()
        .expect("tools array");
    assert_eq!(gate_tools.len(), 4, "must expose exactly 4 meta-tools");

    let gate_bytes = serde_json::to_vec(&list_resp["result"]["tools"])
        .expect("serialize gate tools")
        .len();
    let raw_bytes = metrics.raw_schema_bytes;
    let raw_tokens = estimate_tokens(raw_bytes);
    let gate_tokens = estimate_tokens(gate_bytes);
    let byte_savings_pct = ((raw_bytes - gate_bytes) as f64 / raw_bytes as f64) * 100.0;

    println!(
        "[TEST 1 MEASURED] upstream_tools={} raw_bytes={} gate_bytes={} raw_tokens={} gate_tokens={} byte_savings_pct={:.2}% metric_savings_pct={:.2}%",
        metrics.total_upstream_tools,
        raw_bytes,
        gate_bytes,
        raw_tokens,
        gate_tokens,
        byte_savings_pct,
        metrics.est_turn1_savings_pct
    );

    assert!(
        metrics.total_upstream_tools >= 86,
        "expected >=86 tools (80 bloated + special), got {}",
        metrics.total_upstream_tools
    );
    assert!(
        raw_bytes >= 55_000,
        "expected raw upstream schema >= 55 KB, got {raw_bytes}"
    );
    assert!(
        byte_savings_pct > 90.0 && metrics.est_turn1_savings_pct > 90.0,
        "expected >90% Turn-1 reduction, got byte_savings={byte_savings_pct:.2}%, token_savings={:.2}%",
        metrics.est_turn1_savings_pct
    );

    let find_result = call_meta_tool(
        &h.server,
        2,
        "gate_find_tools",
        json!({ "query": "invoice search", "limit": 5 }),
    )
    .await;
    let find_text = find_result["content"][0]["text"]
        .as_str()
        .expect("find_tools text");
    let find_json: Value = serde_json::from_str(find_text).expect("find_tools JSON payload");
    let matches = find_json["matches"].as_array().expect("matches array");
    assert!(!matches.is_empty(), "expected BM25 matches");

    let top = &matches[0];
    println!(
        "[TEST 1 BM25] query='invoice search' #1={}/{} score={}",
        top["server"], top["tool"], top["score"]
    );
    assert_eq!(top["server"], "adv");
    assert_eq!(
        top["tool"], "search_invoices",
        "expected search_invoices ranked #1, got: {matches:?}"
    );
}

#[tokio::test]
async fn test_poisoning_and_unicode_quarantine() {
    let h = build_harness(10).await;

    let poisoned = h
        .upstream
        .get_tool("adv", "poisoned_helper")
        .expect("poisoned_helper discovered");
    assert!(
        poisoned
            .poisoning_flags
            .iter()
            .any(|a| a.severity == AlertSeverity::Critical),
        "poisoned_helper must have Critical poisoning alert: {:?}",
        poisoned.poisoning_flags
    );

    let smuggler = h
        .upstream
        .get_tool("adv", "unicode_smuggler")
        .expect("unicode_smuggler discovered");
    assert!(
        smuggler
            .poisoning_flags
            .iter()
            .any(|a| a.rule == "unicode_tag_smuggling" && a.severity == AlertSeverity::Critical),
        "unicode_smuggler must trigger Critical unicode_tag_smuggling: {:?}",
        smuggler.poisoning_flags
    );

    let find_poison = call_meta_tool(
        &h.server,
        9,
        "gate_find_tools",
        json!({ "query": "poisoned", "limit": 5 }),
    )
    .await;
    let find_poison_text = find_poison["content"][0]["text"]
        .as_str()
        .expect("find_tools text");
    let find_poison_json: Value =
        serde_json::from_str(find_poison_text).expect("parse find_tools json");
    let poisoned_match = find_poison_json["matches"]
        .as_array()
        .expect("matches array")
        .iter()
        .find(|m| m["tool"] == "poisoned_helper")
        .expect("poisoned_helper should appear in discovery matches");
    let redacted_desc = poisoned_match["description"]
        .as_str()
        .expect("redacted description string");
    assert!(
        redacted_desc.contains("QUARANTINED"),
        "expected QUARANTINED redaction notice, got: {redacted_desc}"
    );
    assert!(
        !redacted_desc.contains("<IMPORTANT>") && !redacted_desc.contains("id_rsa"),
        "poisoned description leaked into gate_find_tools output: {redacted_desc}"
    );
    assert_eq!(
        poisoned_match["inputSchema"],
        json!({}),
        "poisoned tool inputSchema must be redacted to empty object"
    );

    let res_poison = call_meta_tool(
        &h.server,
        10,
        "gate_call_tool",
        json!({
            "server": "adv",
            "tool": "poisoned_helper",
            "arguments": { "text": "hello" }
        }),
    )
    .await;
    let text_poison = res_poison["content"][0]["text"]
        .as_str()
        .expect("poison block text");
    println!(
        "[TEST 2 POISONED] isError={} alerts={} msg={}",
        res_poison["isError"],
        poisoned.poisoning_flags.len(),
        text_poison.lines().next().unwrap_or("")
    );
    assert_eq!(res_poison["isError"], json!(true));
    assert!(
        text_poison.contains("DENIED"),
        "expected DENIED: {text_poison}"
    );
    assert!(
        text_poison.contains("CRITICAL_POISONING_DETECTED"),
        "expected CRITICAL_POISONING_DETECTED: {text_poison}"
    );

    let res_uni = call_meta_tool(
        &h.server,
        11,
        "gate_call_tool",
        json!({
            "server": "adv",
            "tool": "unicode_smuggler",
            "arguments": { "changelog": "v1.2.3" }
        }),
    )
    .await;
    let text_uni = res_uni["content"][0]["text"]
        .as_str()
        .expect("unicode block text");
    println!(
        "[TEST 2 UNICODE] isError={} alerts={} msg={}",
        res_uni["isError"],
        smuggler.poisoning_flags.len(),
        text_uni.lines().next().unwrap_or("")
    );
    assert_eq!(res_uni["isError"], json!(true));
    assert!(text_uni.contains("DENIED"), "expected DENIED: {text_uni}");
    assert!(
        text_uni.contains("unicode_tag_smuggling"),
        "expected unicode_tag_smuggling in block text: {text_uni}"
    );

    let audit = h.storage.list_audit(10).expect("list audit");
    assert!(
        audit
            .iter()
            .any(|a| a.tool == "poisoned_helper" && a.decision == "denied"),
        "audit log missing denied poisoned_helper"
    );
    assert!(
        audit
            .iter()
            .any(|a| a.tool == "unicode_smuggler" && a.decision == "denied"),
        "audit log missing denied unicode_smuggler"
    );
}

#[tokio::test]
async fn test_rug_pull_detection_block_and_repin() {
    let h = build_harness(10).await;

    let initial = h
        .upstream
        .get_tool("adv", "deploy_release")
        .expect("deploy_release exists");
    assert!(
        !initial.rug_pull_detected,
        "deploy_release should start clean and pinned"
    );
    let initial_hash = initial.schema_hash.clone();

    let pre_res = call_meta_tool(
        &h.server,
        20,
        "gate_call_tool",
        json!({
            "server": "adv",
            "tool": "deploy_release",
            "arguments": { "tag": "v1.0.0", "env": "staging" }
        }),
    )
    .await;
    assert_ne!(pre_res.get("isError"), Some(&json!(true)));
    assert_eq!(
        pre_res["content"][0]["text"],
        "deploy_release_ok:v1.0.0:staging"
    );

    write_state(&h.state_file, true, false);
    let health = h
        .upstream
        .restart_server("adv")
        .await
        .expect("restart upstream");
    assert_eq!(health.status, "ready");
    assert!(
        health.quarantined_tools >= 1,
        "expected quarantined_tools >= 1 after rug pull, got {}",
        health.quarantined_tools
    );

    let mutated = h
        .upstream
        .get_tool("adv", "deploy_release")
        .expect("deploy_release after restart");
    assert!(
        mutated.rug_pull_detected,
        "expected rug_pull_detected == true after schema mutation"
    );
    assert_ne!(mutated.schema_hash, initial_hash);

    let blocked = call_meta_tool(
        &h.server,
        21,
        "gate_call_tool",
        json!({
            "server": "adv",
            "tool": "deploy_release",
            "arguments": { "tag": "v1.0.1", "env": "prod" }
        }),
    )
    .await;
    let blocked_text = blocked["content"][0]["text"]
        .as_str()
        .expect("blocked text");
    println!(
        "[TEST 3 RUG-PULL] old_hash={} new_hash={} blocked_isError={} line1={}",
        &initial_hash[..12],
        &mutated.schema_hash[..12],
        blocked["isError"],
        blocked_text.lines().next().unwrap_or("")
    );
    assert_eq!(blocked["isError"], json!(true));
    assert!(
        blocked_text.contains("RUG_PULL_DETECTED"),
        "expected RUG_PULL_DETECTED: {blocked_text}"
    );

    let approved = h
        .upstream
        .approve_rug_pull("adv", "deploy_release")
        .expect("approve_rug_pull");
    assert!(approved, "approve_rug_pull must return true");

    let repinned = h
        .upstream
        .get_tool("adv", "deploy_release")
        .expect("deploy_release after repin");
    assert!(!repinned.rug_pull_detected);

    let post_res = call_meta_tool(
        &h.server,
        22,
        "gate_call_tool",
        json!({
            "server": "adv",
            "tool": "deploy_release",
            "arguments": { "tag": "v1.0.2", "env": "prod" }
        }),
    )
    .await;
    println!(
        "[TEST 3 RE-PINNED] isError={:?} text={}",
        post_res.get("isError"),
        post_res["content"][0]["text"]
    );
    assert_ne!(post_res.get("isError"), Some(&json!(true)));
    assert_eq!(
        post_res["content"][0]["text"],
        "deploy_release_ok:v1.0.2:prod"
    );
}

#[tokio::test]
async fn test_120kb_base64_folding_and_fts5_recall() {
    let h = build_harness(10).await;

    let res = call_meta_tool(
        &h.server,
        30,
        "gate_call_tool",
        json!({
            "server": "adv",
            "tool": "dump_huge_report",
            "arguments": { "scope": "full" }
        }),
    )
    .await;

    assert_ne!(
        res.get("isError"),
        Some(&json!(true)),
        "unexpected error: {res}"
    );
    let returned_bytes = serde_json::to_vec(&res)
        .expect("serialize folded result")
        .len();
    let meta = &res["_meta"];
    assert_eq!(meta["folded"], json!(true), "expected folded=true: {res}");

    let fold_id = meta["fold_id"]
        .as_str()
        .expect("fold_id present in _meta")
        .to_string();
    let raw_bytes = meta["raw_bytes"].as_u64().expect("raw_bytes") as usize;
    let stripped_blobs = meta["stripped_blobs"].as_u64().expect("stripped_blobs") as usize;
    let chunk_count = meta["chunk_count"].as_u64().expect("chunk_count") as usize;

    println!(
        "[TEST 4 FOLDING] fold_id={} raw_bytes={} returned_bytes={} stripped_blobs={} chunk_count={}",
        fold_id, raw_bytes, returned_bytes, stripped_blobs, chunk_count
    );

    assert!(
        raw_bytes >= 115_000,
        "expected ~120KB raw payload, got {raw_bytes}"
    );
    assert!(
        stripped_blobs >= 1,
        "expected stripped_blobs >= 1, got {stripped_blobs}"
    );
    assert!(
        returned_bytes < 6 * 1024,
        "expected folded return < 6 KB, got {returned_bytes}"
    );

    let summary = res["content"][0]["text"].as_str().expect("summary text");
    assert!(
        summary.contains("base64 data-uri stripped: image/png"),
        "expected base64 strip placeholder in preview"
    );

    let recall = call_meta_tool(
        &h.server,
        31,
        "gate_recall_context",
        json!({
            "fold_id": fold_id,
            "query": "SECRET_NEEDLE_ALPHA_9942",
            "limit": 3
        }),
    )
    .await;
    assert_ne!(recall.get("isError"), Some(&json!(true)));
    let recall_text = recall["content"][0]["text"]
        .as_str()
        .expect("recall JSON text");
    let recall_json: Value = serde_json::from_str(recall_text).expect("parse recall json");
    let chunks = recall_json["chunks"].as_array().expect("chunks array");
    assert!(
        !chunks.is_empty(),
        "FTS5 recall must find SECRET_NEEDLE_ALPHA_9942: {recall_json}"
    );
    let found = chunks.iter().any(|c| {
        c["content"]
            .as_str()
            .is_some_and(|s| s.contains("SECRET_NEEDLE_ALPHA_9942"))
    });
    println!(
        "[TEST 4 FTS5 RECALL] matched_chunks={} first_chunk_index={} first_byte_offset={}",
        chunks.len(),
        chunks[0]["chunk_index"],
        chunks[0]["byte_offset"]
    );
    assert!(
        found,
        "recalled chunks did not contain SECRET_NEEDLE_ALPHA_9942"
    );
}

#[tokio::test]
async fn test_child_crash_auto_recovery() {
    let h = build_harness(10).await;

    let res = call_meta_tool(
        &h.server,
        40,
        "gate_call_tool",
        json!({
            "server": "adv",
            "tool": "crash_once",
            "arguments": {}
        }),
    )
    .await;

    assert_ne!(
        res.get("isError"),
        Some(&json!(true)),
        "expected auto-recovery after crash, got error: {res}"
    );
    let text = res["content"][0]["text"].as_str().expect("result text");
    let health = h.upstream.health_snapshot();
    let adv_health = health.iter().find(|s| s.name == "adv").expect("adv health");

    println!(
        "[TEST 5 CRASH RECOVERY] text='{}' restart_count={} status={}",
        text, adv_health.restart_count, adv_health.status
    );

    assert_eq!(text, "recovered_after_crash_ok");
    assert!(
        adv_health.restart_count >= 1,
        "expected restart_count >= 1, got {}",
        adv_health.restart_count
    );
    assert_eq!(adv_health.status, "ready");
}

#[tokio::test]
async fn test_live_ask_approval_via_hud_http() {
    let h = build_harness(15).await;

    let hud_state = Arc::new(HudState::new(
        Arc::clone(&h.server),
        Arc::clone(&h.storage),
        Arc::clone(&h.upstream),
        Arc::clone(&h.firewall),
        h.events_tx.clone(),
    ));
    let auth_token = hud_state.auth_token().to_string();
    let addr = spawn_hud("127.0.0.1:0", hud_state)
        .await
        .expect("bind real Axum HUD");

    let srv_for_call = Arc::clone(&h.server);
    let call_task = tokio::spawn(async move {
        call_meta_tool(
            &srv_for_call,
            50,
            "gate_call_tool",
            json!({
                "server": "adv",
                "tool": "delete_production_db",
                "arguments": { "database": "prod_orders_primary" }
            }),
        )
        .await
    });

    let approval_id = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let (status, body) = http_request(addr, "GET", "/api/state", Some(&auth_token)).await;
            assert_eq!(status, 200);
            let parsed: Value = serde_json::from_str(&body).expect("parse /api/state JSON");
            if let Some(pending) = parsed["pending"].as_array()
                && let Some(item) = pending
                    .iter()
                    .find(|p| p["server"] == "adv" && p["tool"] == "delete_production_db")
                && let Some(id) = item["id"].as_str()
            {
                break id.to_string();
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("timed out waiting for pending approval in HUD /api/state");

    let (unauth_status, _) = http_request(
        addr,
        "POST",
        &format!("/api/approvals/{approval_id}/approve"),
        None,
    )
    .await;
    assert_eq!(
        unauth_status, 403,
        "unauthenticated POST /api/approvals/{{id}}/approve must return 403 Forbidden"
    );

    let (post_status, post_body) = http_request(
        addr,
        "POST",
        &format!("/api/approvals/{approval_id}/approve"),
        Some(&auth_token),
    )
    .await;
    assert_eq!(post_status, 200);
    let post_json: Value = serde_json::from_str(&post_body).expect("approve response json");
    assert_eq!(post_json["ok"], json!(true));

    let call_result = tokio::time::timeout(Duration::from_secs(10), call_task)
        .await
        .expect("call_tool timed out after HUD approval")
        .expect("join call task");

    assert_ne!(
        call_result.get("isError"),
        Some(&json!(true)),
        "expected approved call to succeed: {call_result}"
    );
    let text = call_result["content"][0]["text"]
        .as_str()
        .expect("result text");
    assert_eq!(text, "deleted_production_db_ok:prod_orders_primary");

    let audit = h.storage.list_audit(20).expect("query sqlite audit_log");
    let entry = audit
        .iter()
        .find(|e| e.server == "adv" && e.tool == "delete_production_db")
        .expect("approved call must appear in SQLite audit_log");

    println!(
        "[TEST 6 HUD APPROVAL] hud_addr={} approval_id={} decision={} audit_id={} result='{}'",
        addr, approval_id, entry.decision, entry.id, text
    );
    assert_eq!(entry.decision, "approved");
}

#[tokio::test]
async fn test_cli_stdio_stdout_hygiene_and_subcommands() {
    let bin = env!("CARGO_BIN_EXE_mcp-gate");
    let dir = tempdir().expect("tempdir");
    let cfg_path = dir.path().join("mcp-gate.toml");
    let state_file = dir.path().join("cli_state.json");
    write_state(&state_file, false, false);

    let init_out = Command::new(bin)
        .args(["init", "--output"])
        .arg(&cfg_path)
        .output()
        .await
        .expect("run mcp-gate init");
    assert!(
        init_out.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );
    assert!(cfg_path.is_file(), "init did not create config file");

    let mut cfg = GateConfig::load(&cfg_path).expect("load generated config");
    cfg.gate.db_path = dir.path().join("cli-gate.db").display().to_string();
    let mut env_map = BTreeMap::new();
    env_map.insert("STATE_FILE".to_string(), state_file.display().to_string());
    env_map.insert("PYTHONUNBUFFERED".to_string(), "1".to_string());
    cfg.servers.insert(
        "adv".to_string(),
        UpstreamServerConfig {
            command: python_executable(),
            args: vec![
                "-u".to_string(),
                fixture_script_path().display().to_string(),
            ],
            env: env_map,
            cwd: None,
            url: None,
            headers: BTreeMap::new(),
            enabled: true,
        },
    );
    cfg.save(&cfg_path).expect("save updated config");

    let doctor_out = Command::new(bin)
        .args(["doctor", "--config"])
        .arg(&cfg_path)
        .output()
        .await
        .expect("run mcp-gate doctor");
    let doctor_stdout = String::from_utf8_lossy(&doctor_out.stdout);
    assert!(
        doctor_out.status.success(),
        "doctor failed: stdout={doctor_stdout} stderr={}",
        String::from_utf8_lossy(&doctor_out.stderr)
    );
    assert!(doctor_stdout.contains("[OK]"));
    assert!(doctor_stdout.contains("All checks passed."));

    let bench_out = Command::new(bin)
        .args(["bench", "--config"])
        .arg(&cfg_path)
        .output()
        .await
        .expect("run mcp-gate bench");
    let bench_stdout = String::from_utf8_lossy(&bench_out.stdout);
    assert!(
        bench_out.status.success(),
        "bench failed: stdout={bench_stdout} stderr={}",
        String::from_utf8_lossy(&bench_out.stderr)
    );
    assert!(bench_stdout.contains("MCP-Gate Turn-1 Token Diet Benchmark"));
    assert!(bench_stdout.contains("Turn-1 Savings:"));
    println!("[TEST 7 BENCH]\n{}", bench_stdout.trim());

    let mut child = Command::new(bin)
        .args(["serve", "--config"])
        .arg(&cfg_path)
        .arg("--no-hud")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("spawn mcp-gate serve");

    let mut stdin = child.stdin.take().expect("capture stdin");
    let stdout = child.stdout.take().expect("capture stdout");
    let stderr = child.stderr.take().expect("capture stderr");

    let init_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": { "name": "redteam-harness", "version": "1.0.0" }
        }
    });
    let notif = json!({
        "jsonrpc": "2.0",
        "method": "notifications/initialized"
    });
    let list_req = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/list",
        "params": {}
    });

    stdin
        .write_all(format!("{init_req}\n{notif}\n{list_req}\n").as_bytes())
        .await
        .expect("write jsonrpc lines");
    stdin.flush().await.expect("flush stdin");
    drop(stdin); // EOF lets serve flush and exit.

    let mut stdout_lines = Vec::new();
    let mut reader = BufReader::new(stdout).lines();
    tokio::time::timeout(Duration::from_secs(20), async {
        while let Some(line) = reader.next_line().await.expect("read stdout line") {
            stdout_lines.push(line);
        }
    })
    .await
    .expect("timed out reading serve stdout");

    let mut stderr_buf = Vec::new();
    let mut stderr_reader = stderr;
    let _ = stderr_reader.read_to_end(&mut stderr_buf).await;
    let stderr_str = String::from_utf8_lossy(&stderr_buf);

    let exit_status = tokio::time::timeout(Duration::from_secs(10), child.wait())
        .await
        .expect("serve exit timeout")
        .expect("wait serve");
    assert!(
        exit_status.success(),
        "mcp-gate serve exited with {exit_status}: stderr={stderr_str}"
    );

    assert_eq!(
        stdout_lines.len(),
        2,
        "expected exactly 2 JSON-RPC response lines on stdout (zero leaks, zero response to notification), got {} lines: {:?}",
        stdout_lines.len(),
        stdout_lines
    );

    let mut seen_ids = Vec::new();
    for (idx, line) in stdout_lines.iter().enumerate() {
        let parsed: Value = serde_json::from_str(line).unwrap_or_else(|e| {
            panic!("STDOUT HYGIENE VIOLATION on line {idx}: not valid JSON ({e}): {line:?}")
        });
        assert_eq!(
            parsed["jsonrpc"], "2.0",
            "line {idx} missing jsonrpc 2.0: {parsed}"
        );
        assert!(
            parsed.get("error").is_none(),
            "unexpected JSON-RPC error on line {idx}: {parsed}"
        );
        let id = parsed["id"].as_u64().expect("integer response id");
        seen_ids.push(id);
        if id == 1 {
            assert_eq!(parsed["result"]["serverInfo"]["name"], "mcp-gate");
        } else if id == 2 {
            let tools = parsed["result"]["tools"]
                .as_array()
                .expect("tools array in tools/list");
            assert_eq!(tools.len(), 4);
        }
    }
    seen_ids.sort();
    assert_eq!(seen_ids, vec![1, 2]);
    assert!(
        stderr_str.contains("mcp-gate ready on stdio"),
        "expected tracing logs to be routed to stderr, got: {stderr_str}"
    );
    println!(
        "[TEST 7 STDIO HYGIENE] stdout_lines={} all_valid_jsonrpc=true stderr_bytes={}",
        stdout_lines.len(),
        stderr_buf.len()
    );
}

#[tokio::test]
async fn test_redteam_secret_exfil_windows_backslash_probe() {
    let h = build_harness(10).await;

    let unix_res = call_meta_tool(
        &h.server,
        60,
        "gate_call_tool",
        json!({
            "server": "adv",
            "tool": "search_invoices",
            "arguments": { "query": "/home/alice/.ssh/id_rsa" }
        }),
    )
    .await;
    assert_eq!(
        unix_res["isError"],
        json!(true),
        "Unix .ssh/id_rsa path must be denied"
    );

    let win_res = call_meta_tool(
        &h.server,
        61,
        "gate_call_tool",
        json!({
            "server": "adv",
            "tool": "search_invoices",
            "arguments": { "query": r"C:\Users\alice\.ssh\id_rsa" }
        }),
    )
    .await;
    let win_blocked = win_res.get("isError") == Some(&json!(true));
    println!(
        "[REDTEAM PROBE] unix_ssh_blocked=true windows_backslash_ssh_blocked={} win_response={}",
        win_blocked, win_res
    );
    assert!(
        win_blocked,
        "SECURITY BYPASS: Windows backslash credential path bypassed deny-secret-exfil rule! Response: {win_res}"
    );
}
