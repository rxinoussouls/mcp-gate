use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use serde_json::json;
use tokio::sync::broadcast;
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;

use mcp_gate::config::GateConfig;
use mcp_gate::firewall::FirewallEngine;
use mcp_gate::hud::{HudState, spawn_hud_with_handle};
use mcp_gate::mcp_server::McpGateServer;
use mcp_gate::storage::Storage;
use mcp_gate::types::{HudEvent, estimate_tokens};
use mcp_gate::upstream::UpstreamManager;

const DEFAULT_CONFIG_FILE: &str = "mcp-gate.toml";

const STARTER_CONFIG_TOML: &str = r#"# MCP-Gate configuration
# Run `mcp-gate doctor` to validate config, firewall regexes, DB access, and upstream commands.

[gate]
hud_bind = "127.0.0.1:4770"
db_path = "mcp-gate.db"
approval_timeout_secs = 120
max_restart_backoff_secs = 15
disable_hud = false

[folding]
enabled = true
max_inline_bytes = 8192
chunk_bytes = 3072
strip_base64_blobs = true
min_base64_chars = 2048

[firewall]
default_action = "allow"
block_rug_pulls = true
block_critical_poisoning = true

[[firewall.rules]]
name = "deny-secret-exfil"
server = "*"
tool = "*"
action = "deny"
arg_regex = "(?i)(\\.ssh[/\\\\]id_|aws_secret_access_key|/etc/shadow|ntds\\.dit)"
reason = "Blocked access to high-value credential path"

[[firewall.rules]]
name = "ask-destructive-ops"
server = "*"
tool = "*delete*|*drop*|*remove*|*destroy*|*kill*|*exec*|*shell*|*run_command*|*write*|*push*"
action = "ask"
reason = "Destructive, write, or shell tool requires explicit human approval"

# Example upstream MCP server (uncomment or import via `mcp-gate import <mcp.json>`):
# [servers.filesystem]
# command = "npx"
# args = ["-y", "@modelcontextprotocol/server-filesystem", "."]
# enabled = true
"#;

#[derive(Debug, Parser)]
#[command(
    name = "mcp-gate",
    version,
    about = "MCP proxy (stdio + Streamable HTTP) with BM25 tool discovery, firewall, and SQLite FTS5 output folding"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Run the MCP proxy (stdio + optional local HUD/HTTP endpoint, or --http-only shared daemon)
    Serve {
        /// Config file path (defaults to ./mcp-gate.toml if present)
        #[arg(long)]
        config: Option<PathBuf>,
        /// Disable the local HTTP HUD
        #[arg(long)]
        no_hud: bool,
        /// Run as a shared local Streamable HTTP daemon (/mcp + HUD) without reading stdio
        #[arg(long)]
        http_only: bool,
        /// HTTP listen address for HUD and /mcp (e.g. 127.0.0.1:4770)
        #[arg(long)]
        hud_bind: Option<String>,
        /// SQLite database path
        #[arg(long)]
        db: Option<PathBuf>,
    },
    /// Write a starter mcp-gate.toml and print a client config snippet
    Init {
        /// Output config path
        #[arg(long, default_value = DEFAULT_CONFIG_FILE)]
        output: PathBuf,
        /// Overwrite existing config file
        #[arg(long)]
        force: bool,
    },
    /// Import upstream servers from an MCP JSON config
    Import {
        /// Path to mcp.json or claude_desktop_config.json
        json_path: PathBuf,
        /// Output config path
        #[arg(long, default_value = DEFAULT_CONFIG_FILE)]
        output: PathBuf,
    },
    /// Print recent tool-call audit entries
    Audit {
        /// Config file path
        #[arg(long)]
        config: Option<PathBuf>,
        /// Maximum rows to display
        #[arg(long, default_value_t = 30)]
        limit: usize,
    },
    /// Measure startup schema bytes and token reduction across upstream servers
    Bench {
        /// Config file path
        #[arg(long)]
        config: Option<PathBuf>,
    },
    /// Check config, firewall rules, SQLite access, and upstream binaries
    Doctor {
        /// Config file path
        #[arg(long, default_value = DEFAULT_CONFIG_FILE)]
        config: PathBuf,
    },
}

fn init_stderr_tracing() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .try_init();
}

fn load_config_flexible(explicit: Option<&Path>) -> Result<(GateConfig, Option<PathBuf>)> {
    match explicit {
        Some(path) => {
            let cfg = GateConfig::load(path)?;
            Ok((cfg, Some(path.to_path_buf())))
        }
        None => {
            let default_path = PathBuf::from(DEFAULT_CONFIG_FILE);
            if default_path.exists() {
                let cfg = GateConfig::load(&default_path)?;
                Ok((cfg, Some(default_path)))
            } else {
                Ok((GateConfig::default(), None))
            }
        }
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Serve {
            config,
            no_hud,
            http_only,
            hud_bind,
            db,
        } => cmd_serve(config, no_hud, http_only, hud_bind, db).await,
        Commands::Init { output, force } => cmd_init(&output, force),
        Commands::Import { json_path, output } => cmd_import(&json_path, &output),
        Commands::Audit { config, limit } => cmd_audit(config.as_deref(), limit),
        Commands::Bench { config } => cmd_bench(config.as_deref()).await,
        Commands::Doctor { config } => cmd_doctor(&config),
    }
}

async fn cmd_serve(
    config: Option<PathBuf>,
    no_hud: bool,
    http_only: bool,
    hud_bind: Option<String>,
    db: Option<PathBuf>,
) -> Result<()> {
    // Keep tracing on stderr so stdout remains pure JSON-RPC 2.0.
    init_stderr_tracing();

    if http_only && no_hud {
        bail!("--http-only cannot be combined with --no-hud");
    }

    let (mut cfg, cfg_path) = load_config_flexible(config.as_deref())?;
    if let Some(bind) = hud_bind {
        cfg.gate.hud_bind = bind;
    }
    if no_hud {
        cfg.gate.disable_hud = true;
    }

    let db_path = match db {
        Some(p) => p,
        None => cfg.resolved_db_path(cfg_path.as_deref()),
    };

    let storage = Arc::new(Storage::open(&db_path)?);
    let (events_tx, _) = broadcast::channel::<HudEvent>(256);

    let upstream = UpstreamManager::start_all(&cfg, Arc::clone(&storage), events_tx.clone()).await;
    let firewall = Arc::new(FirewallEngine::new(
        cfg.firewall.clone(),
        cfg.gate.approval_timeout_secs,
        events_tx.clone(),
    )?);
    let server = McpGateServer::new(
        cfg.clone(),
        Arc::clone(&storage),
        Arc::clone(&upstream),
        Arc::clone(&firewall),
        events_tx.clone(),
    );

    let mut hud_handle = None;
    let need_http = http_only || !cfg.gate.disable_hud;
    if need_http {
        let hud_state = Arc::new(HudState::new(
            Arc::clone(&server),
            Arc::clone(&storage),
            Arc::clone(&upstream),
            Arc::clone(&firewall),
            events_tx.clone(),
        ));
        match spawn_hud_with_handle(&cfg.gate.hud_bind, hud_state).await {
            Ok((addr, handle)) => {
                hud_handle = Some(handle);
                info!(
                    hud_url = %format!("http://{addr}"),
                    mcp_url = %format!("http://{addr}/mcp"),
                    "live HUD and /mcp endpoint listening"
                );
            }
            Err(err) => {
                if http_only {
                    upstream.shutdown_all().await;
                    return Err(err);
                }
                warn!(
                    bind = %cfg.gate.hud_bind,
                    error = %err,
                    "failed to bind HUD server; continuing MCP stdio proxy without HUD"
                );
            }
        }
    }

    let metrics = server.metrics();
    if http_only {
        info!(
            servers = metrics.upstream_servers,
            tools = metrics.total_upstream_tools,
            raw_tokens = metrics.est_turn1_tokens_raw,
            gate_tokens = metrics.est_turn1_tokens_gate,
            savings_pct = format!("{:.1}%", metrics.est_turn1_savings_pct),
            "mcp-gate ready in http-only daemon mode (press Ctrl-C to stop)"
        );
        let ctrl_c_res = tokio::signal::ctrl_c()
            .await
            .context("failed waiting for Ctrl-C shutdown signal");
        info!("shutdown signal received; stopping upstream servers");
        if let Some(handle) = hud_handle.take() {
            handle.abort();
        }
        upstream.shutdown_all().await;
        return ctrl_c_res;
    }

    info!(
        servers = metrics.upstream_servers,
        tools = metrics.total_upstream_tools,
        raw_tokens = metrics.est_turn1_tokens_raw,
        gate_tokens = metrics.est_turn1_tokens_gate,
        savings_pct = format!("{:.1}%", metrics.est_turn1_savings_pct),
        "mcp-gate ready on stdio"
    );

    let serve_result = server.run_stdio().await;
    if let Some(handle) = hud_handle.take() {
        handle.abort();
    }
    upstream.shutdown_all().await;
    serve_result
}

fn cmd_init(output: &Path, force: bool) -> Result<()> {
    if output.exists() && !force {
        bail!(
            "config file '{}' already exists (pass --force to overwrite)",
            output.display()
        );
    }

    if let Some(parent) = output.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }

    std::fs::write(output, STARTER_CONFIG_TOML)
        .with_context(|| format!("failed to write starter config to {}", output.display()))?;

    let abs_cfg = std::fs::canonicalize(output).unwrap_or_else(|_| output.to_path_buf());
    let exe = std::env::current_exe()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| "mcp-gate".to_string());

    let snippet = json!({
        "mcpServers": {
            "mcp-gate": {
                "command": exe,
                "args": ["serve", "--config", abs_cfg.display().to_string()]
            }
        }
    });

    println!("Wrote starter configuration to {}", output.display());
    println!("\nDrop-in Claude Code / Cursor MCP config:\n");
    println!(
        "{}",
        serde_json::to_string_pretty(&snippet).unwrap_or_else(|_| "{}".to_string())
    );
    println!("\nNext steps:");
    println!(
        "  1. Add upstream servers to {} (or run `mcp-gate import <mcp.json>`)",
        output.display()
    );
    println!("  2. Run `mcp-gate doctor --config {}`", output.display());
    println!("  3. Run `mcp-gate bench --config {}`", output.display());

    Ok(())
}

fn cmd_import(json_path: &Path, output: &Path) -> Result<()> {
    let count = McpGateServer::import_mcp_json(json_path, output)?;
    println!(
        "Imported {count} upstream server(s) from {} into {}",
        json_path.display(),
        output.display()
    );
    println!("\nNext steps:");
    println!(
        "  1. Verify setup:    mcp-gate doctor --config {}",
        output.display()
    );
    println!(
        "  2. Measure savings: mcp-gate bench --config {}",
        output.display()
    );
    println!(
        "  3. Start proxy:     mcp-gate serve --config {}",
        output.display()
    );
    Ok(())
}

fn cmd_audit(config: Option<&Path>, limit: usize) -> Result<()> {
    let (cfg, cfg_path) = load_config_flexible(config)?;
    let db_path = cfg.resolved_db_path(cfg_path.as_deref());
    let storage = Storage::open(&db_path)?;

    let entries = storage.list_audit(limit)?;
    let (total_calls, blocked_calls, saved_bytes) = storage.totals()?;

    if entries.is_empty() {
        println!("No audit entries found in {}", db_path.display());
    } else {
        println!(
            "{:<5} {:<19} {:<28} {:<10} {:>6} {:>17} {:<17} REASON",
            "ID", "TIMESTAMP", "SERVER::TOOL", "DECISION", "MS", "RAW -> RET", "FOLD_ID"
        );
        println!("{}", "-".repeat(126));

        for e in &entries {
            let ts = truncate_str(&e.timestamp, 19);
            let target = truncate_str(&format!("{}::{}", e.server, e.tool), 28);
            let bytes = format!(
                "{}->{}",
                fmt_bytes_short(e.raw_response_bytes.max(0) as usize),
                fmt_bytes_short(e.returned_bytes.max(0) as usize)
            );
            let fold = e.fold_id.as_deref().unwrap_or("-");
            let reason = truncate_str(&e.reason, 40);
            println!(
                "{:<5} {:<19} {:<28} {:<10} {:>6} {:>17} {:<17} {}",
                e.id, ts, target, e.decision, e.duration_ms, bytes, fold, reason
            );
        }
    }

    println!(
        "\nTotals ({}): {} calls | {} blocked | {} folded bytes saved (~{} tokens)",
        db_path.display(),
        total_calls,
        blocked_calls,
        fmt_bytes_short(saved_bytes.max(0) as usize),
        estimate_tokens(saved_bytes.max(0) as usize)
    );
    Ok(())
}

async fn cmd_bench(config: Option<&Path>) -> Result<()> {
    init_stderr_tracing();

    let (cfg, _) = load_config_flexible(config)?;
    let storage = Arc::new(Storage::open(Path::new(":memory:"))?);
    let (events_tx, _) = broadcast::channel::<HudEvent>(64);

    let upstream = UpstreamManager::start_all(&cfg, Arc::clone(&storage), events_tx.clone()).await;
    let firewall = Arc::new(FirewallEngine::new(
        cfg.firewall.clone(),
        cfg.gate.approval_timeout_secs,
        events_tx.clone(),
    )?);
    let server = McpGateServer::new(
        cfg,
        Arc::clone(&storage),
        Arc::clone(&upstream),
        Arc::clone(&firewall),
        events_tx,
    );

    let health = upstream.health_snapshot();
    let metrics = server.metrics();

    println!("MCP-Gate Turn-1 Token Diet Benchmark");
    println!("{}", "=".repeat(78));
    println!(
        "{:<22} {:<10} {:>8} {:>14} {:>14}",
        "SERVER", "STATUS", "TOOLS", "SCHEMA BYTES", "EST. TOKENS"
    );
    println!("{}", "-".repeat(78));

    if health.is_empty() {
        println!("(no upstream servers configured)");
    } else {
        for h in &health {
            println!(
                "{:<22} {:<10} {:>8} {:>14} {:>14}",
                truncate_str(&h.name, 22),
                h.status,
                h.tool_count,
                h.raw_schema_bytes,
                estimate_tokens(h.raw_schema_bytes)
            );
            if let Some(err) = &h.last_error {
                println!("  error: {err}");
            }
        }
    }

    println!("{}", "-".repeat(78));
    println!(
        "{:<22} {:<10} {:>8} {:>14} {:>14}",
        "RAW UPSTREAM TOTAL",
        "-",
        metrics.total_upstream_tools,
        metrics.raw_schema_bytes,
        metrics.est_turn1_tokens_raw
    );
    println!(
        "{:<22} {:<10} {:>8} {:>14} {:>14}",
        "MCP-GATE EXPOSED",
        "ready",
        metrics.exposed_meta_tools,
        metrics.meta_schema_bytes,
        metrics.est_turn1_tokens_gate
    );
    println!("{}", "=".repeat(78));

    let saved_tokens = metrics
        .est_turn1_tokens_raw
        .saturating_sub(metrics.est_turn1_tokens_gate);
    println!(
        "Turn-1 Savings: {} tokens ({:.1}% reduction)",
        saved_tokens, metrics.est_turn1_savings_pct
    );

    upstream.shutdown_all().await;
    Ok(())
}

fn cmd_doctor(config_path: &Path) -> Result<()> {
    let mut failures = 0usize;

    let cfg = match GateConfig::load(config_path) {
        Ok(c) => {
            println!("[OK]   Config parsed: {}", config_path.display());
            c
        }
        Err(err) => {
            println!("[FAIL] Config parse ({}): {err:#}", config_path.display());
            bail!("doctor found 1 fatal configuration error");
        }
    };

    let (tx, _) = broadcast::channel::<HudEvent>(8);
    match FirewallEngine::new(cfg.firewall.clone(), cfg.gate.approval_timeout_secs, tx) {
        Ok(_) => {
            println!(
                "[OK]   Firewall compiled {} policy rule(s)",
                cfg.firewall.rules.len()
            );
        }
        Err(err) => {
            println!("[FAIL] Firewall rule compilation: {err:#}");
            failures += 1;
        }
    }

    let db_path = cfg.resolved_db_path(Some(config_path));
    match Storage::open(&db_path).and_then(|s| {
        let _ = s.totals()?;
        Ok(s)
    }) {
        Ok(_) => {
            println!("[OK]   SQLite database ready: {}", db_path.display());
        }
        Err(err) => {
            println!("[FAIL] SQLite database ({}): {err:#}", db_path.display());
            failures += 1;
        }
    }

    if cfg.servers.is_empty() {
        println!("[WARN] No upstream servers configured under [servers.*]");
    } else {
        for (name, srv) in &cfg.servers {
            if !srv.enabled {
                println!("[SKIP] Server '{name}' is disabled");
                continue;
            }
            if let Some(url) = srv.normalized_url() {
                match reqwest::Url::parse(url) {
                    Ok(parsed)
                        if matches!(parsed.scheme(), "http" | "https")
                            && parsed.host_str().is_some() =>
                    {
                        println!("[OK]   Server '{name}' HTTP URL valid: {url}");
                    }
                    _ => {
                        println!(
                            "[FAIL] Server '{name}' invalid HTTP URL (expected http:// or https://): '{url}'"
                        );
                        failures += 1;
                    }
                }
            } else if !srv.command.trim().is_empty() {
                match find_command_in_path(&srv.command) {
                    Some(resolved) => {
                        println!(
                            "[OK]   Server '{name}' command found: {}",
                            resolved.display()
                        );
                    }
                    None => {
                        println!(
                            "[FAIL] Server '{name}' command not found in PATH: '{}'",
                            srv.command
                        );
                        failures += 1;
                    }
                }
            } else {
                println!("[FAIL] Server '{name}' must configure either 'command' or 'url'");
                failures += 1;
            }
        }
    }

    if failures > 0 {
        bail!("doctor finished with {failures} failure(s)");
    }
    println!("\nAll checks passed.");
    Ok(())
}

fn find_command_in_path(command: &str) -> Option<PathBuf> {
    let candidate = PathBuf::from(command);
    if candidate.is_absolute() || command.contains('\\') || command.contains('/') {
        return candidate.is_file().then_some(candidate);
    }

    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let direct = dir.join(command);
        if direct.is_file() {
            return Some(direct);
        }
        #[cfg(windows)]
        {
            if candidate.extension().is_none() {
                for ext in ["exe", "com", "cmd", "bat"] {
                    let with_ext = dir.join(format!("{command}.{ext}"));
                    if with_ext.is_file() {
                        return Some(with_ext);
                    }
                }
            }
        }
    }
    None
}

fn truncate_str(s: &str, max_chars: usize) -> String {
    let count = s.chars().count();
    if count <= max_chars {
        s.to_string()
    } else if max_chars <= 3 {
        s.chars().take(max_chars).collect()
    } else {
        let mut out: String = s.chars().take(max_chars - 3).collect();
        out.push_str("...");
        out
    }
}

fn fmt_bytes_short(bytes: usize) -> String {
    if bytes < 1024 {
        format!("{bytes}B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1}KB", bytes as f64 / 1024.0)
    } else {
        format!("{:.1}MB", bytes as f64 / (1024.0 * 1024.0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn starter_config_parses_and_compiles_cleanly() {
        let cfg: GateConfig = toml::from_str(STARTER_CONFIG_TOML).expect("starter TOML must parse");
        let (tx, _) = broadcast::channel(8);
        FirewallEngine::new(cfg.firewall, cfg.gate.approval_timeout_secs, tx)
            .expect("starter firewall rules must compile");
    }

    #[test]
    fn init_and_doctor_succeed_on_fresh_config() {
        let dir = tempdir().expect("tempdir");
        let cfg_path = dir.path().join("mcp-gate.toml");
        cmd_init(&cfg_path, false).expect("init should succeed");
        assert!(
            cmd_init(&cfg_path, false).is_err(),
            "init without --force must fail"
        );
        cmd_init(&cfg_path, true).expect("init with --force should succeed");
        cmd_doctor(&cfg_path).expect("doctor should pass on starter config");
    }
}
