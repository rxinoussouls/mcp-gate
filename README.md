# mcp-gate

A single-binary Rust MCP proxy (stdio and Streamable HTTP) that sits between your MCP clients (Claude Code, Cursor, Claude Desktop, Antigravity) and your upstream MCP servers. Instead of loading every upstream tool schema into turn one and letting huge responses eat the context window, it exposes four meta-tools backed by local BM25 search, SQLite FTS5 folding, and a schema-pinning firewall.

![mcp-gate HUD](docs/hud.png)

## Measured token reduction

Turn-1 schema footprint measured with `mcp-gate bench` against a 207-tool upstream server (`est. tokens = ceil(bytes / 4)`):

| Surface | Tools exposed | Schema bytes | Est. tokens |
|---|---:|---:|---:|
| Raw upstream `tools/list` | 207 | 3,087,734 B | 771,934 tok |
| `mcp-gate` meta-tools | 4 | 1,571 B | 393 tok |

Oversized tool responses are folded out of active context too. In testing, a 120 KB response containing inline base64 blobs folded down to a 1.45 KB preview with a `fold_id` handle, while the full text stayed indexed in local SQLite FTS5 for on-demand lookup.

## Quick start

Build the release binary (`target/release/mcp-gate` or `target\release\mcp-gate.exe`):

```bash
cargo build --release
```

Import an existing Claude Desktop or Cursor `mcp.json` (or run `mcp-gate init` to generate a blank config), verify the config and upstream commands, and measure your turn-1 schema savings:

```bash
mcp-gate import path/to/mcp.json --output mcp-gate.toml
mcp-gate doctor --config mcp-gate.toml
mcp-gate bench --config mcp-gate.toml
```

Then replace the individual `mcpServers` entries in your editor config with one entry pointing at `mcp-gate`:

```json
{
  "mcpServers": {
    "mcp-gate": {
      "command": "/path/to/mcp-gate",
      "args": ["serve", "--config", "/path/to/mcp-gate.toml"]
    }
  }
}
```

In `serve` mode, `stdout` emits only newline-delimited JSON-RPC 2.0 frames and all logs go to `stderr`. The local web HUD and shared Streamable HTTP endpoint listen on `http://127.0.0.1:4770` (`POST /mcp`) unless you pass `--no-hud`.

### Shared local HTTP daemon

To share one set of upstream servers across multiple IDEs at once, run `mcp-gate` in daemon mode:

```bash
mcp-gate serve --http-only --config mcp-gate.toml
```

Then point any MCP client that supports Streamable HTTP at `http://127.0.0.1:4770/mcp`:

```json
{
  "mcpServers": {
    "mcp-gate": {
      "url": "http://127.0.0.1:4770/mcp"
    }
  }
}
```

`/mcp` checks loopback `Host` on every request and requires a loopback `Origin` plus `X-MCP-Gate-Token` whenever a browser `Origin` header is present, so local native MCP clients work directly while cross-origin browser CSRF stays blocked.

## How it works

- **Stdio and Streamable HTTP upstreams**: connects to local stdio child processes (`command` + `args`) and remote Streamable HTTP MCP servers (`url` + optional `headers`, JSON and SSE `text/event-stream` responses, `Mcp-Session-Id` tracking) behind the same firewall and tool index.
- **BM25 lazy routing**: replaces upstream `tools/list` output with four meta-tools (`gate_find_tools`, `gate_call_tool`, `gate_recall_context`, `gate_status`) so the model pulls schemas only for tools that match its query.
- **SQLite FTS5 folding**: strips long base64 blobs and splits responses larger than `max_inline_bytes` (default 8 KB) into indexed SQLite chunks, returning a short preview plus a `fold_id` for pagination or full-text search.
- **Schema-pinning firewall and policy rules**: hashes each tool's description and key-sorted `inputSchema` with SHA-256 on first sight to quarantine silent rug-pull changes, scans schemas and call arguments for hidden Unicode tags, prompt-injection markers, and credential-exfil patterns, and applies ordered `allow` / `ask` / `deny` rules with live HUD approval.
- **Supervised upstreams**: restarts crashed stdio child processes and reconnects expired HTTP sessions automatically with capped exponential backoff, and exposes manual per-server restart in the HUD.

## Policy config

Rules evaluate top to bottom; the first matching rule wins and falls back to `default_action`. See [examples/mcp-gate.toml](examples/mcp-gate.toml) for a full config with sample stdio servers.

```toml
[firewall]
default_action = "allow"
block_rug_pulls = true
block_critical_poisoning = true

[[firewall.rules]]
name = "deny-secret-paths"
server = "*"
tool = "*"
action = "deny"
arg_regex = '(?i)(\.ssh[/\\]id_|aws_secret_access_key|/etc/shadow|ntds\.dit)'
reason = "Blocked access to credential path"

[[firewall.rules]]
name = "ask-destructive-tools"
server = "*"
tool = "*delete*|*drop*|*remove*|*destroy*|*kill*|*exec*|*shell*|*run_command*|*write*|*push*"
action = "ask"
reason = "Requires approval in the HUD"
```

## Current limitations

- **No legacy SSE-only (`/sse`) upstreams**: remote HTTP upstreams must speak MCP Streamable HTTP (JSON-RPC over `POST`, returning JSON or `text/event-stream`). Legacy two-endpoint SSE servers still need a bridge.
- **Heuristic poisoning scanner**: regex, Unicode-tag, and pattern matching catch known injection tricks, not arbitrary natural-language prompt injection.
- **Single-user local SQLite**: `mcp-gate.db` is built for one local workstation, not multi-tenant or shared servers.
- **No OpenAI `/v1` HTTP proxy yet**: `mcp-gate` speaks MCP (stdio and Streamable HTTP `POST /mcp`), not OpenAI chat-completions endpoints.
- **Static config and HUD-backed approvals**: editing `mcp-gate.toml` requires restarting `mcp-gate serve`, and `ask` rules fail closed on timeout when running with `--no-hud`.

## License

MIT. See [LICENSE](LICENSE).
