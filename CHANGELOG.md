# Changelog

## 0.2.1

- Fix macOS CI and release workflows after GitHub retired `macos-14` by switching back to `macos-latest` and consolidating `aarch64-apple-darwin` and `x86_64-apple-darwin` release builds onto a single macOS runner.

## 0.2.0

- Remote Streamable HTTP MCP upstream transport (`url` + `headers` in `[servers.*]`): `POST` JSON-RPC 2.0 with `Mcp-Session-Id` persistence, both `application/json` and `text/event-stream` SSE frame parsing, paginated `tools/list`, and identical SHA-256 schema pinning and poisoning scans.
- Shared local Streamable HTTP MCP daemon endpoint (`POST /mcp`) on the HUD listener (`127.0.0.1:4770/mcp`) with loopback `Host` enforcement and browser `Origin` + `X-MCP-Gate-Token` CSRF protection.
- `--http-only` flag on `mcp-gate serve` to run one shared local daemon for multiple IDEs with graceful Ctrl-C upstream shutdown.
- `mcp-gate import` now imports remote `url` / `serverUrl` + `headers` entries from `mcp.json`, and `mcp-gate doctor` validates HTTP upstream URLs.

## 0.1.0

- Stdio MCP multiplexer exposing four meta-tools (`gate_find_tools`, `gate_call_tool`, `gate_recall_context`, `gate_status`) with local BM25 tool search.
- SQLite FTS5 response folder with configurable `max_inline_bytes`, chunked pagination, and base64 blob stripping.
- SHA-256 schema pinning (`schema_pins`) to quarantine rug-pull mutations until re-pinned.
- Heuristic tool-poisoning and argument scanner for hidden Unicode tags, prompt-injection markers, and credential-exfil patterns.
- Ordered `allow` / `ask` / `deny` policy rules (`[[firewall.rules]]`) with interactive approval via the local SSE web HUD (`127.0.0.1:4770`, loopback host check, per-session token header).
- Supervised stdio upstream child processes with capped exponential backoff and manual restart.
- CLI subcommands: `serve`, `init`, `import`, `doctor`, `bench`, and `audit`.
