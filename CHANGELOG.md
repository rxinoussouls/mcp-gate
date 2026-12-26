# Changelog

## 0.1.0

- Stdio MCP multiplexer exposing four meta-tools (`gate_find_tools`, `gate_call_tool`, `gate_recall_context`, `gate_status`) with local BM25 tool search.
- SQLite FTS5 response folder with configurable `max_inline_bytes`, chunked pagination, and base64 blob stripping.
- SHA-256 schema pinning (`schema_pins`) to quarantine rug-pull mutations until re-pinned.
- Heuristic tool-poisoning and argument scanner for hidden Unicode tags, prompt-injection markers, and credential-exfil patterns.
- Ordered `allow` / `ask` / `deny` policy rules (`[[firewall.rules]]`) with interactive approval via the local SSE web HUD (`127.0.0.1:4770`, loopback host check, per-session token header).
- Supervised stdio upstream child processes with capped exponential backoff and manual restart.
- CLI subcommands: `serve`, `init`, `import`, `doctor`, `bench`, and `audit`.
