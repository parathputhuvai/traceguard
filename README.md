# TraceGuard

Lightweight, read-only Python **Model Context Protocol (MCP)** server enabling LLMs to safely investigate local Linux logs (such as `/var/log/auth.log`) without context-window exhaustion, ReDoS stalls, or terminal/prompt injection.

## Features
- **Bounded forward-streaming search (`search_auth_logs`):** Enforces a 10-second execution deadline, 2-second per-regex timeout (via `regex`), and 25 MiB per-call byte limit.
- **Stateless, rotation-safe pagination cursors:** URL-safe Base64 cursors bound to `(st_dev, st_ino)`, file size, and an 8-char SHA-256 pattern hash to detect log rotation (`ERR_FILE_ROTATED`) and truncation (`ERR_FILE_TRUNCATED`).
- **Top-N forensic aggregation (`aggregate_top_attackers`):** Streams and ranks named regex capture groups (`(?P<ip>...)`, `(?P<user>...)`) with `first_seen`, `last_seen`, `sample_offset`, and a 10,000-group memory ceiling.
- **Backward/forward context extraction (`get_log_context`):** Seeks around a target byte offset with bounded memory (`100 KiB` default) and safe UTF-8 boundary replacement detection.
- **Output sanitization:** Strips ANSI escape sequences and unprintable control characters from every returned log line.
- **Guided triage:** Ships with `SYSTEM_PROMPT.md` and the registered `start_investigation` MCP prompt (`ssh_bruteforce`, `sudo_abuse`, `auth_anomaly`).

## Installation

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

## Running the MCP Server

```bash
# Via console entry point
traceguard

# Or as a Python module
python3 -m traceguard
```

The server communicates over `stdio` JSON-RPC. See `examples/claude_desktop_config.json` for a ready-to-use MCP client configuration.

## Running Tests

```bash
pytest
# or without external test runner:
python3 -m unittest discover -s tests -v
```

## Project Layout

```text
traceguard/
├── pyproject.toml
├── README.md
├── SYSTEM_PROMPT.md
├── DESIGN_SPEC_v5.0.md
├── examples/
│   ├── sample_auth.log
│   └── claude_desktop_config.json
├── traceguard/
│   ├── server.py
│   ├── config.py
│   ├── models.py
│   ├── engine/
│   │   ├── scanner.py
│   │   ├── context.py
│   │   └── aggregator.py
│   └── utils/
│       ├── cursor.py
│       ├── sanitization.py
│       ├── platform.py
│       └── errors.py
└── tests/
```
