# TraceGuard Design Specification — v5.0 (Final / GO)

**Status:** Signed Off (v5.0 Final — `AggregationGroup` dataclass schema finalized)
**Scope:** Lightweight, read-only Python MCP server (`stdio` JSON-RPC) for bounded local Linux log forensic investigation.

## 1. Architectural Guardrails
- **Read-only local inspection:** No shell execution, no log mutation, no model training or fine-tuning.
- **Resource bounds:**
  - Global execution deadline: `10.0s` ceiling per invocation.
  - Per-match regex timeout: dynamically capped at `min(2.0s, remaining_deadline)` via `regex>=2024.0.0` to prevent ReDoS.
  - Per-call scan limit: `25 MiB` (`26_214_400` bytes).
  - Line truncation cap: `4,096` characters with explicit `truncated` flag while snapping cursor advancement to whole lines.
  - Aggregation memory cap: `10,000` unique groups by default (`groups_truncated` flag when exceeded).
- **Sanitization:** Strips ANSI CSI/OSC/DCS/ESC escape sequences and neutralizes C0/C1 control characters before returning output to the LLM.

## 2. Stateless Cursor Format
URL-safe Base64-encoded JSON payload:
```json
{
  "path": "/var/log/auth.log",
  "dev": 2049,
  "ino": 1048576,
  "byte_offset": 65536,
  "file_size": 1048576,
  "pattern_hash": "a1b2c3d4"
}
```
- `(st_dev, st_ino)` mismatch -> `ERR_FILE_ROTATED`
- `st_size < byte_offset` -> `ERR_FILE_TRUNCATED`
- `path` or `pattern_hash` mismatch -> `ERR_INVALID_CURSOR`

## 3. Core Dataclass Schemas (Finalized)
- `LogLine(line_number, byte_offset, timestamp, raw_content, truncated=False)`
- `AggregationGroup(group_value, count, first_seen=None, last_seen=None, sample_offset=None)`
- `SearchLogResult(status, file_path, matched_lines, total_bytes_scanned, next_cursor=None, deadline_exceeded=False, lines_scanned=0, matches_found=0)`
- `ContextLogResult(file_path, target_offset, target_line, before, after, reached_start_of_file=False, reached_end_of_file=False, utf8_replacement_applied=False)`
- `AggregationResult(status, file_path, aggregate_by_group, groups, total_groups_found, groups_truncated, next_cursor=None)`
- `TraceGuardError(code, message, file_path=None, details={})`

## 4. Registered MCP Interface
- **Tools:** `search_auth_logs`, `get_log_context`, `aggregate_top_attackers`
- **Prompt:** `start_investigation(log_type, target_file="/var/log/auth.log")`
