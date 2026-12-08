"""Forward-streaming regex log scanner with deadlines, byte caps, and stateless cursors."""

from __future__ import annotations

import time
from typing import List, Optional

from traceguard.config import (
    DEFAULT_DEADLINE_SECONDS,
    DEFAULT_MAX_BYTES_PER_CALL,
    DEFAULT_MAX_MATCHES,
    MAX_BYTES_PER_CALL,
    MAX_DEADLINE_SECONDS,
    MAX_LINE_LENGTH,
    MAX_MAX_MATCHES,
    MAX_REGEX_TIMEOUT_SECONDS,
    MIN_MAX_MATCHES,
)
from traceguard.engine._regex_compat import compile_pattern, search_with_timeout
from traceguard.models import CursorPayload, LogLine, SearchLogResult
from traceguard.utils.cursor import (
    compute_pattern_hash,
    decode_cursor,
    encode_cursor,
    validate_cursor_against_file,
)
from traceguard.utils.errors import ERR_INVALID_ARGUMENT, TraceGuardException
from traceguard.utils.platform import open_regular_log_file
from traceguard.utils.sanitization import decode_and_sanitize_line, extract_timestamp


def search_auth_logs_engine(
    file_path: str,
    pattern: str,
    cursor: Optional[str] = None,
    max_matches: int = DEFAULT_MAX_MATCHES,
    deadline_seconds: float = DEFAULT_DEADLINE_SECONDS,
    max_bytes_per_call: int = DEFAULT_MAX_BYTES_PER_CALL,
) -> SearchLogResult:
    """Stream-scan a local Linux log file for lines matching `pattern`.

    Enforces:
    - Bounded execution deadline (max 10.0s) and per-regex timeout (max 2.0s).
    - Bounded byte inspection cap per invocation (max 25 MiB).
    - Whole-line cursor advancement with inode/device rotation detection.
    - ANSI escape stripping, control-char neutralization, and line truncation.
    """
    if not (MIN_MAX_MATCHES <= max_matches <= MAX_MAX_MATCHES):
        raise TraceGuardException(
            code=ERR_INVALID_ARGUMENT,
            message=f"max_matches must be between {MIN_MAX_MATCHES} and {MAX_MAX_MATCHES}.",
            file_path=file_path,
        )
    if deadline_seconds <= 0 or deadline_seconds > MAX_DEADLINE_SECONDS:
        raise TraceGuardException(
            code=ERR_INVALID_ARGUMENT,
            message=f"deadline_seconds must be > 0 and <= {MAX_DEADLINE_SECONDS}.",
            file_path=file_path,
        )
    if max_bytes_per_call <= 0 or max_bytes_per_call > MAX_BYTES_PER_CALL:
        raise TraceGuardException(
            code=ERR_INVALID_ARGUMENT,
            message=f"max_bytes_per_call must be > 0 and <= {MAX_BYTES_PER_CALL}.",
            file_path=file_path,
        )

    compiled = compile_pattern(pattern, file_path=file_path)
    pattern_hash = compute_pattern_hash(pattern, mode="search")

    fh, identity = open_regular_log_file(file_path)
    try:
        start_offset = 0
        if cursor is not None:
            parsed_cursor = decode_cursor(cursor)
            validate_cursor_against_file(parsed_cursor, identity, pattern_hash)
            start_offset = parsed_cursor.byte_offset

        fh.seek(start_offset)
        current_offset = start_offset
        bytes_scanned = 0
        lines_scanned = 0
        matched_lines: List[LogLine] = []
        deadline_exceeded = False
        stopped_early = False

        deadline_ts = time.monotonic() + deadline_seconds

        while True:
            remaining = deadline_ts - time.monotonic()
            if remaining <= 0:
                deadline_exceeded = True
                stopped_early = True
                break

            if bytes_scanned >= max_bytes_per_call:
                stopped_early = True
                break

            line_start_offset = current_offset
            raw_line = fh.readline()
            if not raw_line:
                break

            raw_len = len(raw_line)
            current_offset += raw_len
            bytes_scanned += raw_len
            lines_scanned += 1

            sanitized, truncated, _ = decode_and_sanitize_line(raw_line, max_length=MAX_LINE_LENGTH)

            remaining = deadline_ts - time.monotonic()
            if remaining <= 0:
                # Rewind cursor to the start of this uninspected line so nothing is skipped
                current_offset = line_start_offset
                bytes_scanned -= raw_len
                lines_scanned -= 1
                deadline_exceeded = True
                stopped_early = True
                break

            per_regex_timeout = min(MAX_REGEX_TIMEOUT_SECONDS, remaining)
            match = search_with_timeout(
                compiled,
                sanitized,
                timeout_seconds=per_regex_timeout,
                file_path=identity.canonical_path,
            )
            if match is not None:
                matched_lines.append(
                    LogLine(
                        line_number=lines_scanned,
                        byte_offset=line_start_offset,
                        timestamp=extract_timestamp(sanitized),
                        raw_content=sanitized,
                        truncated=truncated,
                    )
                )
                if len(matched_lines) >= max_matches:
                    stopped_early = True
                    break

        has_more = current_offset < identity.size
        next_cursor: Optional[str] = None
        status = "complete"
        if stopped_early and has_more:
            status = "partial"
            next_cursor = encode_cursor(
                CursorPayload(
                    path=identity.canonical_path,
                    dev=identity.dev,
                    ino=identity.ino,
                    byte_offset=current_offset,
                    file_size=identity.size,
                    pattern_hash=pattern_hash,
                )
            )

        return SearchLogResult(
            status=status,
            file_path=identity.canonical_path,
            matched_lines=matched_lines,
            total_bytes_scanned=bytes_scanned,
            next_cursor=next_cursor,
            deadline_exceeded=deadline_exceeded,
            lines_scanned=lines_scanned,
            matches_found=len(matched_lines),
        )
    finally:
        fh.close()
