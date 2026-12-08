"""Streaming Top-N aggregation engine over named regex capture groups."""

from __future__ import annotations

import time
from typing import Dict, Optional

from traceguard.config import (
    DEFAULT_DEADLINE_SECONDS,
    DEFAULT_MAX_BYTES_PER_CALL,
    DEFAULT_MAX_UNIQUE_GROUPS,
    DEFAULT_TOP_N,
    MAX_BYTES_PER_CALL,
    MAX_DEADLINE_SECONDS,
    MAX_LINE_LENGTH,
    MAX_REGEX_TIMEOUT_SECONDS,
    MAX_TOP_N,
    MAX_UNIQUE_GROUPS_CEILING,
    MIN_TOP_N,
)
from traceguard.engine._regex_compat import compile_pattern, search_with_timeout
from traceguard.models import AggregationGroup, AggregationResult, CursorPayload
from traceguard.utils.cursor import (
    compute_pattern_hash,
    decode_cursor,
    encode_cursor,
    validate_cursor_against_file,
)
from traceguard.utils.errors import (
    ERR_GROUP_NOT_FOUND,
    ERR_INVALID_ARGUMENT,
    TraceGuardException,
)
from traceguard.utils.platform import open_regular_log_file
from traceguard.utils.sanitization import decode_and_sanitize_line, extract_timestamp


def aggregate_top_attackers_engine(
    file_path: str,
    pattern: str,
    aggregate_by: str,
    top_n: int = DEFAULT_TOP_N,
    cursor: Optional[str] = None,
    max_unique_groups: int = DEFAULT_MAX_UNIQUE_GROUPS,
    deadline_seconds: float = DEFAULT_DEADLINE_SECONDS,
    max_bytes_per_call: int = DEFAULT_MAX_BYTES_PER_CALL,
) -> AggregationResult:
    """Stream-aggregate matches by a single named regex capture group.

    Enforces:
    - Named capture group existence check (`ERR_GROUP_NOT_FOUND`).
    - Memory cap via `max_unique_groups` (default 10,000) with `groups_truncated` flag.
    - 10-second execution deadline, 2.0-second per-regex cap, and 25 MiB per-call byte limit.
    - Stateless cursor pagination tied to file identity and pattern/group hash.
    """
    if not aggregate_by or not isinstance(aggregate_by, str):
        raise TraceGuardException(
            code=ERR_INVALID_ARGUMENT,
            message="aggregate_by must be a non-empty named capture group.",
            file_path=file_path,
        )
    if not (MIN_TOP_N <= top_n <= MAX_TOP_N):
        raise TraceGuardException(
            code=ERR_INVALID_ARGUMENT,
            message=f"top_n must be between {MIN_TOP_N} and {MAX_TOP_N}.",
            file_path=file_path,
        )
    if not (1 <= max_unique_groups <= MAX_UNIQUE_GROUPS_CEILING):
        raise TraceGuardException(
            code=ERR_INVALID_ARGUMENT,
            message=f"max_unique_groups must be between 1 and {MAX_UNIQUE_GROUPS_CEILING}.",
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
    if aggregate_by not in compiled.groupindex:
        raise TraceGuardException(
            code=ERR_GROUP_NOT_FOUND,
            message=f"Named capture group '{aggregate_by}' not found in regex pattern.",
            file_path=file_path,
            details={
                "aggregate_by": aggregate_by,
                "available_groups": sorted(compiled.groupindex.keys()),
            },
        )

    pattern_hash = compute_pattern_hash(pattern, mode=f"aggregate:{aggregate_by}")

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
        groups_map: Dict[str, AggregationGroup] = {}
        groups_truncated = False
        stopped_early = False

        deadline_ts = time.monotonic() + deadline_seconds

        while True:
            remaining = deadline_ts - time.monotonic()
            if remaining <= 0:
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

            sanitized, _, _ = decode_and_sanitize_line(raw_line, max_length=MAX_LINE_LENGTH)

            remaining = deadline_ts - time.monotonic()
            if remaining <= 0:
                current_offset = line_start_offset
                bytes_scanned -= raw_len
                stopped_early = True
                break

            per_regex_timeout = min(MAX_REGEX_TIMEOUT_SECONDS, remaining)
            match = search_with_timeout(
                compiled,
                sanitized,
                timeout_seconds=per_regex_timeout,
                file_path=identity.canonical_path,
            )
            if match is None:
                continue

            value = match.group(aggregate_by)
            if value is None:
                continue

            ts = extract_timestamp(sanitized)
            existing = groups_map.get(value)
            if existing is not None:
                existing.count += 1
                if ts is not None:
                    if existing.first_seen is None:
                        existing.first_seen = ts
                    existing.last_seen = ts
            else:
                if len(groups_map) >= max_unique_groups:
                    groups_truncated = True
                    continue
                groups_map[value] = AggregationGroup(
                    group_value=value,
                    count=1,
                    first_seen=ts,
                    last_seen=ts,
                    sample_offset=line_start_offset,
                )

        ranked = sorted(
            groups_map.values(),
            key=lambda g: (-g.count, g.group_value),
        )[:top_n]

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

        return AggregationResult(
            status=status,
            file_path=identity.canonical_path,
            aggregate_by_group=aggregate_by,
            groups=ranked,
            total_groups_found=len(groups_map),
            groups_truncated=groups_truncated,
            next_cursor=next_cursor,
        )
    finally:
        fh.close()
