"""Data models and schemas for TraceGuard v5.0."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class CursorPayload:
    """Stateless, self-verifying cursor payload."""

    path: str
    dev: int
    ino: int
    byte_offset: int
    file_size: int
    pattern_hash: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class LogLine:
    """Single sanitized log entry with byte-accurate positioning."""

    line_number: int
    byte_offset: int
    timestamp: Optional[str]
    raw_content: str
    truncated: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class AggregationGroup:
    """Aggregated match statistics for a single named capture group value."""

    group_value: str
    count: int
    first_seen: Optional[str] = None
    last_seen: Optional[str] = None
    sample_offset: Optional[int] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class SearchLogResult:
    """Structured response payload for `search_auth_logs`."""

    status: str  # "complete", "partial", or "error"
    file_path: str
    matched_lines: List[LogLine]
    total_bytes_scanned: int
    next_cursor: Optional[str] = None
    deadline_exceeded: bool = False
    lines_scanned: int = 0
    matches_found: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class ContextLogResult:
    """Structured response payload for `get_log_context`."""

    file_path: str
    target_offset: int
    target_line: LogLine
    before: List[LogLine]
    after: List[LogLine]
    reached_start_of_file: bool = False
    reached_end_of_file: bool = False
    utf8_replacement_applied: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class AggregationResult:
    """Structured response payload for `aggregate_top_attackers`."""

    status: str  # "complete", "partial", or "error"
    file_path: str
    aggregate_by_group: str
    groups: List[AggregationGroup]
    total_groups_found: int
    groups_truncated: bool
    next_cursor: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class TraceGuardError:
    """Structured error payload returned on tool failures."""

    code: str
    message: str
    file_path: Optional[str] = None
    details: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "status": "error",
            "error": asdict(self),
        }
