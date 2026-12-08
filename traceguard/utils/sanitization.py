"""ANSI escape sequence stripping, control-char neutralization, and timestamp extraction."""

from __future__ import annotations

import re
from typing import Optional, Tuple

from traceguard.config import MAX_LINE_LENGTH

# Matches ANSI CSI, OSC, DCS/PM/APC, and 2-byte ESC sequences
_ANSI_ESCAPE_RE = re.compile(
    r"\x1B"
    r"(?:"
    r"\[[0-?]*[ -/]*[@-~]"          # CSI sequences (colors, cursor movement, etc.)
    r"|\][^\x07\x1B]*(?:\x07|\x1B\\)"  # OSC sequences (hyperlinks, window titles)
    r"|[PX^_][^\x1B]*\x1B\\"        # DCS / SOS / PM / APC sequences
    r"|[@-Z\\-_]"                   # 2-byte Fe sequences
    r")"
)

# Matches remaining C0/C1 unprintable control characters (preserving \t = 0x09)
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")

# Common Linux syslog & ISO-8601 timestamp prefixes
_TIMESTAMP_RE = re.compile(
    r"^(?:"
    r"(?P<iso>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)"
    r"|(?P<syslog>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})"
    r")"
)


def strip_ansi_and_controls(text: str) -> str:
    """Strip ANSI escape sequences and neutralize unprintable control characters."""
    cleaned = _ANSI_ESCAPE_RE.sub("", text)
    cleaned = _CONTROL_CHARS_RE.sub("", cleaned)
    return cleaned


def decode_and_sanitize_line(
    raw_bytes: bytes,
    max_length: int = MAX_LINE_LENGTH,
) -> Tuple[str, bool, bool]:
    """Decode raw UTF-8 log bytes, strip unsafe sequences, and bound line length.

    Returns:
        Tuple of (sanitized_text, truncated, utf8_replacement_applied).
    """
    # Strip trailing CR/LF before decoding/sanitizing
    stripped_bytes = raw_bytes.rstrip(b"\r\n")
    try:
        decoded = stripped_bytes.decode("utf-8", errors="strict")
        utf8_replaced = False
    except UnicodeDecodeError:
        decoded = stripped_bytes.decode("utf-8", errors="replace")
        utf8_replaced = True

    cleaned = strip_ansi_and_controls(decoded)
    if len(cleaned) > max_length:
        return cleaned[:max_length], True, utf8_replaced
    return cleaned, False, utf8_replaced


def extract_timestamp(sanitized_line: str) -> Optional[str]:
    """Extract a leading syslog or ISO-8601 timestamp from a log line if present."""
    match = _TIMESTAMP_RE.match(sanitized_line)
    if not match:
        return None
    return match.group("iso") or match.group("syslog")
