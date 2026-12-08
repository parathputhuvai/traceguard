"""Regex compatibility layer preferring `regex` (with per-match timeout) over stdlib `re`."""

from __future__ import annotations

import re as _stdlib_re
from typing import Any, Optional

from traceguard.utils.errors import (
    ERR_REGEX_SYNTAX,
    ERR_REGEX_TIMEOUT,
    TraceGuardException,
)

try:
    import regex as _regex_lib  # type: ignore[import-untyped]

    HAS_REGEX_TIMEOUT = True
except ImportError:
    _regex_lib = _stdlib_re  # type: ignore[assignment]
    HAS_REGEX_TIMEOUT = False


def compile_pattern(pattern: str, file_path: Optional[str] = None) -> Any:
    """Compile a regular expression pattern, raising ERR_REGEX_SYNTAX on invalid syntax."""
    if not isinstance(pattern, str) or not pattern:
        raise TraceGuardException(
            code=ERR_REGEX_SYNTAX,
            message="Regex pattern must be a non-empty string.",
            file_path=file_path,
        )
    try:
        return _regex_lib.compile(pattern)
    except Exception as exc:
        raise TraceGuardException(
            code=ERR_REGEX_SYNTAX,
            message=f"Invalid regular expression syntax: {exc}",
            file_path=file_path,
            details={"pattern": pattern},
        ) from exc


def search_with_timeout(
    compiled_pattern: Any,
    text: str,
    timeout_seconds: float,
    file_path: Optional[str] = None,
) -> Any:
    """Execute regex search with a bounded timeout when the `regex` library is active."""
    effective_timeout = max(0.001, timeout_seconds)
    try:
        if HAS_REGEX_TIMEOUT:
            return compiled_pattern.search(text, timeout=effective_timeout)
        return compiled_pattern.search(text)
    except TimeoutError as exc:
        raise TraceGuardException(
            code=ERR_REGEX_TIMEOUT,
            message=f"Regex evaluation exceeded per-match timeout ({effective_timeout:.3f}s).",
            file_path=file_path,
            details={"timeout_seconds": effective_timeout},
        ) from exc
