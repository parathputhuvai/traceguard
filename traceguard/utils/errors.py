"""Structured error codes and exception types for TraceGuard v5.0."""

from __future__ import annotations

from typing import Any, Dict, Optional

from traceguard.models import TraceGuardError

# Structured error codes defined in TraceGuard v5.0
ERR_FILE_NOT_FOUND = "ERR_FILE_NOT_FOUND"
ERR_PERMISSION_DENIED = "ERR_PERMISSION_DENIED"
ERR_NOT_REGULAR_FILE = "ERR_NOT_REGULAR_FILE"
ERR_FILE_ROTATED = "ERR_FILE_ROTATED"
ERR_FILE_TRUNCATED = "ERR_FILE_TRUNCATED"
ERR_INVALID_CURSOR = "ERR_INVALID_CURSOR"
ERR_REGEX_SYNTAX = "ERR_REGEX_SYNTAX"
ERR_REGEX_TIMEOUT = "ERR_REGEX_TIMEOUT"
ERR_SCAN_TIMEOUT = "ERR_SCAN_TIMEOUT"
ERR_CHUNK_LIMIT_EXCEEDED = "ERR_CHUNK_LIMIT_EXCEEDED"
ERR_GROUP_NOT_FOUND = "ERR_GROUP_NOT_FOUND"
ERR_INVALID_ARGUMENT = "ERR_INVALID_ARGUMENT"


class TraceGuardException(Exception):
    """Domain exception carrying a structured TraceGuardError payload."""

    def __init__(
        self,
        code: str,
        message: str,
        file_path: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None,
    ) -> None:
        super().__init__(message)
        self.error = TraceGuardError(
            code=code,
            message=message,
            file_path=file_path,
            details=details or {},
        )

    def to_dict(self) -> Dict[str, Any]:
        return self.error.to_dict()
