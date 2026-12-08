"""Stateless URL-safe Base64 cursor encoding, decoding, and rotation validation."""

from __future__ import annotations

import base64
import hashlib
import json
from typing import Any, Dict

from traceguard.config import PATTERN_HASH_LENGTH
from traceguard.models import CursorPayload
from traceguard.utils.errors import (
    ERR_FILE_ROTATED,
    ERR_FILE_TRUNCATED,
    ERR_INVALID_CURSOR,
    TraceGuardException,
)
from traceguard.utils.platform import FileIdentity

_REQUIRED_KEYS = frozenset({"path", "dev", "ino", "byte_offset", "file_size", "pattern_hash"})


def compute_pattern_hash(pattern: str, mode: str = "search") -> str:
    """Compute a deterministic 8-hex-character SHA-256 fingerprint for pattern + mode."""
    digest = hashlib.sha256(f"{mode}:{pattern}".encode("utf-8")).hexdigest()
    return digest[:PATTERN_HASH_LENGTH]


def encode_cursor(payload: CursorPayload) -> str:
    """Serialize a CursorPayload into a URL-safe Base64 token."""
    raw_json = json.dumps(payload.to_dict(), separators=(",", ":"), sort_keys=True).encode("utf-8")
    return base64.urlsafe_b64encode(raw_json).decode("ascii")


def decode_cursor(token: str) -> CursorPayload:
    """Decode and schema-validate a URL-safe Base64 cursor token."""
    if not isinstance(token, str) or not token.strip():
        raise TraceGuardException(
            code=ERR_INVALID_CURSOR,
            message="Cursor must be a non-empty Base64 string.",
        )

    try:
        # Handle unpadded or padded URL-safe Base64 gracefully
        padded = token + "=" * (-len(token) % 4)
        raw_bytes = base64.urlsafe_b64decode(padded.encode("ascii"))
        data: Dict[str, Any] = json.loads(raw_bytes.decode("utf-8"))
    except Exception as exc:
        raise TraceGuardException(
            code=ERR_INVALID_CURSOR,
            message=f"Malformed cursor token: {exc}",
        ) from exc

    if not isinstance(data, dict) or not _REQUIRED_KEYS.issubset(data.keys()):
        raise TraceGuardException(
            code=ERR_INVALID_CURSOR,
            message="Cursor JSON payload is missing required fields.",
        )

    try:
        path = str(data["path"])
        dev = int(data["dev"])
        ino = int(data["ino"])
        byte_offset = int(data["byte_offset"])
        file_size = int(data["file_size"])
        pattern_hash = str(data["pattern_hash"])
    except (TypeError, ValueError) as exc:
        raise TraceGuardException(
            code=ERR_INVALID_CURSOR,
            message=f"Cursor field has invalid type: {exc}",
        ) from exc

    if byte_offset < 0 or file_size < 0:
        raise TraceGuardException(
            code=ERR_INVALID_CURSOR,
            message="Cursor byte_offset and file_size must be non-negative.",
        )

    return CursorPayload(
        path=path,
        dev=dev,
        ino=ino,
        byte_offset=byte_offset,
        file_size=file_size,
        pattern_hash=pattern_hash,
    )


def validate_cursor_against_file(
    cursor: CursorPayload,
    identity: FileIdentity,
    expected_pattern_hash: str,
) -> None:
    """Validate cursor path, pattern hash, inode/device identity, and file size."""
    if cursor.path != identity.canonical_path:
        raise TraceGuardException(
            code=ERR_INVALID_CURSOR,
            message="Cursor path does not match target file path.",
            file_path=identity.canonical_path,
            details={"cursor_path": cursor.path},
        )

    if cursor.pattern_hash != expected_pattern_hash:
        raise TraceGuardException(
            code=ERR_INVALID_CURSOR,
            message="Cursor pattern hash does not match current query pattern/mode.",
            file_path=identity.canonical_path,
            details={
                "cursor_pattern_hash": cursor.pattern_hash,
                "expected_pattern_hash": expected_pattern_hash,
            },
        )

    if (identity.dev, identity.ino) != (cursor.dev, cursor.ino):
        raise TraceGuardException(
            code=ERR_FILE_ROTATED,
            message="Target log file was rotated (device/inode mismatch with cursor).",
            file_path=identity.canonical_path,
            details={
                "cursor_dev": cursor.dev,
                "cursor_ino": cursor.ino,
                "current_dev": identity.dev,
                "current_ino": identity.ino,
            },
        )

    if identity.size < cursor.byte_offset:
        raise TraceGuardException(
            code=ERR_FILE_TRUNCATED,
            message="Target log file was truncated below the cursor byte offset.",
            file_path=identity.canonical_path,
            details={
                "cursor_byte_offset": cursor.byte_offset,
                "current_file_size": identity.size,
            },
        )
