"""Tests for stateless Base64 cursors, rotation detection, and truncation validation."""

from __future__ import annotations

import unittest

from traceguard.models import CursorPayload
from traceguard.utils.cursor import (
    compute_pattern_hash,
    decode_cursor,
    encode_cursor,
    validate_cursor_against_file,
)
from traceguard.utils.errors import (
    ERR_FILE_ROTATED,
    ERR_FILE_TRUNCATED,
    ERR_INVALID_CURSOR,
    TraceGuardException,
)
from traceguard.utils.platform import FileIdentity


class TestCursor(unittest.TestCase):
    def setUp(self) -> None:
        self.identity = FileIdentity(
            canonical_path="/var/log/auth.log",
            dev=2049,
            ino=987654,
            size=4096,
        )
        self.pattern_hash = compute_pattern_hash("Failed password", mode="search")

    def test_roundtrip_encode_decode(self) -> None:
        payload = CursorPayload(
            path=self.identity.canonical_path,
            dev=self.identity.dev,
            ino=self.identity.ino,
            byte_offset=1024,
            file_size=self.identity.size,
            pattern_hash=self.pattern_hash,
        )
        token = encode_cursor(payload)
        decoded = decode_cursor(token)
        self.assertEqual(decoded, payload)
        validate_cursor_against_file(decoded, self.identity, self.pattern_hash)

    def test_malformed_cursor_raises_invalid_cursor(self) -> None:
        for bad in ["", "   ", "not-valid-base64!!!", "e30="]:
            with self.assertRaises(TraceGuardException) as ctx:
                decode_cursor(bad)
            self.assertEqual(ctx.exception.error.code, ERR_INVALID_CURSOR)

    def test_inode_mismatch_raises_file_rotated(self) -> None:
        payload = CursorPayload(
            path=self.identity.canonical_path,
            dev=self.identity.dev,
            ino=self.identity.ino + 1,
            byte_offset=512,
            file_size=self.identity.size,
            pattern_hash=self.pattern_hash,
        )
        with self.assertRaises(TraceGuardException) as ctx:
            validate_cursor_against_file(payload, self.identity, self.pattern_hash)
        self.assertEqual(ctx.exception.error.code, ERR_FILE_ROTATED)

    def test_truncation_raises_file_truncated(self) -> None:
        payload = CursorPayload(
            path=self.identity.canonical_path,
            dev=self.identity.dev,
            ino=self.identity.ino,
            byte_offset=8192,
            file_size=10000,
            pattern_hash=self.pattern_hash,
        )
        with self.assertRaises(TraceGuardException) as ctx:
            validate_cursor_against_file(payload, self.identity, self.pattern_hash)
        self.assertEqual(ctx.exception.error.code, ERR_FILE_TRUNCATED)

    def test_pattern_hash_mismatch_raises_invalid_cursor(self) -> None:
        payload = CursorPayload(
            path=self.identity.canonical_path,
            dev=self.identity.dev,
            ino=self.identity.ino,
            byte_offset=512,
            file_size=self.identity.size,
            pattern_hash=compute_pattern_hash("other", mode="search"),
        )
        with self.assertRaises(TraceGuardException) as ctx:
            validate_cursor_against_file(payload, self.identity, self.pattern_hash)
        self.assertEqual(ctx.exception.error.code, ERR_INVALID_CURSOR)


if __name__ == "__main__":
    unittest.main()
