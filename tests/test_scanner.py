"""Tests for the forward-streaming regex log scanner engine."""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from traceguard.engine.scanner import search_auth_logs_engine
from traceguard.utils.errors import (
    ERR_FILE_NOT_FOUND,
    ERR_FILE_ROTATED,
    ERR_NOT_REGULAR_FILE,
    ERR_REGEX_SYNTAX,
    ERR_REGEX_TIMEOUT,
    TraceGuardException,
)


class TestScanner(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.log_path = Path(self.tmpdir.name) / "auth.log"
        lines = [
            "Nov 13 04:10:01 host sshd[1]: Failed password for root from 198.51.100.1 port 1001\n",
            "Nov 13 04:10:02 host sshd[2]: \x1b[31mFailed password\x1b[0m for admin from 198.51.100.2\n",
            "Nov 13 04:10:03 host sshd[3]: Accepted publickey for deploy from 10.0.0.5\n",
            "Nov 13 04:10:04 host sshd[4]: Failed password for guest from 198.51.100.3 port 1004\n",
        ]
        self.log_path.write_text("".join(lines), encoding="utf-8")

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def test_basic_search_and_ansi_sanitization(self) -> None:
        res = search_auth_logs_engine(str(self.log_path), r"Failed password")
        self.assertEqual(res.status, "complete")
        self.assertIsNone(res.next_cursor)
        self.assertEqual(res.matches_found, 3)
        self.assertEqual(res.lines_scanned, 4)
        self.assertNotIn("\x1b", res.matched_lines[1].raw_content)
        self.assertEqual(res.matched_lines[0].timestamp, "Nov 13 04:10:01")

    def test_pagination_by_max_matches(self) -> None:
        page1 = search_auth_logs_engine(str(self.log_path), r"Failed password", max_matches=2)
        self.assertEqual(page1.status, "partial")
        self.assertIsNotNone(page1.next_cursor)
        self.assertEqual(page1.matches_found, 2)

        page2 = search_auth_logs_engine(
            str(self.log_path),
            r"Failed password",
            cursor=page1.next_cursor,
            max_matches=2,
        )
        self.assertEqual(page2.status, "complete")
        self.assertIsNone(page2.next_cursor)
        self.assertEqual(page2.matches_found, 1)
        self.assertIn("198.51.100.3", page2.matched_lines[0].raw_content)

    def test_pagination_by_byte_cap_snaps_to_whole_lines(self) -> None:
        page1 = search_auth_logs_engine(
            str(self.log_path),
            r"Failed password",
            max_bytes_per_call=90,
        )
        self.assertEqual(page1.status, "partial")
        self.assertIsNotNone(page1.next_cursor)
        self.assertEqual(page1.matches_found, 2)

        page2 = search_auth_logs_engine(
            str(self.log_path),
            r"Failed password",
            cursor=page1.next_cursor,
            max_bytes_per_call=1024,
        )
        self.assertEqual(page2.status, "complete")
        self.assertEqual(page2.matches_found, 1)

    def test_rotation_detected_between_pages(self) -> None:
        page1 = search_auth_logs_engine(str(self.log_path), r"Failed password", max_matches=1)
        self.assertIsNotNone(page1.next_cursor)

        # Simulate logrotate replacing the file with a new inode
        rotated = Path(self.tmpdir.name) / "auth.log.new"
        rotated.write_text("Nov 13 05:00:00 host sshd[9]: Failed password for root\n", encoding="utf-8")
        os.replace(rotated, self.log_path)

        with self.assertRaises(TraceGuardException) as ctx:
            search_auth_logs_engine(str(self.log_path), r"Failed password", cursor=page1.next_cursor)
        self.assertEqual(ctx.exception.error.code, ERR_FILE_ROTATED)

    def test_error_conditions(self) -> None:
        with self.assertRaises(TraceGuardException) as ctx_missing:
            search_auth_logs_engine(str(Path(self.tmpdir.name) / "missing.log"), r"test")
        self.assertEqual(ctx_missing.exception.error.code, ERR_FILE_NOT_FOUND)

        with self.assertRaises(TraceGuardException) as ctx_dir:
            search_auth_logs_engine(self.tmpdir.name, r"test")
        self.assertEqual(ctx_dir.exception.error.code, ERR_NOT_REGULAR_FILE)

        with self.assertRaises(TraceGuardException) as ctx_regex:
            search_auth_logs_engine(str(self.log_path), r"[unclosed")
        self.assertEqual(ctx_regex.exception.error.code, ERR_REGEX_SYNTAX)

    def test_regex_timeout_propagates_err_regex_timeout(self) -> None:
        with mock.patch(
            "traceguard.engine.scanner.search_with_timeout",
            side_effect=TraceGuardException(ERR_REGEX_TIMEOUT, "timed out"),
        ):
            with self.assertRaises(TraceGuardException) as ctx:
                search_auth_logs_engine(str(self.log_path), r"Failed")
            self.assertEqual(ctx.exception.error.code, ERR_REGEX_TIMEOUT)


if __name__ == "__main__":
    unittest.main()
