"""Tests for ANSI stripping, control-char neutralization, UTF-8 decoding, and timestamps."""

from __future__ import annotations

import unittest

from traceguard.utils.sanitization import (
    decode_and_sanitize_line,
    extract_timestamp,
    strip_ansi_and_controls,
)


class TestSanitization(unittest.TestCase):
    def test_strips_ansi_csi_and_osc_sequences(self) -> None:
        dirty = "\x1b[31mALERT\x1b[0m \x1b]0;pwned-title\x07user=\x00root\x07"
        self.assertEqual(strip_ansi_and_controls(dirty), "ALERT user=root")

    def test_truncates_long_lines_with_flag(self) -> None:
        raw = (b"A" * 100) + b"\n"
        text, truncated, utf8_rep = decode_and_sanitize_line(raw, max_length=32)
        self.assertEqual(len(text), 32)
        self.assertTrue(truncated)
        self.assertFalse(utf8_rep)

    def test_invalid_utf8_sets_replacement_flag(self) -> None:
        raw = b"Nov 13 04:10:01 host sshd: bad=\xff\xfe bytes\n"
        text, truncated, utf8_rep = decode_and_sanitize_line(raw)
        self.assertIn("\ufffd", text)
        self.assertFalse(truncated)
        self.assertTrue(utf8_rep)

    def test_extracts_syslog_and_iso_timestamps(self) -> None:
        self.assertEqual(
            extract_timestamp("Nov 13 04:10:01 prod sshd[1]: Failed"),
            "Nov 13 04:10:01",
        )
        self.assertEqual(
            extract_timestamp("2026-11-13T04:10:01.123456+00:00 prod sshd: OK"),
            "2026-11-13T04:10:01.123456+00:00",
        )
        self.assertIsNone(extract_timestamp("plain line without timestamp"))


if __name__ == "__main__":
    unittest.main()
