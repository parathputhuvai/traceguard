"""Tests for backward- and forward-seeking log context extraction."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from traceguard.engine.context import get_log_context_engine
from traceguard.utils.errors import ERR_FILE_TRUNCATED, TraceGuardException


class TestContext(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.log_path = Path(self.tmpdir.name) / "auth.log"
        self.lines = [
            f"Nov 13 04:10:{i:02d} host sshd[{i}]: Event number {i}\n"
            for i in range(1, 11)
        ]
        self.log_path.write_text("".join(self.lines), encoding="utf-8")

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def _offset_of(self, index: int) -> int:
        return sum(len(line.encode("utf-8")) for line in self.lines[:index])

    def test_middle_line_context(self) -> None:
        target_offset = self._offset_of(5)  # Event number 6
        res = get_log_context_engine(
            str(self.log_path),
            byte_offset=target_offset,
            lines_before=2,
            lines_after=2,
        )
        self.assertIn("Event number 6", res.target_line.raw_content)
        self.assertEqual(len(res.before), 2)
        self.assertEqual(len(res.after), 2)
        self.assertIn("Event number 4", res.before[0].raw_content)
        self.assertIn("Event number 5", res.before[1].raw_content)
        self.assertIn("Event number 7", res.after[0].raw_content)
        self.assertIn("Event number 8", res.after[1].raw_content)
        self.assertFalse(res.reached_end_of_file)

    def test_start_and_end_of_file_flags(self) -> None:
        res_start = get_log_context_engine(
            str(self.log_path), byte_offset=0, lines_before=5, lines_after=1
        )
        self.assertTrue(res_start.reached_start_of_file)
        self.assertEqual(res_start.before, [])
        self.assertEqual(len(res_start.after), 1)

        last_offset = self._offset_of(9)
        res_end = get_log_context_engine(
            str(self.log_path), byte_offset=last_offset, lines_before=2, lines_after=5
        )
        self.assertTrue(res_end.reached_end_of_file)
        self.assertEqual(res_end.after, [])
        self.assertEqual(len(res_end.before), 2)

    def test_utf8_boundary_replacement_detected(self) -> None:
        utf8_log = Path(self.tmpdir.name) / "utf8.log"
        # 40 * 2 bytes ('é' = 0xC3 0xA9) + 1 byte ('\n') = 81 bytes.
        # Reading 14 bytes back from offset 81 lands at offset 67 (odd), mid-character.
        prefix = ("é" * 40 + "\n").encode("utf-8")
        target = b"Nov 13 04:10:01 host sshd: TARGET\n"
        utf8_log.write_bytes(prefix + target)

        res = get_log_context_engine(
            str(utf8_log),
            byte_offset=len(prefix),
            lines_before=1,
            lines_after=0,
            max_context_bytes=len(target) + 14,
        )
        self.assertEqual(res.target_line.raw_content, "Nov 13 04:10:01 host sshd: TARGET")
        self.assertTrue(res.utf8_replacement_applied)

    def test_offset_beyond_eof_raises_truncated(self) -> None:
        with self.assertRaises(TraceGuardException) as ctx:
            get_log_context_engine(str(self.log_path), byte_offset=999_999)
        self.assertEqual(ctx.exception.error.code, ERR_FILE_TRUNCATED)


if __name__ == "__main__":
    unittest.main()
