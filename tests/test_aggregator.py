"""Tests for Top-N streaming aggregation engine."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from traceguard.engine.aggregator import aggregate_top_attackers_engine
from traceguard.utils.errors import ERR_GROUP_NOT_FOUND, TraceGuardException


class TestAggregator(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.log_path = Path(self.tmpdir.name) / "auth.log"
        self.log_path.write_text(
            "\n".join(
                [
                    "Nov 13 04:10:01 h sshd[1]: Failed password for root from 198.51.100.10 port 1",
                    "Nov 13 04:10:02 h sshd[2]: Failed password for admin from 198.51.100.10 port 2",
                    "Nov 13 04:10:03 h sshd[3]: Failed password for root from 203.0.113.5 port 3",
                    "Nov 13 04:10:04 h sshd[4]: Failed password for deploy from 198.51.100.10 port 4",
                    "Nov 13 04:10:05 h sshd[5]: Failed password for guest from 192.0.2.99 port 5",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        self.pattern = r"Failed password for (?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)"

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def test_top_n_ranking_and_timestamps(self) -> None:
        res = aggregate_top_attackers_engine(
            str(self.log_path),
            pattern=self.pattern,
            aggregate_by="ip",
            top_n=2,
        )
        self.assertEqual(res.status, "complete")
        self.assertEqual(res.total_groups_found, 3)
        self.assertFalse(res.groups_truncated)
        self.assertEqual(len(res.groups), 2)
        top = res.groups[0]
        self.assertEqual(top.group_value, "198.51.100.10")
        self.assertEqual(top.count, 3)
        self.assertEqual(top.first_seen, "Nov 13 04:10:01")
        self.assertEqual(top.last_seen, "Nov 13 04:10:04")
        self.assertEqual(top.sample_offset, 0)

    def test_max_unique_groups_cap_sets_truncated_flag(self) -> None:
        res = aggregate_top_attackers_engine(
            str(self.log_path),
            pattern=self.pattern,
            aggregate_by="ip",
            top_n=10,
            max_unique_groups=2,
        )
        self.assertTrue(res.groups_truncated)
        self.assertEqual(res.total_groups_found, 2)

    def test_missing_named_group_raises_error(self) -> None:
        with self.assertRaises(TraceGuardException) as ctx:
            aggregate_top_attackers_engine(
                str(self.log_path),
                pattern=self.pattern,
                aggregate_by="nonexistent_group",
            )
        self.assertEqual(ctx.exception.error.code, ERR_GROUP_NOT_FOUND)


if __name__ == "__main__":
    unittest.main()
