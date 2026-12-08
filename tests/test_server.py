"""Tests for MCP server tool handlers, prompt template, and FastMCP registration."""

from __future__ import annotations

import unittest
from pathlib import Path
from typing import Any, Callable, Dict

from traceguard.server import (
    build_start_investigation_prompt,
    create_server,
    handle_aggregate_top_attackers,
    handle_get_log_context,
    handle_search_auth_logs,
)
from traceguard.utils.errors import ERR_FILE_NOT_FOUND


class _StubFastMCP:
    """Lightweight stand-in for mcp.server.fastmcp.FastMCP used in offline tests."""

    def __init__(self, name: str) -> None:
        self.name = name
        self.tools: Dict[str, Callable[..., Any]] = {}
        self.prompts: Dict[str, Callable[..., Any]] = {}

    def tool(self) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
        def decorator(fn: Callable[..., Any]) -> Callable[..., Any]:
            self.tools[fn.__name__] = fn
            return fn

        return decorator

    def prompt(self) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
        def decorator(fn: Callable[..., Any]) -> Callable[..., Any]:
            self.prompts[fn.__name__] = fn
            return fn

        return decorator


class TestServer(unittest.TestCase):
    def setUp(self) -> None:
        self.sample_log = str(
            Path(__file__).resolve().parent.parent / "examples" / "sample_auth.log"
        )

    def test_fastmcp_registers_all_tools_and_prompt(self) -> None:
        mcp = create_server(fastmcp_cls=_StubFastMCP)
        self.assertEqual(mcp.name, "TraceGuard")
        self.assertEqual(
            set(mcp.tools.keys()),
            {"search_auth_logs", "get_log_context", "aggregate_top_attackers"},
        )
        self.assertEqual(set(mcp.prompts.keys()), {"start_investigation"})

    def test_end_to_end_forensic_triage_on_sample_log(self) -> None:
        # Phase 1: Aggregate top attacking IPs
        agg = handle_aggregate_top_attackers(
            file_path=self.sample_log,
            pattern=r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)",
            aggregate_by="ip",
            top_n=5,
        )
        self.assertEqual(agg["status"], "complete")
        self.assertEqual(agg["groups"][0]["group_value"], "198.51.100.42")
        self.assertEqual(agg["groups"][0]["count"], 4)

        # Phase 2: Check if top attacker achieved successful login
        search = handle_search_auth_logs(
            file_path=self.sample_log,
            pattern=r"Accepted (?:password|publickey) for \S+ from 198\.51\.100\.42",
        )
        self.assertEqual(search["status"], "complete")
        self.assertEqual(search["matches_found"], 1)
        compromise_offset = search["matched_lines"][0]["byte_offset"]

        # Phase 3: Expand context around compromise to observe post-login sudo activity
        ctx = handle_get_log_context(
            file_path=self.sample_log,
            byte_offset=compromise_offset,
            lines_before=1,
            lines_after=3,
        )
        after_blob = "\n".join(line["raw_content"] for line in ctx["after"])
        self.assertIn("COMMAND=/usr/bin/cat /etc/shadow", after_blob)

    def test_handler_returns_structured_error_payload(self) -> None:
        err = handle_search_auth_logs("/nonexistent/path/auth.log", r"Failed")
        self.assertEqual(err["status"], "error")
        self.assertEqual(err["error"]["code"], ERR_FILE_NOT_FOUND)

    def test_start_investigation_prompt(self) -> None:
        prompt = build_start_investigation_prompt("ssh_bruteforce", "/var/log/auth.log")
        self.assertIn("ssh_bruteforce", prompt)
        self.assertIn("aggregate_top_attackers", prompt)
        self.assertIn("get_log_context", prompt)


if __name__ == "__main__":
    unittest.main()
