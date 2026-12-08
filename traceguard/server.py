"""Stdio MCP server entry point registering TraceGuard v5.0 tools and prompts."""

from __future__ import annotations

from typing import Any, Dict, Optional

from traceguard.config import (
    DEFAULT_CONTEXT_LINES,
    DEFAULT_DEADLINE_SECONDS,
    DEFAULT_MAX_BYTES_PER_CALL,
    DEFAULT_MAX_CONTEXT_BYTES,
    DEFAULT_MAX_MATCHES,
    DEFAULT_MAX_UNIQUE_GROUPS,
    DEFAULT_TOP_N,
)
from traceguard.engine.aggregator import aggregate_top_attackers_engine
from traceguard.engine.context import get_log_context_engine
from traceguard.engine.scanner import search_auth_logs_engine
from traceguard.utils.errors import TraceGuardException


def handle_search_auth_logs(
    file_path: str,
    pattern: str,
    cursor: Optional[str] = None,
    max_matches: int = DEFAULT_MAX_MATCHES,
    deadline_seconds: float = DEFAULT_DEADLINE_SECONDS,
    max_bytes_per_call: int = DEFAULT_MAX_BYTES_PER_CALL,
) -> Dict[str, Any]:
    """Execute `search_auth_logs` and return a JSON-serializable dict payload."""
    try:
        result = search_auth_logs_engine(
            file_path=file_path,
            pattern=pattern,
            cursor=cursor,
            max_matches=max_matches,
            deadline_seconds=deadline_seconds,
            max_bytes_per_call=max_bytes_per_call,
        )
        return result.to_dict()
    except TraceGuardException as exc:
        return exc.to_dict()


def handle_get_log_context(
    file_path: str,
    byte_offset: int,
    lines_before: int = DEFAULT_CONTEXT_LINES,
    lines_after: int = DEFAULT_CONTEXT_LINES,
    max_context_bytes: int = DEFAULT_MAX_CONTEXT_BYTES,
) -> Dict[str, Any]:
    """Execute `get_log_context` and return a JSON-serializable dict payload."""
    try:
        result = get_log_context_engine(
            file_path=file_path,
            byte_offset=byte_offset,
            lines_before=lines_before,
            lines_after=lines_after,
            max_context_bytes=max_context_bytes,
        )
        return result.to_dict()
    except TraceGuardException as exc:
        return exc.to_dict()


def handle_aggregate_top_attackers(
    file_path: str,
    pattern: str,
    aggregate_by: str,
    top_n: int = DEFAULT_TOP_N,
    cursor: Optional[str] = None,
    max_unique_groups: int = DEFAULT_MAX_UNIQUE_GROUPS,
) -> Dict[str, Any]:
    """Execute `aggregate_top_attackers` and return a JSON-serializable dict payload."""
    try:
        result = aggregate_top_attackers_engine(
            file_path=file_path,
            pattern=pattern,
            aggregate_by=aggregate_by,
            top_n=top_n,
            cursor=cursor,
            max_unique_groups=max_unique_groups,
        )
        return result.to_dict()
    except TraceGuardException as exc:
        return exc.to_dict()


def build_start_investigation_prompt(
    log_type: str,
    target_file: str = "/var/log/auth.log",
) -> str:
    """Build the structured `start_investigation` triage prompt."""
    return (
        f"Initiating structured triage for investigation type: {log_type} "
        f"on target file: {target_file}.\n\n"
        "Recommended Execution Flow:\n"
        "1. If 'ssh_bruteforce':\n"
        f'   - Call `aggregate_top_attackers` with `file_path="{target_file}"`, '
        '`pattern="Failed password for (?:invalid user )?(?P<user>\\S+) from (?P<ip>\\d+\\.\\d+\\.\\d+\\.\\d+)"`, '
        '`aggregate_by="ip"`, `top_n=10`.\n'
        "   - Identify the top offending IP addresses.\n"
        '   - Call `search_auth_logs` with `pattern="Accepted (?:password|publickey) for \\S+ from <TOP_IP>"` '
        "to check for successful compromise.\n"
        "2. If 'sudo_abuse':\n"
        f'   - Call `search_auth_logs` with `file_path="{target_file}"`, '
        '`pattern="sudo:\\s+(?P<user>\\S+) : (?:COMMAND=|NOT in sudoers)"`.\n'
        "   - Call `get_log_context` around unauthorized execution offsets.\n"
        "3. If 'auth_anomaly':\n"
        "   - Aggregate both failed and successful sessions, inspect non-standard port accesses "
        "and session closures."
    )


def create_server(fastmcp_cls: Any = None) -> Any:
    """Instantiate and configure the FastMCP server with all TraceGuard tools & prompts."""
    if fastmcp_cls is None:
        from mcp.server.fastmcp import FastMCP  # type: ignore[import-untyped]

        fastmcp_cls = FastMCP

    mcp = fastmcp_cls("TraceGuard")

    @mcp.tool()
    def search_auth_logs(
        file_path: str,
        pattern: str,
        cursor: Optional[str] = None,
        max_matches: int = DEFAULT_MAX_MATCHES,
        deadline_seconds: float = DEFAULT_DEADLINE_SECONDS,
        max_bytes_per_call: int = DEFAULT_MAX_BYTES_PER_CALL,
    ) -> Dict[str, Any]:
        """Forward-streaming regex scanner with 10s deadlines, 25 MB caps, and stateless cursors."""
        return handle_search_auth_logs(
            file_path=file_path,
            pattern=pattern,
            cursor=cursor,
            max_matches=max_matches,
            deadline_seconds=deadline_seconds,
            max_bytes_per_call=max_bytes_per_call,
        )

    @mcp.tool()
    def get_log_context(
        file_path: str,
        byte_offset: int,
        lines_before: int = DEFAULT_CONTEXT_LINES,
        lines_after: int = DEFAULT_CONTEXT_LINES,
        max_context_bytes: int = DEFAULT_MAX_CONTEXT_BYTES,
    ) -> Dict[str, Any]:
        """Backward- and forward-seeking context extractor centered on a specific byte offset."""
        return handle_get_log_context(
            file_path=file_path,
            byte_offset=byte_offset,
            lines_before=lines_before,
            lines_after=lines_after,
            max_context_bytes=max_context_bytes,
        )

    @mcp.tool()
    def aggregate_top_attackers(
        file_path: str,
        pattern: str,
        aggregate_by: str,
        top_n: int = DEFAULT_TOP_N,
        cursor: Optional[str] = None,
        max_unique_groups: int = DEFAULT_MAX_UNIQUE_GROUPS,
    ) -> Dict[str, Any]:
        """Streaming Top-N grouping engine over a named regex capture group."""
        return handle_aggregate_top_attackers(
            file_path=file_path,
            pattern=pattern,
            aggregate_by=aggregate_by,
            top_n=top_n,
            cursor=cursor,
            max_unique_groups=max_unique_groups,
        )

    @mcp.prompt()
    def start_investigation(
        log_type: str,
        target_file: str = "/var/log/auth.log",
    ) -> str:
        """Guide structured forensic triage workflows for Linux authentication logs."""
        return build_start_investigation_prompt(log_type=log_type, target_file=target_file)

    return mcp


def main() -> None:
    """Run TraceGuard MCP server over stdio JSON-RPC transport."""
    server = create_server()
    server.run(transport="stdio")


if __name__ == "__main__":
    main()
