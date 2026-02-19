"""mitmproxy addon that runs an MCP server over stdio.

Usage:
    mitmdump -s src/mitmproxy_mcp/server.py --listen-port 8080 \
        --set console_eventlog_verbosity=error
"""

from __future__ import annotations

import asyncio
import io
import logging
import os
import re
import sys
import time

from mitmproxy import http

from mitmproxy_mcp.flow_store import FlowData, FlowStore
from mitmproxy_mcp.tools import init as init_tools
from mitmproxy_mcp.tools import mcp

logger = logging.getLogger("mitmproxy_mcp")


class MitmproxyMCPAddon:
    """mitmproxy addon that captures flows and runs an MCP stdio server."""

    def __init__(self) -> None:
        self.flow_store = FlowStore(max_flows=1000)
        self.recording = True
        self.rules: dict[str, list[dict]] = {
            "map_local": [],
            "map_remote": [],
            "intercept": [],
            "block": [],
        }
        self._mcp_task: asyncio.Task[None] | None = None

        # Wire up tools module
        init_tools(self.flow_store, self)

    def running(self) -> None:
        """Called when mitmproxy is fully started. Launch MCP server."""
        # Capture real stdin/stdout for MCP before mitmproxy touches them
        real_stdin = os.fdopen(os.dup(sys.stdin.fileno()), "rb", buffering=0)
        real_stdout = os.fdopen(os.dup(sys.stdout.fileno()), "wb", buffering=0)

        # Redirect stdout to stderr so mitmproxy logs don't corrupt MCP JSON-RPC
        sys.stdout = io.TextIOWrapper(os.fdopen(os.dup(sys.stderr.fileno()), "wb", buffering=0))

        loop = asyncio.get_event_loop()
        self._mcp_task = loop.create_task(self._run_mcp(real_stdin, real_stdout))
        logger.info("MCP server task started on stdio")

    async def _run_mcp(self, stdin: io.RawIOBase, stdout: io.RawIOBase) -> None:
        """Run MCP server using real stdin/stdout."""
        from mcp.server.stdio import stdio_server

        async with stdio_server(stdin, stdout) as (read_stream, write_stream):
            await mcp._mcp_server.run(
                read_stream,
                write_stream,
                mcp._mcp_server.create_initialization_options(),
            )

    def request(self, flow: http.HTTPFlow) -> None:
        """Called when a request is received."""
        # Apply block rules
        for rule in self.rules.get("block", []):
            if re.search(rule["url_pattern"], flow.request.pretty_url):
                flow.response = http.Response.make(
                    rule.get("status_code", 403),
                    b"Blocked by mitmproxy-mcp",
                    {"Content-Type": "text/plain"},
                )
                return

        # Apply map_local rules
        for rule in self.rules.get("map_local", []):
            if re.search(rule["url_pattern"], flow.request.pretty_url):
                local_path = rule["local_path"]
                try:
                    with open(local_path, "rb") as f:
                        content = f.read()
                    content_type = self._guess_content_type(local_path)
                    flow.response = http.Response.make(
                        rule.get("status_code", 200),
                        content,
                        {"Content-Type": content_type},
                    )
                except OSError:
                    flow.response = http.Response.make(
                        500,
                        b"Map local file not found",
                        {"Content-Type": "text/plain"},
                    )
                return

        # Apply map_remote rules
        for rule in self.rules.get("map_remote", []):
            new_url = re.sub(rule["url_pattern"], rule["replacement_url"], flow.request.pretty_url)
            if new_url != flow.request.pretty_url:
                flow.request.url = new_url
                break

        # Apply intercept rules
        for rule in self.rules.get("intercept", []):
            if re.search(rule["url_pattern"], flow.request.pretty_url):
                if "method" in rule and flow.request.method != rule["method"]:
                    continue
                flow.intercept()
                break

        # Record flow
        if not self.recording:
            return

        flow_data = FlowData(
            flow_id=flow.id,
            method=flow.request.method,
            url=flow.request.pretty_url,
            host=flow.request.host,
            path=flow.request.path,
            scheme=flow.request.scheme,
            request_headers=dict(flow.request.headers),
            request_body=self._safe_decode(flow.request.get_content()),
            request_content_type=flow.request.headers.get("content-type", ""),
            timestamp=time.time(),
        )
        self.flow_store.add_flow(flow_data)

    def response(self, flow: http.HTTPFlow) -> None:
        """Called when a response is received."""
        if not self.recording:
            return
        if flow.response is None:
            return

        duration = None
        if flow.request.timestamp_start and flow.response.timestamp_end:
            duration = round(
                (flow.response.timestamp_end - flow.request.timestamp_start) * 1000, 2
            )

        self.flow_store.update_flow(
            flow.id,
            status_code=flow.response.status_code,
            reason=flow.response.reason,
            response_headers=dict(flow.response.headers),
            response_body=self._safe_decode(flow.response.get_content()),
            response_content_type=flow.response.headers.get("content-type", ""),
            duration_ms=duration,
        )

    def error(self, flow: http.HTTPFlow) -> None:
        """Called when an error occurs."""
        if not self.recording:
            return
        error_msg = str(flow.error) if flow.error else "Unknown error"
        self.flow_store.update_flow(flow.id, error=error_msg)

    def done(self) -> None:
        """Called when mitmproxy shuts down."""
        if self._mcp_task and not self._mcp_task.done():
            self._mcp_task.cancel()

    @staticmethod
    def _safe_decode(content: bytes | None) -> str:
        if not content:
            return ""
        try:
            return content.decode("utf-8", errors="replace")
        except Exception:
            return f"<binary {len(content)} bytes>"

    @staticmethod
    def _guess_content_type(path: str) -> str:
        ext = os.path.splitext(path)[1].lower()
        mapping = {
            ".json": "application/json",
            ".html": "text/html",
            ".htm": "text/html",
            ".js": "application/javascript",
            ".css": "text/css",
            ".xml": "application/xml",
            ".txt": "text/plain",
            ".png": "image/png",
            ".jpg": "image/jpeg",
            ".jpeg": "image/jpeg",
            ".gif": "image/gif",
            ".svg": "image/svg+xml",
        }
        return mapping.get(ext, "application/octet-stream")


addons = [MitmproxyMCPAddon()]
