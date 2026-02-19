"""MCP tool definitions for mitmproxy."""

from __future__ import annotations

from typing import TYPE_CHECKING

from mcp.server.fastmcp import FastMCP

if TYPE_CHECKING:
    from mitmproxy_mcp.flow_store import FlowStore

mcp = FastMCP("mitmproxy")

# These will be set by server.py before MCP starts
_flow_store: FlowStore | None = None
_addon: object | None = None


def init(flow_store: FlowStore, addon: object) -> None:
    """Initialize tool dependencies."""
    global _flow_store, _addon
    _flow_store = flow_store
    _addon = addon


def _store() -> FlowStore:
    assert _flow_store is not None, "FlowStore not initialized"
    return _flow_store


# --- Tool 1: get_version ---

@mcp.tool()
def get_version() -> dict:
    """Get mitmproxy version information."""
    from mitmproxy import version

    return {
        "tool": "mitmproxy",
        "version": version.VERSION,
    }


# --- Tool 2: get_proxy_status ---

@mcp.tool()
def get_proxy_status() -> dict:
    """Get current proxy status including port and recording state."""
    from mitmproxy import ctx

    addon = _addon
    recording = getattr(addon, "recording", True)
    listen_port = 8080
    try:
        listen_port = ctx.options.listen_port
    except Exception:
        pass

    return {
        "running": True,
        "listen_port": listen_port,
        "recording": recording,
        "captured_flows": _store().count,
    }


# --- Tool 3: get_certificate_status ---

@mcp.tool()
def get_certificate_status() -> dict:
    """Get CA certificate status for SSL interception."""
    import os

    ca_dir = os.path.expanduser("~/.mitmproxy")
    ca_pem = os.path.join(ca_dir, "mitmproxy-ca-cert.pem")
    ca_exists = os.path.isfile(ca_pem)

    return {
        "ca_certificate_exists": ca_exists,
        "ca_certificate_path": ca_pem if ca_exists else None,
        "note": "mitmproxy intercepts all SSL traffic by default when CA cert is trusted",
        "install_instructions": (
            "Install the CA cert: "
            "macOS: security add-trusted-cert -d -r trustRoot -k ~/Library/Keychains/login.keychain ~/.mitmproxy/mitmproxy-ca-cert.pem | "
            "Or visit http://mitm.it while proxy is running"
        ),
    }


# --- Tool 4: get_flows ---

@mcp.tool()
def get_flows(
    limit: int = 50,
    host_filter: str | None = None,
    method_filter: str | None = None,
    status_filter: int | None = None,
) -> dict:
    """Get list of captured HTTP flows.

    Args:
        limit: Maximum number of flows to return (default 50)
        host_filter: Filter by hostname (substring match)
        method_filter: Filter by HTTP method (GET, POST, etc.)
        status_filter: Filter by status code (200, 404, etc.)
    """
    flows = _store().get_flows(
        limit=limit,
        host_filter=host_filter,
        method_filter=method_filter,
        status_filter=status_filter,
    )
    return {"flows": flows, "total_captured": _store().count, "returned": len(flows)}


# --- Tool 5: get_flow_detail ---

@mcp.tool()
def get_flow_detail(flow_id: str) -> dict:
    """Get detailed information about a specific HTTP flow.

    Args:
        flow_id: The ID of the flow to inspect
    """
    detail = _store().get_flow_detail(flow_id)
    if detail is None:
        return {"error": f"Flow '{flow_id}' not found"}
    return detail


# --- Tool 6: filter_flows ---

@mcp.tool()
def filter_flows(
    filters: list[dict],
    combination: str = "AND",
    limit: int = 50,
) -> dict:
    """Filter flows with advanced conditions.

    Args:
        filters: List of filter objects, each with "field", "operator", "value".
            field: "url" | "host" | "method" | "status" | "header" | "body" | "path"
            operator: "contains" | "regex" | "wildcard" | "equals" | "not_contains"
            value: The value to match against
        combination: "AND" or "OR" to combine filters
        limit: Maximum number of results
    """
    flows = _store().filter_flows(filters=filters, combination=combination, limit=limit)
    return {"flows": flows, "returned": len(flows)}


# --- Tool 7: export_flow_curl ---

@mcp.tool()
def export_flow_curl(flow_id: str) -> dict:
    """Export a captured flow as a cURL command.

    Args:
        flow_id: The ID of the flow to export
    """
    curl = _store().export_curl(flow_id)
    if curl is None:
        return {"error": f"Flow '{flow_id}' not found"}
    return {"curl_command": curl}


# --- Tool 8: clear_session ---

@mcp.tool()
def clear_session() -> dict:
    """Clear all captured flows."""
    count = _store().clear()
    return {"cleared": count, "message": f"Cleared {count} flows"}


# --- Tool 9: toggle_recording ---

@mcp.tool()
def toggle_recording() -> dict:
    """Toggle traffic recording on/off."""
    addon = _addon
    current = getattr(addon, "recording", True)
    new_state = not current
    setattr(addon, "recording", new_state)  # type: ignore[arg-type]
    return {
        "recording": new_state,
        "message": f"Recording {'started' if new_state else 'stopped'}",
    }


# --- Tool 10: create_map_local ---

@mcp.tool()
def create_map_local(url_pattern: str, local_path: str, status_code: int = 200) -> dict:
    """Map a URL pattern to a local file. Matching requests will return the local file content.

    Args:
        url_pattern: URL regex pattern to match (e.g. "example.com/api/data")
        local_path: Absolute path to the local file to serve
        status_code: HTTP status code for the response (default 200)
    """
    import os

    if not os.path.isfile(local_path):
        return {"error": f"Local file not found: {local_path}"}

    addon = _addon
    rules = getattr(addon, "rules", {})
    map_locals = rules.setdefault("map_local", [])
    rule = {
        "url_pattern": url_pattern,
        "local_path": local_path,
        "status_code": status_code,
    }
    map_locals.append(rule)
    return {"created": True, "rule": rule, "total_map_local_rules": len(map_locals)}


# --- Tool 11: create_map_remote ---

@mcp.tool()
def create_map_remote(url_pattern: str, replacement_url: str) -> dict:
    """Redirect matching requests to a different URL.

    Args:
        url_pattern: URL regex pattern to match
        replacement_url: The URL to redirect to (supports regex backreferences)
    """
    addon = _addon
    rules = getattr(addon, "rules", {})
    map_remotes = rules.setdefault("map_remote", [])
    rule = {
        "url_pattern": url_pattern,
        "replacement_url": replacement_url,
    }
    map_remotes.append(rule)
    return {"created": True, "rule": rule, "total_map_remote_rules": len(map_remotes)}


# --- Tool 12: create_intercept ---

@mcp.tool()
def create_intercept(url_pattern: str, method: str | None = None) -> dict:
    """Intercept (pause) matching flows for inspection.

    Args:
        url_pattern: URL regex pattern to intercept
        method: Optional HTTP method filter (GET, POST, etc.)
    """
    addon = _addon
    rules = getattr(addon, "rules", {})
    intercepts = rules.setdefault("intercept", [])
    rule = {"url_pattern": url_pattern}
    if method:
        rule["method"] = method.upper()
    intercepts.append(rule)
    return {"created": True, "rule": rule, "total_intercept_rules": len(intercepts)}


# --- Tool 13: create_block_rule ---

@mcp.tool()
def create_block_rule(url_pattern: str, status_code: int = 403) -> dict:
    """Block matching requests with an error response.

    Args:
        url_pattern: URL regex pattern to block
        status_code: HTTP status code to return (default 403)
    """
    addon = _addon
    rules = getattr(addon, "rules", {})
    blocks = rules.setdefault("block", [])
    rule = {"url_pattern": url_pattern, "status_code": status_code}
    blocks.append(rule)
    return {"created": True, "rule": rule, "total_block_rules": len(blocks)}


# --- Tool 14: list_rules ---

@mcp.tool()
def list_rules() -> dict:
    """List all active rules (map_local, map_remote, intercept, block)."""
    addon = _addon
    rules = getattr(addon, "rules", {})
    return {
        "map_local": rules.get("map_local", []),
        "map_remote": rules.get("map_remote", []),
        "intercept": rules.get("intercept", []),
        "block": rules.get("block", []),
        "total": sum(len(v) for v in rules.values()),
    }
