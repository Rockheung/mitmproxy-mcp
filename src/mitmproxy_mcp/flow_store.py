"""Flow data store for captured HTTP traffic."""

from __future__ import annotations

import fnmatch
import re
import shlex
import threading
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Literal


@dataclass
class FlowData:
    """Captured HTTP flow data."""

    flow_id: str
    method: str = ""
    url: str = ""
    host: str = ""
    path: str = ""
    scheme: str = ""
    request_headers: dict[str, str] = field(default_factory=dict)
    request_body: str = ""
    request_content_type: str = ""
    status_code: int | None = None
    reason: str = ""
    response_headers: dict[str, str] = field(default_factory=dict)
    response_body: str = ""
    response_content_type: str = ""
    duration_ms: float | None = None
    error: str | None = None
    timestamp: float = 0.0

    def summary(self) -> dict:
        """Return a compact summary for list views."""
        return {
            "id": self.flow_id,
            "method": self.method,
            "url": self.url,
            "status": self.status_code,
            "content_type": self.response_content_type,
            "duration_ms": self.duration_ms,
        }

    def detail(self) -> dict:
        """Return full detail for single flow view."""
        return {
            "id": self.flow_id,
            "method": self.method,
            "url": self.url,
            "host": self.host,
            "path": self.path,
            "scheme": self.scheme,
            "request": {
                "headers": self.request_headers,
                "body": self.request_body[:10000] if self.request_body else "",
                "content_type": self.request_content_type,
            },
            "response": {
                "status_code": self.status_code,
                "reason": self.reason,
                "headers": self.response_headers,
                "body": self.response_body[:10000] if self.response_body else "",
                "content_type": self.response_content_type,
            },
            "duration_ms": self.duration_ms,
            "error": self.error,
        }


FilterOperator = Literal["contains", "regex", "wildcard", "equals", "not_contains"]
FilterField = Literal["url", "host", "method", "status", "header", "body", "path"]


class FlowStore:
    """Thread-safe in-memory store for captured HTTP flows."""

    def __init__(self, max_flows: int = 1000) -> None:
        self._flows: OrderedDict[str, FlowData] = OrderedDict()
        self._max_flows = max_flows
        self._lock = threading.Lock()

    def add_flow(self, flow_data: FlowData) -> None:
        """Add or update a flow. Evicts oldest if at capacity."""
        with self._lock:
            if flow_data.flow_id in self._flows:
                self._flows.move_to_end(flow_data.flow_id)
            self._flows[flow_data.flow_id] = flow_data
            while len(self._flows) > self._max_flows:
                self._flows.popitem(last=False)

    def update_flow(self, flow_id: str, **kwargs: object) -> None:
        """Update fields on an existing flow."""
        with self._lock:
            flow = self._flows.get(flow_id)
            if flow:
                for key, value in kwargs.items():
                    if hasattr(flow, key):
                        setattr(flow, key, value)

    def get_flows(
        self,
        limit: int = 50,
        host_filter: str | None = None,
        method_filter: str | None = None,
        status_filter: int | None = None,
    ) -> list[dict]:
        """Get flow summaries with basic filters."""
        with self._lock:
            flows = list(reversed(self._flows.values()))

        results = []
        for f in flows:
            if host_filter and host_filter.lower() not in f.host.lower():
                continue
            if method_filter and f.method.upper() != method_filter.upper():
                continue
            if status_filter is not None and f.status_code != status_filter:
                continue
            results.append(f.summary())
            if len(results) >= limit:
                break
        return results

    def get_flow_detail(self, flow_id: str) -> dict | None:
        """Get full detail for a single flow."""
        with self._lock:
            flow = self._flows.get(flow_id)
        if flow:
            return flow.detail()
        return None

    def filter_flows(
        self,
        filters: list[dict],
        combination: str = "AND",
        limit: int = 50,
    ) -> list[dict]:
        """Advanced filtering with multiple conditions.

        Each filter: {"field": FilterField, "operator": FilterOperator, "value": str}
        """
        with self._lock:
            flows = list(reversed(self._flows.values()))

        results = []
        for f in flows:
            matches = [self._match_filter(f, flt) for flt in filters]
            if combination.upper() == "AND" and all(matches):
                results.append(f.summary())
            elif combination.upper() == "OR" and any(matches):
                results.append(f.summary())
            if len(results) >= limit:
                break
        return results

    def _match_filter(self, flow: FlowData, flt: dict) -> bool:
        field_name = flt.get("field", "")
        operator = flt.get("operator", "contains")
        value = flt.get("value", "")

        target = self._get_field_value(flow, field_name)
        if target is None:
            return False

        return self._apply_operator(str(target), operator, value)

    def _get_field_value(self, flow: FlowData, field_name: str) -> str | int | None:
        mapping: dict[str, str | int | None] = {
            "url": flow.url,
            "host": flow.host,
            "method": flow.method,
            "status": str(flow.status_code) if flow.status_code else None,
            "path": flow.path,
            "body": (flow.request_body or "") + (flow.response_body or ""),
            "header": str(flow.request_headers) + str(flow.response_headers),
        }
        return mapping.get(field_name)

    @staticmethod
    def _apply_operator(target: str, operator: str, value: str) -> bool:
        target_lower = target.lower()
        value_lower = value.lower()

        if operator == "contains":
            return value_lower in target_lower
        elif operator == "equals":
            return target_lower == value_lower
        elif operator == "not_contains":
            return value_lower not in target_lower
        elif operator == "regex":
            try:
                return bool(re.search(value, target, re.IGNORECASE))
            except re.error:
                return False
        elif operator == "wildcard":
            return fnmatch.fnmatch(target_lower, value_lower)
        return False

    def export_curl(self, flow_id: str) -> str | None:
        """Export a flow as a cURL command."""
        with self._lock:
            flow = self._flows.get(flow_id)
        if not flow:
            return None

        parts = ["curl"]

        if flow.method != "GET":
            parts.append(f"-X {flow.method}")

        for key, val in flow.request_headers.items():
            if key.lower() in ("host", "content-length"):
                continue
            parts.append(f"-H {shlex.quote(f'{key}: {val}')}")

        if flow.request_body:
            parts.append(f"-d {shlex.quote(flow.request_body)}")

        parts.append(shlex.quote(flow.url))
        return " \\\n  ".join(parts)

    def clear(self) -> int:
        """Clear all flows. Returns count of cleared flows."""
        with self._lock:
            count = len(self._flows)
            self._flows.clear()
            return count

    @property
    def count(self) -> int:
        with self._lock:
            return len(self._flows)
