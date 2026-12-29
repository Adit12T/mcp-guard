"""MCP revision 2026-07-28: no handshake, no sessions, and headers that repeat parts of the body.

A load balancer may route on `Mcp-Method` and `Mcp-Name` while the server acts on the body. If the two can
differ, an agent can show one tool to the network and call another. The gateway refuses any difference.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
from decimal import Decimal

STATELESS = "2026-07-28"
HEADER_MISMATCH = -32020
META_VERSION = "io.modelcontextprotocol/protocolVersion"
NAME_FIELD = {"tools/call": "name", "prompts/get": "name", "resources/read": "uri"}
MIRROR_HEADERS = ("mcp-method", "mcp-name")
PARAM_PREFIX = "mcp-param-"


def is_stateless(version: str | None) -> bool:
    return version is not None and version >= STATELESS   # revisions are ISO dates, so text order is date order


def strict_loads(raw: bytes) -> object:
    """JSON with one meaning only. With {"name": "a", "name": "b"} the gateway could check b and the server run a."""
    def pairs(items: list[tuple[str, object]]) -> dict:
        out = dict(items)
        if len(out) != len(items):
            raise ValueError("duplicate key in JSON object")
        return out

    def constant(name: str) -> object:
        raise ValueError(f"{name} is not JSON")

    return json.loads(raw, object_pairs_hook=pairs, parse_constant=constant)


def header_problem(headers, message: dict) -> str | None:
    """Why the headers of a 2026-07-28 request do not match its body, or None."""
    method = message.get("method")
    params = message.get("params") or {}
    meta = params.get("_meta") if isinstance(params.get("_meta"), dict) else {}
    for name in {h for h in headers.keys() if h.startswith("mcp-")}:
        if len(headers.getlist(name)) > 1:
            return f"{name} is sent more than once"   # we could check one and the server read the other
    if isinstance(method, str) and method.startswith("notifications/"):
        return None   # the revision defines no header rules for notifications
    if meta.get(META_VERSION) != headers.get("mcp-protocol-version"):
        return "MCP-Protocol-Version does not match _meta"
    if headers.get("mcp-method") != method:
        return "Mcp-Method does not match the method in the body"
    field = NAME_FIELD.get(method) if isinstance(method, str) else None
    if field and decode(headers.get("mcp-name")) != params.get(field):
        return f"Mcp-Name does not match params.{field}"
    return None


def param_problem(headers, tool: dict, arguments: dict) -> str | None:
    """The same check for `Mcp-Param-*` headers that the tool's schema asks for (`x-mcp-header`)."""
    for name, value in _annotated(tool.get("inputSchema") or {}, arguments):
        header = headers.get(PARAM_PREFIX + name.lower())
        if value is None:
            if header is not None:
                return f"Mcp-Param-{name} is set, but the argument is not"
        elif not _same(decode(header), value):
            return f"Mcp-Param-{name} does not match the argument"
    return None


def decode(value: str | None) -> str | None:
    if value is None or not (value.startswith("=?base64?") and value.endswith("?=")):
        return value
    try:
        return base64.b64decode(value[9:-2], validate=True).decode("utf-8")
    except (binascii.Error, UnicodeDecodeError):
        return None


def _same(header: str | None, value: object) -> bool:
    if header is None:
        return False
    if isinstance(value, bool):
        return header == ("true" if value else "false")
    if isinstance(value, (int, float)):
        # Decimal, not float: two large ids that differ in the last digit are not the same number.
        return bool(re.fullmatch(r"-?\d{1,20}(\.\d{1,20})?", header, re.ASCII)) and Decimal(header) == value
    return header == value


def _annotated(schema: dict, arguments: object):
    """(header name, argument value) for each annotated property that `properties` keys alone can reach."""
    properties = schema.get("properties")
    if not isinstance(properties, dict):
        return
    values = arguments if isinstance(arguments, dict) else {}
    for key, spec in properties.items():
        if not isinstance(spec, dict):
            continue
        if isinstance(spec.get("x-mcp-header"), str):
            yield spec["x-mcp-header"], values.get(key)
        yield from _annotated(spec, values.get(key))
