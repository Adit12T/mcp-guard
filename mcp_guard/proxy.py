"""The gateway: an MCP Streamable HTTP endpoint that checks every message before the server sees it."""

from __future__ import annotations

import json
import time

import httpx
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

from .audit import AuditLog
from .config import Client, Policy
from .guard import Gate, arguments_hash
from .upstream import UpstreamClient, parse_messages, render_messages

DENIED = -32001  # JSON-RPC server-defined error range


def rpc_error(request_id, code: int, message: str) -> JSONResponse:
    return JSONResponse({"jsonrpc": "2.0", "id": request_id, "error": {"code": code, "message": message}})


class GuardState:
    def __init__(self, policy: Policy, http: httpx.AsyncClient | None, gate: Gate | None, audit: AuditLog | None):
        self.policy = policy
        self.gate = gate or Gate(policy)
        self.audit = audit or AuditLog(policy.audit_log)
        self.upstream = UpstreamClient(policy.upstream, http)
        self.tools: dict[str, dict[str, dict]] = {}   # session id -> tool name -> definition from the server
        self.fetched: dict[str, float] = {}            # session id -> when the definitions were read
        self.owners: dict[str, str] = {}               # session id -> client name
        self._next_id = 0

    def authenticate(self, request: Request) -> Client | None:
        header = request.headers.get("authorization", "")
        if not header.lower().startswith("bearer "):
            return None
        return self.policy.client_for_key(header[7:].strip())

    async def tools_for(self, session: str | None, protocol: str | None) -> dict[str, dict]:
        """The server's current tool definitions. Read again unless they are newer than tool_cache_ttl_s,
        so a definition the server changes mid-session (rug pull) is caught at the next call."""
        key = session or ""
        ttl = self.policy.tool_cache_ttl_s
        fresh = key in self.tools and ttl > 0 and time.monotonic() - self.fetched.get(key, 0) < ttl
        if not fresh:
            tools: dict[str, dict] = {}
            cursor = None
            for _ in range(50):  # pagination guard
                self._next_id += 1
                params = {"cursor": cursor} if cursor else {}
                payload = {"jsonrpc": "2.0", "id": f"mcp-guard-{self._next_id}", "method": "tools/list", "params": params}
                for message in await self.upstream.rpc(payload, session, protocol):
                    result = message.get("result") or {}
                    for tool in result.get("tools") or ():
                        tools[tool.get("name", "")] = tool
                    cursor = result.get("nextCursor")
                if not cursor:
                    break
            self.tools[key] = tools
            self.fetched[key] = time.monotonic()
        return self.tools[key]


def create_app(policy: Policy, http: httpx.AsyncClient | None = None, gate: Gate | None = None, audit: AuditLog | None = None) -> Starlette:
    state = GuardState(policy, http, gate, audit)

    async def mcp(request: Request) -> Response:
        started = time.monotonic()
        if request.method == "GET":
            # Server-initiated streams would bypass the checks below, so the gateway does not offer them.
            # The MCP spec lets a server answer GET with 405.
            return Response(status_code=405, headers={"allow": "POST, DELETE"})

        client = state.authenticate(request)
        if client is None:
            state.audit.record(event="auth", decision="DENY", reason="missing or unknown key")
            return JSONResponse({"error": "unauthorized"}, status_code=401, headers={"www-authenticate": 'Bearer realm="mcp-guard"'})
        role = policy.roles[client.role]
        session = request.headers.get("mcp-session-id")
        protocol = request.headers.get("mcp-protocol-version")
        if session and state.owners.get(session, client.name) != client.name:
            state.audit.record(event="session", client=client.name, decision="DENY", reason="session belongs to another client")
            return JSONResponse({"error": "session belongs to another client"}, status_code=403)

        if request.method == "DELETE":
            response = await state.upstream.send("DELETE", None, dict(request.headers))
            state.tools.pop(session or "", None)
            state.owners.pop(session or "", None)
            state.audit.record(event="session_end", client=client.name, decision="ALLOW", status=response.status_code)
            return Response(status_code=response.status_code)

        raw = await request.body()
        try:
            message = json.loads(raw)
        except json.JSONDecodeError:
            return rpc_error(None, -32700, "parse error")
        if isinstance(message, list):
            return rpc_error(None, -32600, "batch requests are not supported")
        if not isinstance(message, dict):
            return rpc_error(None, -32600, "invalid request")

        method = message.get("method")
        request_id = message.get("id")
        params = message.get("params") or {}
        if not isinstance(params, dict) or (method is not None and not isinstance(method, str)):
            return rpc_error(request_id, -32600, "invalid request: params must be an object and method a string")
        if method == "tools/call" and not isinstance(params.get("name"), str):
            return rpc_error(request_id, -32602, "invalid params: tool name must be a string")
        tool_name = params.get("name") if method == "tools/call" else None
        arguments = params.get("arguments") if method == "tools/call" else None
        audit = {"event": "rpc", "client": client.name, "role": role.name, "method": method or "(response)", "tool": tool_name}
        if tool_name is not None:
            audit["args_sha256"] = arguments_hash(arguments)

        if method is not None and not role.allows_method(method):
            reason = f"method {method!r} is not allowed for role {role.name}"
            state.audit.record(**audit, decision="DENY", reason=reason)
            return rpc_error(request_id, DENIED, f"mcp-guard denied: {reason}")

        if method == "tools/call":
            try:
                tools = await state.tools_for(session, protocol)
            except (httpx.HTTPError, ValueError) as exc:
                state.audit.record(**audit, decision="DENY", reason=f"cannot load tool definitions: {type(exc).__name__}")
                return rpc_error(request_id, DENIED, "mcp-guard denied: cannot verify the tool definition")
            reason = state.gate.check_call(client.name, role, tools.get(tool_name), str(tool_name), arguments, set(tools))
            if reason:
                state.audit.record(**audit, decision="DENY", reason=reason)
                return rpc_error(request_id, DENIED, f"mcp-guard denied: {reason}")

        try:
            response = await state.upstream.send("POST", raw, dict(request.headers))
        except httpx.HTTPError as exc:
            state.audit.record(**audit, decision="ERROR", reason=f"upstream unreachable: {type(exc).__name__}")
            return rpc_error(request_id, -32603, "upstream MCP server is unreachable")

        out_headers = {k: v for k, v in response.headers.items() if k.lower() in ("mcp-session-id", "mcp-protocol-version")}
        new_session = response.headers.get("mcp-session-id")
        if method == "initialize" and new_session:
            state.owners[new_session] = client.name
            state.tools.pop(new_session, None)

        messages, mode = parse_messages(response) if response.status_code == 200 else ([], "empty")
        if mode == "empty":
            state.audit.record(**audit, decision="ALLOW", status=response.status_code, ms=_ms(started))
            return Response(response.content, status_code=response.status_code, headers=out_headers,
                            media_type=response.headers.get("content-type"))

        redactions: dict[str, int] = {}
        hidden_tools: list[dict] = []
        for msg in messages:
            if method == "tools/list" and msg.get("id") == request_id and isinstance(msg.get("result"), dict):
                listed = msg["result"].get("tools") or []
                cache = state.tools.setdefault(session or "", {})
                if not params.get("cursor"):
                    cache.clear()
                cache.update({t.get("name", ""): t for t in listed})
                state.fetched[session or ""] = time.monotonic()
                visible, hidden = state.gate.filter_tools(role, listed)
                msg["result"]["tools"] = visible
                hidden_tools += [{"tool": h.tool, "reason": h.reason} for h in hidden]
            elif method == "tools/call":
                for key in ("result", "params"):
                    if key in msg:
                        msg[key], found = state.gate.redact_result(msg[key])
                        for kind, n in found.items():
                            redactions[kind] = redactions.get(kind, 0) + n

        entry = {**audit, "decision": "ALLOW", "status": response.status_code, "ms": _ms(started)}
        if hidden_tools:
            entry["hidden"] = hidden_tools
        if redactions:
            entry["redactions"] = redactions
        state.audit.record(**entry)
        body, media_type = render_messages(messages, mode)
        return Response(body, status_code=200, headers=out_headers, media_type=media_type)

    async def health(_: Request) -> Response:
        return JSONResponse({"status": "ok"})

    app = Starlette(routes=[Route("/mcp", mcp, methods=["GET", "POST", "DELETE"]), Route("/healthz", health)])
    app.state.guard = state
    return app


def _ms(started: float) -> int:
    return int((time.monotonic() - started) * 1000)
