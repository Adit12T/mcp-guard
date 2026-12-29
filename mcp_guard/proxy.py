"""The gateway: an MCP Streamable HTTP endpoint that checks every message before the server sees it."""

from __future__ import annotations

import json
import time
from urllib.parse import urlsplit

import httpx
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

from .audit import AuditLog
from .approvals import ApprovalError, ApprovalStore
from .config import Policy
from .guard import Gate, arguments_hash
from .identity import Caller, TokenVerifier, challenge, metadata, metadata_url
from .pinning import tool_hash
from .protocol import HEADER_MISMATCH, META_VERSION, header_problem, is_stateless, param_problem, strict_loads
from .upstream import UpstreamClient, parse_messages, render_messages

DENIED = -32001  # JSON-RPC server-defined error range


def rpc_error(request_id, code: int, message: str, status: int = 200, data: dict | None = None,
              headers: dict[str, str] | None = None) -> JSONResponse:
    error: dict = {"code": code, "message": message}
    if data:
        error["data"] = data
    return JSONResponse({"jsonrpc": "2.0", "id": request_id, "error": error}, status_code=status, headers=headers)


def bearer(request: Request) -> str | None:
    header = request.headers.get("authorization", "")
    return header[7:].strip() if header.lower().startswith("bearer ") else None


class GuardState:
    def __init__(self, policy: Policy, http: httpx.AsyncClient | None, gate: Gate | None, audit: AuditLog | None,
                 approvals: ApprovalStore | None, idp_http: httpx.AsyncClient | None):
        self.policy = policy
        self.gate = gate or Gate(policy)
        self.audit = audit or AuditLog(policy.audit_log)
        self.upstream = UpstreamClient(policy.upstream, http)
        self.verifier = TokenVerifier(policy.identity, idp_http) if policy.identity else None
        self.approvals = approvals or (ApprovalStore(policy.approvals_db, policy.approval_ttl_s) if policy.approvers else None)
        self.tools: dict[str, dict[str, dict]] = {}   # session id -> tool name -> definition from the server
        self.fetched: dict[str, float] = {}            # session id -> when the definitions were read
        self.owners: dict[str, str] = {}               # session id -> client name
        self._next_id = 0

    async def authenticate(self, request: Request) -> tuple[Caller | None, str]:
        """Who is calling, or None and the reason for the audit log."""
        token = bearer(request)
        if not token:
            return None, "missing key or token"
        client = self.policy.client_for_key(token)
        if client:
            return Caller(name=client.name, role=client.role), ""
        if self.verifier and token.count(".") == 2:
            return await self.verifier.verify(token)
        return None, "unknown key"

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
                if cursor is None:   # an empty string is a valid cursor
                    break
            self.tools[key] = tools
            self.fetched[key] = time.monotonic()
        return self.tools[key]


def create_app(policy: Policy, http: httpx.AsyncClient | None = None, gate: Gate | None = None, audit: AuditLog | None = None,
               approvals: ApprovalStore | None = None, idp_http: httpx.AsyncClient | None = None) -> Starlette:
    state = GuardState(policy, http, gate, audit, approvals, idp_http)

    def foreign_origin(request: Request) -> Response | None:
        """A web page must not reach a gateway on this machine or network (DNS rebinding). Agents send no Origin."""
        origin = request.headers.get("origin")
        if origin is None or origin in policy.allowed_origins:
            return None
        state.audit.record(event="origin", decision="DENY", reason="origin is not allowed")
        return JSONResponse({"error": "origin is not allowed"}, status_code=403)

    async def mcp(request: Request) -> Response:
        started = time.monotonic()
        refused = foreign_origin(request)
        if refused:
            return refused
        if request.method == "GET":
            # Server-initiated streams would bypass the checks below, so the gateway does not offer them.
            # The MCP spec lets a server answer GET with 405.
            return Response(status_code=405, headers={"allow": "POST, DELETE"})

        client, why = await state.authenticate(request)
        if client is None:
            state.audit.record(event="auth", decision="DENY", reason=why)
            error = "invalid_token" if policy.identity and bearer(request) else None
            return JSONResponse({"error": "unauthorized"}, status_code=401, headers={"www-authenticate": challenge(policy, error)})
        role = policy.roles[client.role]
        who = {"client": client.name, **({"subject": client.subject} if client.subject else {}),
               **({"actor": client.actor} if client.actor else {})}
        protocol = request.headers.get("mcp-protocol-version")
        stateless = is_stateless(protocol)
        session = None if stateless else request.headers.get("mcp-session-id")
        if session and state.owners.get(session, client.name) != client.name:
            state.audit.record(event="session", **who, decision="DENY", reason="session belongs to another client")
            return JSONResponse({"error": "session belongs to another client"}, status_code=403)

        if request.method == "DELETE" and stateless:
            return Response(status_code=405, headers={"allow": "POST"})
        if request.method == "DELETE":
            response = await state.upstream.send("DELETE", None, dict(request.headers))
            state.tools.pop(session or "", None)
            state.owners.pop(session or "", None)
            state.audit.record(event="session_end", **who, decision="ALLOW", status=response.status_code)
            return Response(status_code=response.status_code)

        raw = await request.body()
        try:
            message = strict_loads(raw)
        except (ValueError, RecursionError):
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
        audit = {"event": "rpc", **who, "role": role.name, "method": method or "(response)", "tool": tool_name}
        if tool_name is not None:
            audit["args_sha256"] = arguments_hash(arguments)

        if stateless:
            problem = header_problem(request.headers, message)
        else:
            meta = params.get("_meta")
            claimed = meta.get(META_VERSION) if isinstance(meta, dict) else None
            problem = "MCP-Protocol-Version does not match _meta" if isinstance(claimed, str) and is_stateless(claimed) else None
        if problem:
            state.audit.record(**audit, decision="DENY", reason=f"header mismatch: {problem}")
            return rpc_error(request_id, HEADER_MISMATCH, f"Header mismatch: {problem}", status=400)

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
            tool = tools[tool_name]
            problem = param_problem(request.headers, tool, arguments or {}) if stateless else None
            if problem:
                state.audit.record(**audit, decision="DENY", reason=f"header mismatch: {problem}")
                return rpc_error(request_id, HEADER_MISMATCH, f"Header mismatch: {problem}", status=400)

            # Step-up, part 1: the token needs more scopes. The client can ask the issuer for them and retry.
            needed = state.gate.missing_scopes(tool_name, client.scopes)
            if needed:
                reason = f"needs scope {' '.join(needed)}"
                state.audit.record(**audit, decision="DENY", reason=reason)
                if client.scopes is None:
                    return rpc_error(request_id, DENIED, f"mcp-guard denied: tool {tool_name!r} needs an access token, not a static key")
                return rpc_error(request_id, DENIED, f"mcp-guard denied: {reason}", status=403,
                                 headers={"www-authenticate": challenge(policy, "insufficient_scope", needed)})

            # Step-up, part 2: a person approves this exact call. Last check, because it spends the approval.
            if state.gate.needs_approval(tool_name):
                try:
                    outcome = state.approvals.request(client, tool_name, arguments, tool_hash(tool))
                except ApprovalError as exc:
                    state.audit.record(**audit, decision="DENY", reason=str(exc))
                    return rpc_error(request_id, DENIED, f"mcp-guard denied: {exc}")
                audit["approval"] = outcome.id
                if not outcome.allowed:
                    reason = "rejected by a person" if outcome.status == "rejected" else "waits for approval by a person"
                    state.audit.record(**audit, decision="DENY", reason=reason)
                    return rpc_error(request_id, DENIED, f"mcp-guard: {reason}. Do not change the arguments; "
                                     "an approval is for this exact call." if outcome.status == "pending" else f"mcp-guard: {reason}",
                                     data={"approval_id": outcome.id, "status": outcome.status, "expires_at": int(outcome.expires_at)})
                audit["approved_by"] = outcome.approver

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
                if stateless or "cacheScope" in msg["result"]:
                    msg["result"]["cacheScope"] = "private"   # this list is for one role, so no shared cache may keep it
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

    async def resource_metadata(_: Request) -> Response:
        return JSONResponse(metadata(policy))

    def approver(request: Request) -> tuple[str | None, Response | None]:
        refused = foreign_origin(request)
        if refused:
            return None, refused
        found = policy.approver_for_key(bearer(request) or "")
        if found is None:
            state.audit.record(event="approval", decision="DENY", reason="missing or unknown approver key")
            return None, JSONResponse({"error": "unauthorized"}, status_code=401, headers={"www-authenticate": 'Bearer realm="mcp-guard-approvals"'})
        return found.name, None

    async def list_approvals(request: Request) -> Response:
        name, refused = approver(request)
        return refused or JSONResponse({"pending": state.approvals.pending()}, headers={"cache-control": "no-store"})

    async def decide(request: Request) -> Response:
        name, refused = approver(request)
        if refused:
            return refused
        request_id, approve = request.path_params["id"], request.path_params["verb"] == "approve"
        if request.path_params["verb"] not in ("approve", "reject"):
            return JSONResponse({"error": "not found"}, status_code=404)
        try:
            result = state.approvals.decide(request_id, name, approve)
        except ApprovalError as exc:
            state.audit.record(event="approval", approver=name, approval=request_id[:64], decision="DENY", reason=str(exc))
            return JSONResponse({"error": str(exc)}, status_code=exc.status)
        state.audit.record(event="approval", approver=name, approval=request_id, client=result["client"], tool=result["tool"],
                           decision=result["status"].upper())
        return JSONResponse(result)

    routes = [Route("/mcp", mcp, methods=["GET", "POST", "DELETE"]), Route("/healthz", health)]
    if policy.identity:
        well_known = {"/.well-known/oauth-protected-resource", urlsplit(metadata_url(policy.identity.resource)).path}
        routes += [Route(path, resource_metadata) for path in sorted(well_known)]
    if state.approvals:
        # REST for people, not MCP tools: an agent never sees these in tools/list and has no key for them.
        routes += [Route("/approvals", list_approvals), Route("/approvals/{id}/{verb}", decide, methods=["POST"])]
    app = Starlette(routes=routes)
    app.state.guard = state
    return app


def _ms(started: float) -> int:
    return int((time.monotonic() - started) * 1000)
