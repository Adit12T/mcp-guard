"""Talk to the protected MCP server over Streamable HTTP.

The gateway uses its OWN credential for the server. It never forwards the agent's token
(the MCP authorization spec forbids token passthrough).
"""

from __future__ import annotations

import asyncio
import json
import os
import subprocess
import time

import httpx

from . import __version__
from .config import Upstream
from .protocol import META_VERSION, MIRROR_HEADERS, PARAM_PREFIX, is_stateless

FORWARD_HEADERS = ("content-type", "accept", "mcp-session-id", "mcp-protocol-version")


class TokenSource:
    def __init__(self, cfg: Upstream):
        self.cfg = cfg
        self._token: str | None = None
        self._expires = 0.0

    async def get(self, refresh: bool = False) -> str | None:
        if self.cfg.token_env:
            return os.environ.get(self.cfg.token_env) or None
        if not self.cfg.token_command:
            return None
        if refresh or self._token is None or time.monotonic() >= self._expires:
            self._token = await asyncio.to_thread(self._run_command)
            self._expires = time.monotonic() + self.cfg.token_ttl_s
        return self._token

    def _run_command(self) -> str:
        # No shell: the command is split into a list in the policy, so nothing is interpreted.
        done = subprocess.run(self.cfg.token_command, capture_output=True, text=True, timeout=30, check=True)
        token = done.stdout.strip()
        if not token:
            raise RuntimeError("token_command printed nothing")
        return token


class UpstreamClient:
    def __init__(self, cfg: Upstream, http: httpx.AsyncClient | None = None):
        self.cfg = cfg
        self.http = http or httpx.AsyncClient(timeout=cfg.timeout_s)
        self.tokens = TokenSource(cfg)

    async def send(self, method: str, body: bytes | None, client_headers: dict[str, str]) -> httpx.Response:
        headers = {k.lower(): v for k, v in client_headers.items() if k.lower() in FORWARD_HEADERS}
        if is_stateless(headers.get("mcp-protocol-version")):
            headers.pop("mcp-session-id", None)
            headers |= {k.lower(): v for k, v in client_headers.items()
                        if k.lower() in MIRROR_HEADERS or k.lower().startswith(PARAM_PREFIX)}
        headers.setdefault("accept", "application/json, text/event-stream")
        response = await self._send(method, body, headers, refresh=False)
        if response.status_code == 401 and self.cfg.token_command:
            response = await self._send(method, body, headers, refresh=True)  # the token may have expired
        return response

    async def _send(self, method: str, body: bytes | None, headers: dict[str, str], refresh: bool) -> httpx.Response:
        token = await self.tokens.get(refresh=refresh)
        if token:
            headers = {**headers, "authorization": f"Bearer {token}"}
        return await self.http.request(method, self.cfg.url, content=body, headers=headers)

    async def rpc(self, payload: dict, session_id: str | None, protocol: str | None) -> list[dict]:
        headers = {"content-type": "application/json"}
        if is_stateless(protocol):
            meta = {META_VERSION: protocol, "io.modelcontextprotocol/clientCapabilities": {},
                    "io.modelcontextprotocol/clientInfo": {"name": "mcp-guard", "version": __version__}}
            payload = {**payload, "params": {**payload.get("params", {}), "_meta": meta}}
            headers["mcp-method"] = payload["method"]
        elif session_id:
            headers["mcp-session-id"] = session_id
        if protocol:
            headers["mcp-protocol-version"] = protocol
        response = await self.send("POST", json.dumps(payload).encode(), headers)
        response.raise_for_status()
        return parse_messages(response)[0]


def parse_messages(response: httpx.Response) -> tuple[list[dict], str]:
    """Return the JSON-RPC messages in a response and its mode: 'json', 'sse' or 'empty'."""
    content_type = response.headers.get("content-type", "")
    if not response.content:
        return [], "empty"
    if content_type.startswith("text/event-stream"):
        messages = []
        for event in response.text.replace("\r\n", "\n").split("\n\n"):
            data = "\n".join(line[5:].lstrip() for line in event.split("\n") if line.startswith("data:"))
            if data:
                messages.append(json.loads(data))
        return messages, "sse"
    body = response.json()
    return (body if isinstance(body, list) else [body]), "json"


def render_messages(messages: list[dict], mode: str) -> tuple[bytes, str]:
    if mode == "sse":
        events = "".join(f"event: message\ndata: {json.dumps(m, ensure_ascii=False)}\n\n" for m in messages)
        return events.encode("utf-8"), "text/event-stream"
    body = messages[0] if len(messages) == 1 else messages
    return json.dumps(body, ensure_ascii=False).encode("utf-8"), "application/json"
