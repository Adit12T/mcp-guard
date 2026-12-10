from __future__ import annotations

import httpx
import pytest
from starlette.testclient import TestClient

from mcp_guard.audit import AuditLog
from mcp_guard.config import parse_policy, sha256_text
from mcp_guard.guard import Gate
from mcp_guard.pinning import Lockfile
from mcp_guard.proxy import create_app
from tests.fake_server import SAFE_TOOLS, FakeServer

ANALYST_KEY = "analyst-test-key"
AUDITOR_KEY = "auditor-test-key"


def policy_dict(tmp_path) -> dict:
    return {
        "upstream": {"url": "http://upstream/mcp", "token_env": "MCP_GUARD_TEST_UPSTREAM_TOKEN"},
        "lockfile": str(tmp_path / "tools.lock.json"),
        "audit_log": str(tmp_path / "audit.jsonl"),
        "roles": {
            "analyst": {"allow_tools": ["search_claims", "get_member", "read_file", "add_note"],
                        "rate_limit_per_minute": 3, "max_argument_bytes": 200},
            "auditor": {"allow_tools": ["search_claims"]},
        },
        "clients": [
            {"name": "claims-agent", "key_sha256": sha256_text(ANALYST_KEY), "role": "analyst"},
            {"name": "audit-agent", "key_sha256": sha256_text(AUDITOR_KEY), "role": "auditor"},
        ],
        "tools": {"read_file": {"deny_patterns": [r"\.\.", r"^/", r"\.ssh"]}},
    }


class Harness:
    def __init__(self, tmp_path, monkeypatch, pin: bool = True):
        monkeypatch.setenv("MCP_GUARD_TEST_UPSTREAM_TOKEN", "gateway-own-token")
        self.server = FakeServer()
        self.policy = parse_policy(policy_dict(tmp_path))
        self.lock = Lockfile(path=self.policy.lockfile, tools={})
        if pin:
            self.lock.save([dict(t) for t in SAFE_TOOLS], "http://upstream/mcp")
        self.audit = AuditLog(self.policy.audit_log)
        http = httpx.AsyncClient(transport=httpx.ASGITransport(app=self.server.app()))
        self.app = create_app(self.policy, http=http, gate=Gate(self.policy, lockfile=self.lock), audit=self.audit)
        self.client = TestClient(self.app)
        self._id = 0

    def headers(self, key=ANALYST_KEY, session="session-1"):
        h = {"authorization": f"Bearer {key}", "accept": "application/json, text/event-stream",
             "mcp-protocol-version": "2025-06-18"}
        if session:
            h["mcp-session-id"] = session
        return h

    def rpc(self, method: str, params: dict | None = None, key=ANALYST_KEY, session="session-1"):
        self._id += 1
        body = {"jsonrpc": "2.0", "id": self._id, "method": method, "params": params or {}}
        return self.client.post("/mcp", json=body, headers=self.headers(key, session))

    def initialize(self, key=ANALYST_KEY):
        return self.rpc("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                       "clientInfo": {"name": "test", "version": "1"}}, key=key, session=None)

    def tool_names(self, key=ANALYST_KEY):
        return [t["name"] for t in self.rpc("tools/list", key=key).json()["result"]["tools"]]

    def call(self, name: str, arguments: dict, key=ANALYST_KEY):
        return self.rpc("tools/call", {"name": name, "arguments": arguments}, key=key)

    def audit_lines(self):
        import json

        return [json.loads(line) for line in self.policy.audit_log.read_text().splitlines()]


@pytest.fixture
def h(tmp_path, monkeypatch):
    harness = Harness(tmp_path, monkeypatch)
    with harness.client:
        harness.initialize()
        yield harness
