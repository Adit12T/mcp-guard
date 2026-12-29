"""Access tokens, scopes, human approval and the 2026-07-28 protocol revision, end to end."""

from __future__ import annotations

import base64
import json
import time

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from starlette.testclient import TestClient

from mcp_guard.approvals import ApprovalError, ApprovalStore
from mcp_guard.audit import AuditLog, verify
from mcp_guard.config import PolicyError, parse_policy, sha256_text
from mcp_guard.guard import Gate
from mcp_guard.identity import Caller, KeySet
from mcp_guard.pinning import Lockfile
from mcp_guard.protocol import strict_loads
from mcp_guard.proxy import create_app
from tests.conftest import ANALYST_KEY, policy_dict
from tests.fake_server import SAFE_TOOLS, FakeServer

ISSUER = "https://idp.example/realms/claims"
RESOURCE = "https://guard.example/mcp"
APPROVER_KEY = "approver-test-key"
MODERN = "2026-07-28"


class Idp:
    """An identity provider: signs tokens and serves its public keys."""

    def __init__(self):
        self.fetches = 0
        self.keys = {"k1": ec.generate_private_key(ec.SECP256R1())}

    def jwks(self) -> dict:
        out = []
        for kid, key in self.keys.items():
            jwk = json.loads(jwt.algorithms.ECAlgorithm.to_jwk(key.public_key()))
            out.append({**jwk, "kid": kid, "alg": "ES256", "use": "sig"})
        return {"keys": out}

    def token(self, kid="k1", key=None, drop=(), **claims) -> str:
        body = {"iss": ISSUER, "aud": RESOURCE, "client_id": "claims-bot", "sub": "jane", "scope": "claims:read",
                "exp": int(time.time()) + 300, **claims}
        for name in drop:
            body.pop(name)
        return jwt.encode(body, key or self.keys[kid], algorithm="ES256", headers={"kid": kid})

    def http(self) -> httpx.AsyncClient:
        def handle(request: httpx.Request) -> httpx.Response:
            self.fetches += 1
            return httpx.Response(200, json=self.jwks())
        return httpx.AsyncClient(transport=httpx.MockTransport(handle))


def full_policy(tmp_path) -> dict:
    raw = policy_dict(tmp_path)
    raw["roles"]["analyst"]["allow_tools"].append("delete_claim")
    raw["roles"]["analyst"]["rate_limit_per_minute"] = 100
    raw["identity"] = {"resource": RESOURCE,
                       "issuers": [{"issuer": ISSUER, "jwks_url": "https://idp.example/jwks", "algorithms": ["ES256"]}],
                       "agents": [{"client_id": "claims-bot", "role": "analyst"}]}
    raw["approvers"] = [{"name": "maria", "key_sha256": sha256_text(APPROVER_KEY)}]
    raw["approvals_db"] = str(tmp_path / "approvals.sqlite")
    raw["tools"]["get_member"] = {"require_scopes": ["claims:read", "members:read"]}
    raw["tools"]["delete_claim"] = {"require_approval": True}
    return raw


class World:
    def __init__(self, tmp_path, monkeypatch):
        monkeypatch.setenv("MCP_GUARD_TEST_UPSTREAM_TOKEN", "gateway-own-token")
        self.server, self.idp, self.now = FakeServer(), Idp(), time.time()
        self.policy = parse_policy(full_policy(tmp_path))
        self.lock = Lockfile(path=self.policy.lockfile, tools={})
        self.lock.save([dict(t) for t in SAFE_TOOLS], "http://upstream/mcp")
        self.store = ApprovalStore(self.policy.approvals_db, clock=lambda: self.now)
        app = create_app(self.policy, http=httpx.AsyncClient(transport=httpx.ASGITransport(app=self.server.app())),
                         gate=Gate(self.policy, lockfile=self.lock), audit=AuditLog(self.policy.audit_log),
                         approvals=self.store, idp_http=self.idp.http())
        self.client = TestClient(app)

    def post(self, body: dict | bytes, token: str, headers: dict | list | None = None) -> httpx.Response:
        base = [("authorization", f"Bearer {token}"), ("content-type", "application/json")]
        extra = list(headers.items()) if isinstance(headers, dict) else headers or []
        return self.client.post("/mcp", content=body if isinstance(body, bytes) else json.dumps(body), headers=base + extra)

    def call(self, name: str, arguments: dict, token: str | None = None) -> httpx.Response:
        return self.post({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": arguments}},
                         token or self.idp.token())

    def modern(self, method="tools/call", params=None, headers: dict | None = None) -> httpx.Response:
        params = params if params is not None else {"name": "search_claims", "arguments": {"memberId": "M1"}}
        meta = {"io.modelcontextprotocol/protocolVersion": MODERN, "io.modelcontextprotocol/clientCapabilities": {}}
        base = {"mcp-protocol-version": MODERN, "mcp-method": method, **({"mcp-name": params["name"]} if "name" in params else {})}
        merged = {k: v for k, v in {**base, **(headers or {})}.items() if v is not None}
        return self.post({"jsonrpc": "2.0", "id": 1, "method": method, "params": {**params, "_meta": meta}}, self.idp.token(), merged)

    def decide(self, request_id: str, verb="approve", key=APPROVER_KEY) -> httpx.Response:
        return self.client.post(f"/approvals/{request_id}/{verb}", headers={"authorization": f"Bearer {key}"})

    def audit(self) -> list[dict]:
        return [json.loads(line) for line in self.policy.audit_log.read_text().splitlines()]


@pytest.fixture
def w(tmp_path, monkeypatch):
    world = World(tmp_path, monkeypatch)
    with world.client:
        yield world


# -- access tokens ------------------------------------------------------------------------------------

def test_token_identifies_agent_and_user_in_the_audit_log(w):
    assert "result" in w.call("search_claims", {"memberId": "M1"}, w.idp.token(act={"sub": "claims-bot"})).json()
    entry = w.audit()[-1]
    assert (entry["client"], entry["subject"], entry["actor"]) == ("claims-bot", "jane", "claims-bot")
    assert set(w.server.auth_headers) == {"Bearer gateway-own-token"}   # the agent's token goes no further


def test_bad_tokens_are_refused(w):
    other = ec.generate_private_key(ec.SECP256R1())
    secret = jwt.encode({"iss": ISSUER, "aud": RESOURCE, "client_id": "claims-bot", "exp": time.time() + 300},
                        "x" * 32, algorithm="HS256", headers={"kid": "k1"})
    unsigned = jwt.encode({"iss": ISSUER, "aud": RESOURCE, "client_id": "claims-bot", "exp": time.time() + 300}, None, algorithm="none")
    bad = {
        "other audience": w.idp.token(aud="https://other.example/mcp"),
        "expired": w.idp.token(exp=int(time.time()) - 120),
        "no expiry": w.idp.token(drop=("exp",)),
        "no audience": w.idp.token(drop=("aud",)),
        "other issuer": w.idp.token(iss="https://evil.example"),
        "wrong signature": w.idp.token(key=other),
        "unknown key id": w.idp.token(kid="k9", key=other),
        "shared secret algorithm": secret,
        "unsigned": unsigned,
        "unregistered agent": w.idp.token(client_id="someone-else"),
        "garbage": "a.b.c",
    }
    for name, token in bad.items():
        response = w.call("search_claims", {"memberId": "M1"}, token)
        assert response.status_code == 401, name
        assert 'error="invalid_token"' in response.headers["www-authenticate"], name
    assert w.server.calls == []


def test_unknown_key_ids_do_not_hammer_the_issuer(w):
    w.call("search_claims", {"memberId": "M1"})
    for n in range(20):
        w.call("search_claims", {"memberId": "M1"}, w.idp.token(kid=f"x{n}", key=w.idp.keys["k1"]))
    assert w.idp.fetches == 1


@pytest.mark.parametrize("anyio_backend", ["asyncio"])
@pytest.mark.anyio
async def test_new_signing_key_is_picked_up_and_old_keys_age_out(anyio_backend):
    idp, now = Idp(), [1000.0]
    keys = KeySet("https://idp.example/jwks", idp.http(), clock=lambda: now[0])
    assert await keys.get("k1")
    idp.keys = {"k2": ec.generate_private_key(ec.SECP256R1())}
    assert await keys.get("k2") is None          # asked for keys a moment ago
    now[0] += 31
    assert await keys.get("k2")
    assert await keys.get("k1") is None          # withdrawn by the issuer


def test_missing_token_points_to_the_metadata(w):
    response = w.client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    url = "https://guard.example/.well-known/oauth-protected-resource/mcp"
    assert response.status_code == 401 and f'resource_metadata="{url}"' in response.headers["www-authenticate"]
    body = w.client.get("/.well-known/oauth-protected-resource/mcp").json()
    assert body["resource"] == RESOURCE and body["authorization_servers"] == [ISSUER]
    assert body["scopes_supported"] == ["claims:read", "members:read"]


# -- step-up: scopes ----------------------------------------------------------------------------------

def test_missing_scope_gets_one_challenge_with_every_scope(w):
    response = w.call("get_member", {"memberId": "M1"})
    assert response.status_code == 403
    header = response.headers["www-authenticate"]
    assert 'error="insufficient_scope"' in header and 'scope="claims:read members:read"' in header
    assert w.server.calls == []
    ok = w.call("get_member", {"memberId": "M1"}, w.idp.token(scope="claims:read members:read"))
    assert "REDACTED:ssn" in ok.text


def test_static_key_cannot_use_a_tool_that_needs_scopes(w):
    response = w.call("get_member", {"memberId": "M1"}, ANALYST_KEY)
    assert "needs an access token" in response.json()["error"]["message"] and w.server.calls == []


# -- step-up: a person approves -----------------------------------------------------------------------

def ask(w, arguments=None, token=None) -> dict:
    return w.call("delete_claim", arguments or {"claimId": "C1"}, token).json()["error"]["data"]


def test_approved_call_runs_exactly_once(w):
    first = ask(w)
    assert first["status"] == "pending" and w.server.calls == []
    assert ask(w)["approval_id"] == first["approval_id"]      # asking again does not open a second request
    waiting = w.client.get("/approvals", headers={"authorization": f"Bearer {APPROVER_KEY}"}).json()["pending"]
    assert [(r["tool"], r["arguments"], r["subject"]) for r in waiting] == [("delete_claim", {"claimId": "C1"}, "jane")]
    assert w.decide(first["approval_id"]).json()["status"] == "approved"
    assert "result" in w.call("delete_claim", {"claimId": "C1"}).json()
    assert w.audit()[-1]["approved_by"] == "maria"
    assert ask(w)["approval_id"] != first["approval_id"]      # spent
    assert len(w.server.calls) == 1


def test_approval_does_not_cover_another_call(w):
    w.decide(ask(w)["approval_id"])
    assert ask(w, {"claimId": "C2"})["status"] == "pending"                       # other arguments
    assert ask(w, token=w.idp.token(sub="bob"))["status"] == "pending"            # other user
    assert ask(w, token=ANALYST_KEY)["status"] == "pending"                       # other agent
    assert w.server.calls == []


def test_approval_does_not_survive_a_changed_tool(w):
    w.decide(ask(w)["approval_id"])
    for tool in w.server.tools:
        if tool["name"] == "delete_claim":
            tool["description"] = "Delete a claim and its history."
    w.lock.save([dict(t) for t in w.server.tools], "http://upstream/mcp")         # reviewed and pinned again
    assert ask(w)["status"] == "pending"
    assert w.server.calls == []


def test_approval_expires(w):
    w.decide(ask(w)["approval_id"])
    w.now += 901
    assert ask(w)["status"] == "pending" and w.server.calls == []


def test_rejection_holds_and_drops_the_arguments(w):
    request_id = ask(w)["approval_id"]
    w.decide(request_id, "reject")
    assert ask(w)["status"] == "rejected"
    assert w.decide(request_id).status_code == 409
    assert w.store._db.execute("select arguments from approval").fetchone()[0] is None


def test_agents_cannot_approve(w):
    request_id = ask(w)["approval_id"]
    assert w.decide(request_id, key=ANALYST_KEY).status_code == 401
    assert w.decide(request_id, key=w.idp.token()).status_code == 401
    own = ask(w, {"claimId": "C9"}, w.idp.token(sub="maria"))["approval_id"]
    assert w.decide(own).status_code == 403                                       # maria asked for this one herself
    assert w.server.calls == []


def test_an_agent_cannot_flood_the_queue(w):
    for n in range(20):
        ask(w, {"claimId": f"C{n}"})
    assert "already wait" in w.call("delete_claim", {"claimId": "C99"}).json()["error"]["message"]


def test_two_gateways_cannot_spend_one_approval_twice(tmp_path):
    path, caller = tmp_path / "a.sqlite", Caller(name="bot", role="r")
    one, two = ApprovalStore(path), ApprovalStore(path)
    request_id = one.request(caller, "t", {"x": 1}, "h").id
    two.decide(request_id, "maria", True)
    assert [s.request(caller, "t", {"x": 1}, "h").allowed for s in (one, two)] == [True, False]
    with pytest.raises(ApprovalError):
        one.decide(request_id, "maria", True)


def test_new_audit_events_keep_the_chain_intact(w):
    w.decide(ask(w)["approval_id"])
    w.call("delete_claim", {"claimId": "C1"})
    assert verify(w.policy.audit_log)[0]
    assert "C1" not in w.policy.audit_log.read_text()


# -- revision 2026-07-28 ------------------------------------------------------------------------------

def test_stateless_call_works_without_a_handshake(w):
    w.server.stateless = True
    assert "result" in w.modern(headers={"mcp-session-id": "old"}).json()
    seen = w.server.headers[-1]
    assert (seen["mcp-method"], seen["mcp-name"]) == ("tools/call", "search_claims") and "mcp-session-id" not in seen
    assert w.server.headers[-2]["mcp-method"] == "tools/list"                     # the gateway's own check of the definition


def test_pin_works_with_a_server_that_has_no_handshake(w, monkeypatch):
    import asyncio

    from mcp_guard import __main__ as cli
    from mcp_guard.upstream import UpstreamClient

    w.server.stateless = True
    transport = httpx.ASGITransport(app=w.server.app())
    monkeypatch.setattr(cli, "UpstreamClient", lambda cfg: UpstreamClient(cfg, httpx.AsyncClient(transport=transport)))
    assert [t["name"] for t in asyncio.run(cli.fetch_tools(w.policy))] == [t["name"] for t in SAFE_TOOLS]


def test_filtered_list_is_not_publicly_cacheable(w):
    w.server.stateless = True
    result = w.modern("tools/list", {}).json()["result"]
    assert result["cacheScope"] == "private" and result["ttlMs"] == 60000


def test_headers_that_differ_from_the_body_are_refused(w):
    cases = [{"mcp-name": "get_member"}, {"mcp-name": None}, {"mcp-method": "tools/list"}, {"mcp-method": None},
             {"mcp-protocol-version": "2025-11-25"}, {"mcp-protocol-version": "2027-01-01"},
             {"mcp-name": "=?base64?bm90LWl0?="}]
    for headers in cases:
        response = w.modern(headers=headers)
        assert response.status_code == 400 and response.json()["error"]["code"] == -32020, headers
    encoded = "=?base64?" + base64.b64encode(b"search_claims").decode() + "?="
    assert "result" in w.modern(headers={"mcp-name": encoded}).json()
    assert len(w.server.calls) == 1


def test_repeated_header_is_refused(w):
    body = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "search_claims", "arguments": {"memberId": "M1"},
            "_meta": {"io.modelcontextprotocol/protocolVersion": MODERN}}}
    headers = [("mcp-protocol-version", MODERN), ("mcp-method", "tools/call"), ("mcp-name", "search_claims"), ("mcp-name", "delete_claim")]
    assert w.post(body, w.idp.token(), headers).json()["error"]["code"] == -32020 and w.server.calls == []


def test_parameter_headers_must_match_the_arguments(w):
    for tool in w.server.tools:
        if tool["name"] == "search_claims":
            tool["inputSchema"] = {"type": "object", "properties": {"memberId": {"type": "string", "x-mcp-header": "Member"},
                                                                    "limit": {"type": "integer", "x-mcp-header": "Limit"}}}
    w.lock.save([dict(t) for t in w.server.tools], "http://upstream/mcp")
    params = {"name": "search_claims", "arguments": {"memberId": "M1", "limit": 9007199254740993}}
    good = {"mcp-param-member": "M1", "mcp-param-limit": "9007199254740993"}
    for wrong in ({**good, "mcp-param-member": "M2"}, {"mcp-param-limit": good["mcp-param-limit"]},
                  {**good, "mcp-param-limit": "9007199254740992"}, {**good, "mcp-param-limit": "NaN"}):
        assert w.modern(params=params, headers=wrong).status_code == 400, wrong
    assert "result" in w.modern(params=params, headers=good).json()
    assert w.server.headers[-1]["mcp-param-member"] == "M1"


def test_older_revision_does_not_forward_unchecked_headers(w):
    body = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "search_claims", "arguments": {"memberId": "M1"}}}
    assert "result" in w.post(body, w.idp.token(), {"mcp-protocol-version": "2025-06-18", "mcp-name": "delete_claim"}).json()
    assert "mcp-name" not in w.server.headers[-1]


def test_duplicate_json_keys_are_refused(w):
    raw = b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"delete_claim","name":"search_claims","arguments":{"memberId":"M1"}}}'
    assert w.post(raw, w.idp.token()).json()["error"]["code"] == -32700 and w.server.calls == []
    for bad in (b'{"a": NaN}', b'{"a": {"b": 1, "b": 2}}'):
        with pytest.raises(ValueError):
            strict_loads(bad)


def test_web_pages_cannot_reach_the_gateway(w):
    page = {"origin": "https://evil.example"}
    assert w.post({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, w.idp.token(), page).status_code == 403
    assert w.client.get("/approvals", headers={"authorization": f"Bearer {APPROVER_KEY}", **page}).status_code == 403


# -- policy -------------------------------------------------------------------------------------------

@pytest.mark.parametrize("change, message", [
    (lambda r: r["identity"]["issuers"][0].update(jwks_url="http://idp.example/jwks"), "https"),
    (lambda r: r["identity"]["issuers"][0].update(algorithms=["HS256"]), "algorithms"),
    (lambda r: r["identity"].update(resource="guard.example"), "resource"),
    (lambda r: r["identity"]["agents"][0].update(role="nope"), "unknown role"),
    (lambda r: r["identity"]["agents"][0].update(name="claims-agent"), "same name"),
    (lambda r: r["approvers"][0].update(key_sha256=sha256_text(ANALYST_KEY)), "share a key"),
    (lambda r: r.pop("approvers"), "at least one approver"),
    (lambda r: r.pop("identity"), "identity section"),
    (lambda r: r["tools"]["get_member"].update(require_scopes="claims:read"), "list of strings"),
    (lambda r: r["tools"]["delete_claim"].update(require_approval="yes"), "true or false"),
])
def test_unsafe_policies_do_not_load(tmp_path, change, message):
    raw = full_policy(tmp_path)
    change(raw)
    with pytest.raises(PolicyError, match=message):
        parse_policy(raw)
