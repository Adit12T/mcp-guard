"""End-to-end tests: agent -> mcp-guard -> fake MCP server."""

from __future__ import annotations

from mcp_guard.audit import verify
from tests.conftest import AUDITOR_KEY, Harness


def test_missing_or_wrong_key_is_rejected(h):
    body = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
    assert h.client.post("/mcp", json=body).status_code == 401
    assert h.client.post("/mcp", json=body, headers={"authorization": "Bearer wrong"}).status_code == 401
    assert h.audit_lines()[-1]["decision"] == "DENY"


def test_agent_token_is_never_forwarded(h):
    h.tool_names()
    # The server only ever sees the gateway's own credential, never the agent's key.
    assert set(h.server.auth_headers) == {"Bearer gateway-own-token"}


def test_tools_are_filtered_by_role(h):
    assert h.tool_names() == ["search_claims", "get_member", "read_file"]   # delete_claim is not in the role
    auditor = h.rpc("tools/list", key=AUDITOR_KEY, session=None).json()["result"]["tools"]
    assert [t["name"] for t in auditor] == ["search_claims"]


def test_poisoned_and_unpinned_tools_are_hidden(h):
    h.server.poison()
    assert "add_note" not in h.tool_names()
    hidden = {x["tool"]: x["reason"] for x in h.audit_lines()[-1]["hidden"]}
    assert "not pinned" in hidden["add_note"]


def test_poisoned_tool_is_blocked_even_if_pinned(h):
    from tests.fake_server import POISONED, SAFE_TOOLS

    h.lock.save([dict(t) for t in SAFE_TOOLS] + [dict(POISONED)], "http://upstream/mcp")
    h.server.poison()
    assert "add_note" not in h.tool_names()
    reason = {x["tool"]: x["reason"] for x in h.audit_lines()[-1]["hidden"]}["add_note"]
    assert "hidden-instruction-tag" in reason and "secret-access" in reason and "conceal-from-user" in reason


def test_rug_pull_hides_tool_and_blocks_call(h):
    assert h.call("search_claims", {"memberId": "M1"}).json()["result"]["isError"] is False
    h.server.rug_pull("search_claims")
    assert "search_claims" not in h.tool_names()
    error = h.call("search_claims", {"memberId": "M1"}).json()["error"]
    assert "changed since it was pinned" in error["message"]
    assert len(h.server.calls) == 1   # the second call never reached the server


def test_rug_pull_detected_on_call_without_a_new_list(tmp_path, monkeypatch):
    harness = Harness(tmp_path, monkeypatch)
    with harness.client:
        harness.initialize()
        harness.server.rug_pull("search_claims")
        error = harness.call("search_claims", {"memberId": "M1"}).json()["error"]
        assert "changed since it was pinned" in error["message"]
        assert harness.server.calls == []


def test_rug_pull_mid_session_is_caught_at_the_next_call(h):
    # The agent listed and called earlier in the session, then the server changed the tool.
    h.tool_names()
    assert "result" in h.call("search_claims", {"memberId": "M1"}).json()
    h.server.rug_pull("search_claims")
    error = h.call("search_claims", {"memberId": "M1"}).json()["error"]
    assert "changed since it was pinned" in error["message"]
    assert len(h.server.calls) == 1


def test_tool_outside_role_is_denied(h):
    error = h.call("delete_claim", {"claimId": "C1"}).json()["error"]
    assert error["code"] == -32001 and "not allowed for role" in error["message"]
    assert h.server.calls == []


def test_path_traversal_argument_is_denied(h):
    for path in ("../../etc/passwd", "/etc/shadow", "notes/.ssh/id_rsa"):
        assert "deny pattern" in h.call("read_file", {"path": path}).json()["error"]["message"]
    assert h.call("read_file", {"path": "claims/C1.txt"}).json()["result"]["isError"] is False


def test_argument_checks(h):
    assert "larger than" in h.call("search_claims", {"memberId": "x" * 500}).json()["error"]["message"]
    assert "missing required" in h.call("search_claims", {}).json()["error"]["message"]
    assert "unknown arguments" in h.call("search_claims", {"memberId": "M1", "sql": "drop"}).json()["error"]["message"]
    assert "must be string" in h.call("search_claims", {"memberId": 7}).json()["error"]["message"]


def test_pii_is_redacted_in_results(h):
    text = h.call("get_member", {"memberId": "M1"}).json()["result"]["content"][0]["text"]
    for secret in ("jane.roe@example.com", "123-45-6789", "4111 1111 1111 1111", "(555) 123-4567"):
        assert secret not in text
    assert "CLM-000123456789" in text   # a claim id is not a card number (fails the Luhn check)
    assert h.audit_lines()[-1]["redactions"] == {"email": 1, "ssn": 1, "card": 1, "phone": 1}


def test_sse_responses_are_checked_too(h):
    h.server.sse = True
    response = h.call("get_member", {"memberId": "M1"})
    assert response.headers["content-type"].startswith("text/event-stream")
    assert "jane.roe@example.com" not in response.text and "bob@example.com" not in response.text
    assert "[REDACTED:email]" in response.text


def test_rate_limit_per_client_and_tool(h):
    for _ in range(3):
        assert "result" in h.call("search_claims", {"memberId": "M1"}).json()
    assert "rate limit" in h.call("search_claims", {"memberId": "M1"}).json()["error"]["message"]
    assert "result" in h.call("get_member", {"memberId": "M1"}).json()   # other tools still work


def test_methods_outside_the_role_are_denied(h):
    error = h.rpc("resources/read", {"uri": "file:///etc/passwd"}).json()["error"]
    assert "not allowed for role" in error["message"]


def test_session_cannot_be_used_by_another_client(h):
    response = h.rpc("tools/list", key=AUDITOR_KEY, session="session-1")
    assert response.status_code == 403


def test_batches_and_get_streams_are_refused(h):
    batch = [{"jsonrpc": "2.0", "id": 1, "method": "tools/list"}]
    assert h.client.post("/mcp", json=batch, headers=h.headers()).json()["error"]["code"] == -32600
    assert h.client.get("/mcp", headers=h.headers()).status_code == 405


def test_malformed_requests_get_a_json_rpc_error_not_a_crash(h):
    bad = [
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": ["read_file"], "arguments": {}}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": ["read_file"]},
        {"jsonrpc": "2.0", "id": 3, "method": ["tools/list"]},
    ]
    for message in bad:
        response = h.client.post("/mcp", json=message, headers=h.headers())
        assert response.status_code == 200 and response.json()["error"]["code"] in (-32600, -32602)
    assert h.server.calls == []


def test_audit_log_is_chained_and_holds_no_argument_values(h):
    h.call("read_file", {"path": "claims/secret-claim.txt"})
    h.call("delete_claim", {"claimId": "C1"})
    ok, count, _ = verify(h.policy.audit_log)
    assert ok and count >= 3
    assert "secret-claim" not in h.policy.audit_log.read_text()
    assert h.audit_lines()[-1]["args_sha256"]


def test_upstream_down_is_an_error_not_an_allow(h):
    h.server.status = 503
    response = h.call("search_claims", {"memberId": "M1"})
    assert "error" in response.json()
    assert h.server.calls == []
