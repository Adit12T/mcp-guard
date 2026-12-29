#!/usr/bin/env bash
# End-to-end demo: a demo MCP server, mcp-guard in front of it, and an "agent" (curl).
# Run from the repository root after `pip install -e .`.
set -euo pipefail
cd "$(dirname "$0")/.."

POLICY=examples/policy.demo.yaml
KEY=demo-analyst-key
GW=http://127.0.0.1:8090/mcp
export DEMO_UPSTREAM_TOKEN=demo-gateway-token
rm -f examples/demo-approvals.sqlite* examples/demo-tools.lock.json examples/audit/demo-audit.jsonl

pids=()
cleanup() { kill "${pids[@]}" 2>/dev/null || true; }
trap cleanup EXIT

check() { if echo "$2" | grep -q "$3"; then echo "   $1"; else echo "FAIL: $1"; echo "$2"; exit 1; fi; }
wait_for() { for _ in $(seq 1 50); do curl -s -o /dev/null "$1" && return 0; sleep 0.2; done; echo "timeout: $1"; exit 1; }
rpc() { curl -s "$GW" -H "authorization: Bearer $KEY" -H 'content-type: application/json' \
          -H 'accept: application/json, text/event-stream' -H 'mcp-session-id: session-1' \
          -H 'mcp-protocol-version: 2025-06-18' -d "$1"; }
start_server() { env "$@" python -m tests.fake_server >/dev/null 2>&1 & server=$!; pids+=("$server"); wait_for http://127.0.0.1:9000/; }

echo "== 1. Start a demo MCP server with one poisoned tool"
start_server POISON=1

echo "== 2. Pin: the poisoned tool is refused"
if mcp-guard --policy "$POLICY" pin; then echo "FAIL: poisoned tool was pinned"; exit 1; fi

echo "== 3. Restart the server without the poisoned tool and pin it"
kill "$server"; wait "$server" 2>/dev/null || true
start_server POISON=0
mcp-guard --policy "$POLICY" pin

echo "== 4. Start the gateway"
mcp-guard --policy "$POLICY" serve --port 8090 >/dev/null 2>&1 & pids+=("$!")
wait_for http://127.0.0.1:8090/healthz

echo "== 5. Agent calls through the gateway"
code=$(curl -s -o /dev/null -w '%{http_code}' "$GW" -H 'content-type: application/json' -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}')
check "no key           -> 401" "$code" 401
rpc '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"demo","version":"1"}}}' >/dev/null
rpc '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' | python -c 'import json,sys; print("   tools/list       ->", [t["name"] for t in json.load(sys.stdin)["result"]["tools"]])'
out=$(rpc '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"get_member","arguments":{"memberId":"M1"}}}')
check "get_member       -> PII redacted" "$out" 'REDACTED:ssn'
out=$(rpc '{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"../../etc/passwd"}}}')
check "read_file ../..  -> denied" "$out" 'deny pattern'

echo "== 6. A dangerous tool waits for a person"
DELETE='{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"delete_claim","arguments":{"claimId":"C1"}}}'
export MCP_GUARD_APPROVER_KEY=demo-approver-key
out=$(rpc "$DELETE")
check "delete_claim C1  -> waits for approval" "$out" 'waits for approval'
id=$(echo "$out" | python -c 'import json,sys; print(json.load(sys.stdin)["error"]["data"]["approval_id"])')
mcp-guard approvals | sed 's/^/   /'
mcp-guard approve "$id" >/dev/null
check "delete_claim C2  -> still waits (other arguments)" "$(rpc "${DELETE/C1/C2}")" 'waits for approval'
check "delete_claim C1  -> runs" "$(rpc "$DELETE")" 'delete_claim ok'
check "delete_claim C1  -> waits again (approval is spent)" "$(rpc "$DELETE")" 'waits for approval'

echo "== 7. Rug pull: the server changes a description after it was pinned"
kill "$server"; wait "$server" 2>/dev/null || true
start_server RUG_PULL=1
out=$(rpc '{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"search_claims","arguments":{"memberId":"M1"}}}')
check "search_claims    -> blocked (definition changed)" "$out" 'changed since it was pinned'

echo "== 8. Audit log"
mcp-guard --policy "$POLICY" verify-audit
echo "Demo passed."
