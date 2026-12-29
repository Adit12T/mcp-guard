#!/usr/bin/env bash
# mcp-guard with a real identity provider (Keycloak): real tokens, scopes, step-up and key rotation.
# Needs Docker, curl and `pip install -e .`. With KC_HOME set, uses that Keycloak installation and not Docker.
set -euo pipefail
cd "$(dirname "$0")/../.."
HERE=examples/keycloak
KC=http://127.0.0.1:8180
GW=http://127.0.0.1:8090/mcp
TMP=$(mktemp -d)
rand() { python -c 'import secrets; print(secrets.token_hex(16))'; }
CLAIMS_BOT_SECRET=$(rand) OTHER_APP_SECRET=$(rand) JANE_PASSWORD=$(rand) KC_BOOTSTRAP_ADMIN_PASSWORD=$(rand) DEMO_UPSTREAM_TOKEN=$(rand)
export CLAIMS_BOT_SECRET OTHER_APP_SECRET JANE_PASSWORD KC_BOOTSTRAP_ADMIN_PASSWORD DEMO_UPSTREAM_TOKEN
export KC_BOOTSTRAP_ADMIN_USERNAME=admin KC_HTTP_PORT=8180 KC_HOSTNAME=$KC KC_DB=dev-mem   # nothing is kept
rm -rf $HERE/tools.lock.json $HERE/audit

pids=()
cleanup() { kill "${pids[@]}" 2>/dev/null || true; docker rm -f mcp-guard-keycloak >/dev/null 2>&1 || true; rm -rf "$TMP"; }
trap cleanup EXIT
wait_for() { for _ in $(seq 1 240); do curl -fs -o /dev/null "$1" && return 0; sleep 0.5; done; echo "timeout: $1"; exit 1; }
check() { if [[ "$2" == *"$3"* ]]; then echo "   $1"; else echo "FAIL: $1"; echo "$2"; exit 1; fi; }
form() { curl -s "$KC/realms/${REALM:-claims}/protocol/openid-connect/token" "$@" | python -c 'import json,sys; d=json.load(sys.stdin); print(d.get("access_token") or sys.exit(str(d)))'; }
token() { form -d grant_type=client_credentials -d "client_id=$1" --data-urlencode "client_secret=$2" ${3:+-d "scope=$3"}; }
call() { # token, tool -> status, WWW-Authenticate and body
  curl -s -i "$GW" -H "authorization: Bearer $1" -H 'content-type: application/json' -H 'accept: application/json, text/event-stream' \
    -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"'"$2"'","arguments":{"memberId":"M1"}}}'; }

echo "== 1. Start Keycloak, a demo MCP server and the gateway"
if [ -n "${KC_HOME:-}" ]; then
  mkdir -p "$KC_HOME/data/import" && cp $HERE/claims-realm.json "$KC_HOME/data/import/"
  "$KC_HOME/bin/kc.sh" start-dev --import-realm >"$TMP/kc.log" 2>&1 & pids+=("$!")
else
  docker run -d --name mcp-guard-keycloak -p 127.0.0.1:8180:8180 -v "$PWD/$HERE/claims-realm.json:/opt/keycloak/data/import/claims-realm.json:ro" \
    -e CLAIMS_BOT_SECRET -e OTHER_APP_SECRET -e JANE_PASSWORD -e KC_BOOTSTRAP_ADMIN_USERNAME -e KC_BOOTSTRAP_ADMIN_PASSWORD \
    -e KC_HTTP_PORT -e KC_HOSTNAME -e KC_DB quay.io/keycloak/keycloak:26.8.4 start-dev --import-realm >/dev/null
fi
python -m tests.fake_server >/dev/null 2>&1 & pids+=("$!")
wait_for "$KC/realms/claims/.well-known/openid-configuration"
until curl -s -o /dev/null http://127.0.0.1:9000/; do sleep 0.2; done
mcp-guard --policy $HERE/policy.keycloak.yaml pin >/dev/null
mcp-guard --policy $HERE/policy.keycloak.yaml serve --port 8090 >"$TMP/guard.log" 2>&1 & pids+=("$!")
wait_for http://127.0.0.1:8090/healthz

echo "== 2. A client finds out where to get a token"
check "no token -> 401 with the metadata address" "$(curl -s -i -X POST $GW -d '{}')" 'resource_metadata="http://127.0.0.1:8090/.well-known/oauth-protected-resource/mcp"'
issuer=$(curl -s http://127.0.0.1:8090/.well-known/oauth-protected-resource/mcp | python -c 'import json,sys; print(json.load(sys.stdin)["authorization_servers"][0])')
check "metadata -> issuer that Keycloak confirms" "$(curl -s "$issuer/.well-known/openid-configuration")" "\"issuer\":\"$issuer\""

echo "== 3. Tokens from Keycloak"
bot=$(token claims-bot "$CLAIMS_BOT_SECRET")
check "claims-bot, search_claims -> runs" "$(call "$bot" search_claims)" 'search_claims ok'
check "token for another resource -> 401" "$(call "$(token other-app "$OTHER_APP_SECRET")" search_claims)" '401 Unauthorized'
check "client that is not a registered agent -> 401" "$(call "$(token unknown-bot "$OTHER_APP_SECRET")" search_claims)" '401 Unauthorized'
check "changed token -> 401" "$(call "${bot%??????????}AAAAAAAAAA" search_claims)" '401 Unauthorized'

echo "== 4. Step-up: the agent asks for the scope from the challenge"
denied=$(call "$bot" get_member)
check "get_member without the scope -> 403" "$denied" 'error="insufficient_scope", scope="members:read"'
scope=$(sed -n 's/.*scope="\([^"]*\)".*/\1/p' <<<"$denied")
check "get_member with the new token -> runs, PII masked" "$(call "$(token claims-bot "$CLAIMS_BOT_SECRET" "$scope")" get_member)" 'REDACTED:ssn'

echo "== 5. The agent acts for a person"
jane=$(form -d grant_type=password -d client_id=claims-bot --data-urlencode "client_secret=$CLAIMS_BOT_SECRET" -d username=jane --data-urlencode "password=$JANE_PASSWORD")
check "token for jane -> runs" "$(call "$jane" search_claims)" 'search_claims ok'
check "audit log -> names the agent and jane's id" "$(tail -1 $HERE/audit/audit.jsonl)" '"client": "claims-bot", "subject": "11111111-2222-4333-8444-555555555555"'

echo "== 6. Keycloak gets a new signing key"
admin=$(REALM=master form -d grant_type=password -d client_id=admin-cli -d username=admin --data-urlencode "password=$KC_BOOTSTRAP_ADMIN_PASSWORD")
curl -fs -X POST "$KC/admin/realms/claims/components" -H "authorization: Bearer $admin" -H 'content-type: application/json' \
  -d '{"name":"rotated","providerId":"rsa-generated","providerType":"org.keycloak.keys.KeyProvider","config":{"priority":["500"],"algorithm":["RS256"]}}'
new=$(token claims-bot "$CLAIMS_BOT_SECRET")
kid() { python -c 'import sys,jwt; print(jwt.get_unverified_header(sys.argv[1])["kid"])' "$1"; }
[ "$(kid "$new")" != "$(kid "$bot")" ] || { echo "FAIL: the key did not change"; exit 1; }
for _ in $(seq 1 45); do out=$(call "$new" search_claims); [[ "$out" == *'search_claims ok'* ]] && break; sleep 1; done
check "token with the new key -> runs (keys are read again after at most 30 s)" "$out" 'search_claims ok'
check "token with the old key -> still runs until it expires" "$(call "$bot" search_claims)" 'search_claims ok'

echo "== 7. Audit log"
mcp-guard --policy $HERE/policy.keycloak.yaml verify-audit
if grep -qE 'eyJ|jane@' $HERE/audit/audit.jsonl; then echo "FAIL: a token or an e-mail address is in the audit log"; exit 1; fi
echo "Keycloak test passed."
