# mcp-guard

[![CI](https://github.com/Adit12T/mcp-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/Adit12T/mcp-guard/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

A security gateway for MCP (Model Context Protocol) servers. It sits between AI agents and an MCP server and checks
every message: which tools each agent may see and call, whether a tool's definition changed after it was reviewed,
whether a description hides instructions for the model, what arguments are sent, and what personal data comes back.
It knows which agent calls and for which user (OAuth access tokens), and holds dangerous calls until a person approves them.
It supports the stateless MCP revision 2026-07-28 and older revisions.
Every decision goes into a hash-chained audit log.

The controls are mapped to the [OWASP MCP Top 10](https://owasp.org/projects/mcp-top-10?tab=top10) in [SECURITY.md](SECURITY.md).

## Results

| Check | Result |
|---|---|
| Test suite (`pytest`) | 83 tests, all pass |
| End-to-end demo (`examples/demo.sh`, run in CI) | poisoned tool refused at pin time; 401 without a key; role filtering; PII redacted; path traversal denied; dangerous call held, approved once, and held again; mid-session rug pull blocked; audit chain intact |
| Real identity provider (`examples/keycloak/test.sh`, run in CI) | Keycloak 26.8: tokens for another resource, from an unregistered client or changed are refused; step-up with the scope from the challenge; token for a user; new signing key |
| Mutation check | removing the pin check fails 2 rug-pull tests; removing redaction fails 3 tests. For the 0.2 controls, removing any one of these fails 1 to 8 tests: audience check, scope check, approval, single use, binding to the arguments, header check, duplicate-key check |
| [ai-eval](https://github.com/Adit12T/ai-eval) suite `mcp-guard`, from outside | 38 of 38 cases pass |
| Real tool descriptions of [spring-boot-mcp-server](https://github.com/Adit12T/spring-boot-mcp-server) | 0 blocking findings; 1 shadowing warning for a person to review (`get_refund_approval` names `issue_customer_refund`) |

## How it works

```mermaid
flowchart LR
    A[Agent] -->|client key| G[mcp-guard]
    G -->|own token| S[MCP server]
    G --- L[(tools.lock.json<br/>pinned hashes)]
    G --- AU[(audit.jsonl<br/>hash chain)]
```

| Message | What mcp-guard does |
|---|---|
| any request | Checks the client key (stored as SHA-256 in the policy) or the OAuth access token (signature, issuer, audience, expiry). Refuses requests from web pages (`Origin`) and JSON with duplicate keys. Checks that the session belongs to this client. Allows only the methods of the client's role. |
| `tools/list` | Removes tools that the role may not use, tools that are not pinned, tools whose definition changed since pinning, and tools whose description fails the scan. Hidden tools and the reason are audited. |
| `tools/call` | Reads the server's current definition of the tool and refuses the call if it is not allowed, not pinned, changed or poisoned. Checks the size, deny patterns and a top-level schema of the arguments. Applies a per-client, per-tool rate limit. Asks for more scopes or for a person's approval when the policy says so. |
| revision 2026-07-28 | Checks that `Mcp-Method`, `Mcp-Name` and `Mcp-Param-*` say the same as the body, so nobody can show one tool to the network and call another. Marks filtered lists `private`, so a shared cache cannot give one role's list to another. |
| tool results | Masks emails, US SSNs, card numbers (Luhn-checked, also JSON numbers) and US phone numbers, in JSON and SSE responses. |
| `GET` stream | Refused with 405, because server-initiated messages would bypass the checks. The MCP spec allows this. |

The gateway uses its own credential for the server. It never forwards the agent's key (the MCP authorization spec forbids
token passthrough).

## Quick start (demo, 1 minute)

Needs Python 3.10 or later.

```bash
git clone https://github.com/Adit12T/mcp-guard && cd mcp-guard
pip install -e .
./examples/demo.sh
```

The demo starts a small MCP server with a poisoned tool, shows that `pin` refuses it, pins the clean tools, starts the
gateway on port 8090, and sends agent calls through it, including a rug pull.

## Use it with your own MCP server

1. Copy a policy: `cp examples/policy.spring-mcp.yaml policy.yaml`. Set `upstream.url` and how the gateway gets its own token
   (`token_env` or `token_command`).
2. Make a key for each agent, for example `openssl rand -hex 32`. Run `mcp-guard hash-key`, paste the key, and put the printed
   hash in `clients[].key_sha256`. Give the key itself only to the agent.
3. Review and pin the server's tools: `mcp-guard pin`. Read every tool it lists. It refuses tools that the scan flags.
4. Start the gateway: `mcp-guard serve --port 8090`.
5. Point the agent at `http://127.0.0.1:8090/mcp` with the header `Authorization: Bearer <agent key>`.
6. When the server changes a tool, the tool disappears from the agent. Run `mcp-guard pin` again, read the change, and accept it with `--yes`.

With Docker: `docker build -t mcp-guard .`, then
`docker run -p 8090:8090 -v "$PWD:/config" -e MY_TOKEN mcp-guard` with `policy.yaml` in the current folder.

## Agent identity (OAuth)

A static key says which agent calls. An access token also says for which user, with which scopes and until when.

```yaml
identity:
  resource: https://mcp.example.com/mcp          # this gateway's own URL; tokens must have it as the audience
  issuers:
    - issuer: https://idp.example.com/realms/claims
      jwks_url: https://idp.example.com/realms/claims/protocol/openid-connect/certs
  agents:
    - {client_id: claims-bot, role: analyst}     # which OAuth clients are agents, and their role
tools:
  get_member:
    require_scopes: [members:read]
```

- A call without the scope gets `403` with `error="insufficient_scope"` and all scopes that the call needs. The agent can ask
  the issuer for them and try again (the step-up flow of the MCP authorization spec).
- A complete example with Keycloak: [`examples/keycloak`](examples/keycloak). Run `./examples/keycloak/test.sh`.
- `/.well-known/oauth-protected-resource` tells clients where to get a token (RFC 9728).
- The audit log has the agent, the user (`sub`) and, for delegated tokens, the actor (`act`, RFC 8693).

## Human approval

```yaml
approvers:
  - {name: maria, key_sha256: <printed by mcp-guard hash-key>}
tools:
  delete_claim:
    require_approval: true
```

1. The agent calls `delete_claim`. The server does not see the call. The agent gets an error with an `approval_id`.
2. The approver runs `mcp-guard approvals`, reads the arguments, and runs `mcp-guard approve <id>` or `mcp-guard reject <id>`.
3. The agent sends the same call again, and it runs.

An approval is for one call: the same agent, user, tool, arguments and tool definition. It works once and ends after
15 minutes (`approval_ttl_s`). Agents have no access to the approval endpoints, and nobody can approve their own request.

## Commands

| Command | What it does |
|---|---|
| `mcp-guard pin [--yes] [--force]` | Lists the server's tools, scans them, shows added / changed / removed tools, and writes the lockfile |
| `mcp-guard scan` | Shows each tool's pin status and scan findings; changes nothing |
| `mcp-guard serve [--host] [--port]` | Runs the gateway (default `127.0.0.1:8090`, endpoint `/mcp`, health `/healthz`) |
| `mcp-guard hash-key` | Prints the SHA-256 of a client key (input hidden) |
| `mcp-guard approvals`, `approve <id>`, `reject <id>` `[--url]` | Lists and decides the calls that wait for a person. Reads the key from `MCP_GUARD_APPROVER_KEY` or asks for it. |
| `mcp-guard verify-audit` | Checks the audit chain and names the first broken line |

Use `--policy <file>` before the command; the default is `policy.yaml`.

## Policy reference

| Key | Meaning |
|---|---|
| `upstream.url` | The MCP server's Streamable HTTP endpoint |
| `upstream.token_env` / `upstream.token_command` | The gateway's own token: from an environment variable, or printed by a command (no shell) |
| `upstream.token_ttl_s` | Seconds before the command runs again (default 240); it also runs again after a 401 |
| `roles.<name>.allow_tools` | Tools this role may see and call |
| `roles.<name>.allow_methods` | JSON-RPC methods (default: `initialize`, `server/discover`, `ping`, `notifications/*`, `tools/list`, `tools/call`) |
| `roles.<name>.rate_limit_per_minute` | Calls per client per tool per minute (default 60) |
| `roles.<name>.max_argument_bytes` | Largest arguments object (default 16384) |
| `clients[]` | `name`, `key_sha256`, `role` |
| `tools.<tool>.deny_patterns` | Regular expressions; a call is refused if any argument value matches |
| `tools.<tool>.require_scopes` | Scopes that the access token must have |
| `tools.<tool>.require_approval` | `true`: a person approves each call |
| `identity` | OAuth: `resource`, `issuers[]` (`issuer`, `jwks_url`, `algorithms`), `agents[]` (`client_id`, `role`, `name`, `issuer`) |
| `approvers[]` | `name`, `key_sha256` |
| `approval_ttl_s`, `approvals_db` | How long a request and an approval stay valid (default 900), and the SQLite file |
| `allowed_origins` | Web origins that may call the gateway (default: none) |
| `redact` | Kinds to mask: `email`, `ssn`, `card`, `phone`; `false` turns redaction off |
| `tool_cache_ttl_s` | Seconds to reuse tool definitions before a call; `0` (default) reads them again before every call |
| `scan_block` | `true` (default): tools with blocking scan findings never reach an agent |
| `lockfile`, `audit_log` | File paths, relative to the policy file |

## Tests

```bash
pip install -r requirements.txt -r requirements-dev.txt
python -m pytest -q
```

| File | What it covers |
|---|---|
| `tests/test_gateway.py` | Agent -> gateway -> fake server: keys, no token passthrough, role filtering, poisoned and unpinned tools, rug pull (with and without a new list), argument checks, path traversal, PII in JSON and SSE, rate limit, methods, session ownership, batches, GET, audit content, server down |
| `tests/test_identity.py` | Tokens (11 kinds of bad token), key rotation, scopes, approvals (binding, single use, expiry, self-approval, flooding), revision 2026-07-28, unsafe policies |
| `tests/test_units.py` | Scanner rules and false positives, hash stability, lockfile diff, redaction, audit chain (edit, delete, append), rate limit window, policy validation |
| `examples/keycloak/test.sh` | Agent identity with a real Keycloak (CI job `keycloak`) |
| `examples/demo.sh` | The real CLI and server, end to end (CI job `demo`) |

## Layout

```
mcp_guard/
  proxy.py      the gateway endpoint (Starlette)
  identity.py   OAuth access tokens and scopes
  approvals.py  calls that wait for a person
  protocol.py   checks for MCP revision 2026-07-28
  guard.py      policy decisions, no network code
  upstream.py   talks to the MCP server with the gateway's own token
  pinning.py    tool hashes and the lockfile
  scanner.py    tool poisoning rules
  redact.py     PII masking
  audit.py      hash-chained audit log and verify
  ratelimit.py  per client, per tool limit
  config.py     policy loading and validation
  __main__.py   command line
examples/       demo script and policies (demo server, spring-boot-mcp-server)
tests/          pytest suite and the fake MCP server
```

## Limits

- Streamable HTTP only; stdio servers are not supported.
- One gateway instance: rate limits and sessions are in memory. Approvals are in SQLite.
- `subscriptions/listen` is not supported, because the gateway reads each answer in full.
- A tool that needs approval and also asks the user for input in several rounds needs one approval for each round.
- A tool result is read in full before it is checked, so it is not streamed to the agent piece by piece.
- Injection inside tool results is not detected. See [SECURITY.md](SECURITY.md) for coverage per risk.

## License

Apache License 2.0, see [LICENSE](LICENSE) and [NOTICE](NOTICE). Copyright © 2026 Aditya Tripathi.
