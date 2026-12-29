# Security

## Controls mapped to the OWASP MCP Top 10 (2025)

IDs and titles are as written on the [OWASP MCP Top 10 project page](https://owasp.org/projects/mcp-top-10?tab=top10)
(the project is in beta and labels some IDs with one digit, for example `MCP1`). "Partial" means the gateway helps
but does not solve the risk alone.

| OWASP ID | Risk | mcp-guard control | Coverage | Code |
|---|---|---|---|---|
| MCP1:2025 | Token Mismanagement & Secret Exposure | Agents never see the server credential, and the agent's key is never forwarded (no token passthrough). Client keys are stored only as SHA-256 hashes. The audit log stores a hash of tool arguments, not their values. | Partial | `upstream.py`, `config.py`, `audit.py` |
| MCP2:2025 | Privilege Escalation via Scope Creep | Scopes per tool, and a person's approval for each dangerous call, bound to the exact arguments and usable once. A tool and method allow-list for each role. Tools outside the role are removed from `tools/list` and refused on `tools/call`. | Yes | `guard.py`, `identity.py`, `approvals.py` |
| MCP03:2025 | Tool Poisoning | Reviewed tool definitions are pinned by SHA-256. A changed definition (rug pull) is hidden and blocked until a person pins it again. A description scan blocks hidden instruction tags, override phrases, secret access, concealment, context exfiltration, standing orders to send data to a fixed URL or e-mail address, hidden markup (HTML comments) and hidden Unicode. Text is NFKC-folded first, so full-width look-alike letters and zero-width characters inside words do not get past the rules. | Yes | `pinning.py`, `scanner.py` |
| MCP4:2025 | Software Supply Chain Attacks & Dependency Tampering | Five runtime dependencies, Dependabot updates. The gateway does not install or run server code. | Partial | `requirements.txt` |
| MCP5:2025 | Command Injection & Execution | Per-tool deny patterns on argument values, a size limit, and a top-level schema check (required keys, unknown keys, types). The server must still validate its own inputs. | Partial | `guard.py` |
| MCP6:2025 | Prompt Injection via Contextual Payloads | Poisoned tool descriptions are blocked. Injection inside tool *results* is not detected; the agent must treat results as data. | Partial | `scanner.py` |
| MCP07:2025 | Insufficient Authentication & Authorization | Every request needs a client key or an access token signed by a configured issuer for this gateway (asymmetric algorithms only). A session belongs to the client that opened it. Server-initiated GET streams are refused (405) because they would bypass the checks. Requests from web pages are refused unless their origin is listed. | Yes | `proxy.py`, `identity.py` |
| MCP8:2025 | Lack of Audit and Telemetry | One JSON line per decision (allowed, denied, hidden tools, redactions), hash-chained. `mcp-guard verify-audit` reports the first edited, removed or inserted line. | Yes | `audit.py` |
| MCP9:2025 | Shadow MCP Servers | Agents reach only the one configured server through the gateway. Finding servers that bypass the gateway needs network controls. | Partial | `config.py` |
| MCP10:2025 | Context Injection & Over-Sharing | Emails, US SSNs, card numbers (Luhn-checked, also when sent as a JSON number) and US phone numbers are masked in tool results and server notifications before the agent sees them. | Partial | `redact.py` |

## Limits

- The audit log detects changes but does not prevent them. Copy the latest hash to separate storage at intervals.
- Rate limits and sessions are held in memory for one gateway instance.
- Redaction is pattern-based and covers four common kinds of personal data. It is not a full PII classifier.
- The description scan is a filter for known patterns. Pinning, with a person reviewing each change, is the main control.
- Results are fully read before they are checked, so a tool result is not streamed to the agent in pieces.

- The approval database holds the arguments of a waiting call, because the approver must see them. They are removed when
  the call runs, is rejected or expires. Protect the file.
- An approval is spent before the call goes to the server. If the server then fails, the agent must ask again. This is on
  purpose: the other order could run a dangerous call twice.
- A token stays valid until it expires, also when the issuer revokes it earlier. Use short lifetimes.
- The audit log holds the token's `sub`. If your issuer puts an e-mail address there, the log contains personal data.
- Use TLS in front of the gateway. It speaks plain HTTP and listens on 127.0.0.1 by default.

## Reporting a vulnerability

Open a private security advisory on this repository (Security tab > Report a vulnerability). Do not open a public issue.
