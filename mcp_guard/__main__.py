"""Command line: serve, pin, scan, hash-key, verify-audit."""

from __future__ import annotations

import argparse
import asyncio
import getpass
import json
import os
import sys
from pathlib import Path

import httpx

from . import __version__
from .audit import verify
from .config import load_policy, sha256_text
from .pinning import Lockfile
from .protocol import STATELESS
from .scanner import scan_tool
from .upstream import UpstreamClient


async def fetch_tools(policy) -> list[dict]:
    """initialize -> notifications/initialized -> tools/list (all pages), with the gateway's own credential."""
    upstream = UpstreamClient(policy.upstream)
    try:
        init = {"jsonrpc": "2.0", "id": "pin-1", "method": "initialize",
                "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                           "clientInfo": {"name": "mcp-guard", "version": __version__}}}
        response = await upstream.send("POST", json.dumps(init).encode(), {"content-type": "application/json"})
        session, protocol = None, STATELESS
        if response.status_code not in (400, 404, 405):   # these mean: no handshake, so a 2026-07-28 server
            response.raise_for_status()
            session, protocol = response.headers.get("mcp-session-id"), "2025-06-18"
            headers = {"content-type": "application/json", "mcp-protocol-version": protocol}
            if session:
                headers["mcp-session-id"] = session
            note = {"jsonrpc": "2.0", "method": "notifications/initialized"}
            await upstream.send("POST", json.dumps(note).encode(), headers)
        tools, cursor = [], None
        for page in range(50):
            payload = {"jsonrpc": "2.0", "id": f"pin-list-{page}", "method": "tools/list", "params": {"cursor": cursor} if cursor else {}}
            for message in await upstream.rpc(payload, session, protocol):
                result = message.get("result") or {}
                tools += result.get("tools") or []
                cursor = result.get("nextCursor")
            if cursor is None:
                break
        return tools
    finally:
        await upstream.http.aclose()


def report(tools: list[dict]) -> int:
    names = {t.get("name", "") for t in tools}
    flagged = 0
    for tool in tools:
        findings = scan_tool(tool, names)
        blocking = any(f.severity == "block" for f in findings)
        status = "FLAGGED" if blocking else ("warning" if findings else "clean")
        flagged += blocking
        print(f"  {status:8} {tool.get('name')}")
        for f in findings:
            print(f"           - {f.severity}: {f.rule} at {f.where}: {f.excerpt}")
    return flagged


def cmd_pin(args) -> int:
    policy = load_policy(args.policy)
    tools = asyncio.run(fetch_tools(policy))
    lock = Lockfile.load(policy.lockfile)
    diff = lock.diff(tools)
    print(f"Server offers {len(tools)} tool(s). Added: {diff['added']} Changed: {diff['changed']} Removed: {diff['removed']}")
    flagged = report(tools)
    if flagged and not args.force:
        print(f"Refusing to pin: {flagged} tool(s) flagged by the description scan. Review them, then use --force to pin anyway.")
        return 2
    if lock.tools and (diff["added"] or diff["changed"]) and not args.yes:
        print("Definitions differ from the lockfile. Read the changes above, then run again with --yes to accept them.")
        return 3
    lock.save(tools, policy.upstream.url)
    print(f"Pinned {len(tools)} tool(s) to {policy.lockfile}")
    return 0


def cmd_scan(args) -> int:
    policy = load_policy(args.policy)
    tools = asyncio.run(fetch_tools(policy))
    lock = Lockfile.load(policy.lockfile)
    for tool in tools:
        print(f"  {lock.status(tool):9} {tool.get('name')}")
    return 1 if report(tools) else 0


def cmd_serve(args) -> int:
    import uvicorn

    from .proxy import create_app

    policy = load_policy(args.policy)
    if not policy.lockfile.exists():
        print(f"warning: {policy.lockfile} does not exist, so every tool is hidden. Run `mcp-guard pin` first.", file=sys.stderr)
    uvicorn.run(create_app(policy), host=args.host, port=args.port, log_level="info")
    return 0


def cmd_hash_key(_args) -> int:
    key = getpass.getpass("Client key (input hidden): ")
    print(sha256_text(key))
    return 0


def _approver_call(args, method: str, path: str) -> dict | None:
    key = os.environ.get("MCP_GUARD_APPROVER_KEY") or getpass.getpass("Approver key (input hidden): ")
    try:
        response = httpx.request(method, args.url.rstrip("/") + path, headers={"authorization": f"Bearer {key}"}, timeout=10)
        body = response.json()
    except (httpx.HTTPError, ValueError) as exc:
        print(f"cannot reach the gateway at {args.url}: {type(exc).__name__}", file=sys.stderr)
        return None
    if response.status_code != 200:
        print(f"refused: {body.get('error', response.status_code)}", file=sys.stderr)
        return None
    return body


def cmd_approvals(args) -> int:
    body = _approver_call(args, "GET", "/approvals")
    if body is None:
        return 1
    for r in body["pending"]:
        # JSON escapes keep control characters in the arguments from rewriting the approver's terminal.
        print(f"{r['id']}  {json.dumps(r['client'])} for {json.dumps(r['subject'])}  {json.dumps(r['tool'])}")
        print(f"    arguments: {json.dumps(r['arguments'])}")
    print(f"{len(body['pending'])} waiting")
    return 0


def cmd_decide(args) -> int:
    body = _approver_call(args, "POST", f"/approvals/{args.id}/{args.command}")
    if body is None:
        return 1
    print(f"{body['id']}: {body['status']}")
    return 0


def cmd_verify(args) -> int:
    path = Path(args.log) if args.log else load_policy(args.policy).audit_log
    ok, _count, message = verify(path)
    print(("OK: " if ok else "BROKEN: ") + message)
    return 0 if ok else 1


def _request_id(value: str) -> str:
    if not value.isalnum():
        raise argparse.ArgumentTypeError("a request id has only letters and digits")
    return value


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="mcp-guard", description="Security gateway for MCP servers")
    parser.add_argument("--policy", default="policy.yaml", help="policy file (default: policy.yaml)")
    sub = parser.add_subparsers(dest="command", required=True)

    serve = sub.add_parser("serve", help="run the gateway")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8090)
    serve.set_defaults(func=cmd_serve)

    pin = sub.add_parser("pin", help="review the server's tools and pin their definitions")
    pin.add_argument("--yes", action="store_true", help="accept added or changed definitions")
    pin.add_argument("--force", action="store_true", help="pin even if the description scan flags a tool")
    pin.set_defaults(func=cmd_pin)

    sub.add_parser("scan", help="scan the server's tools without changing the lockfile").set_defaults(func=cmd_scan)
    sub.add_parser("hash-key", help="print the SHA-256 of a client key for the policy").set_defaults(func=cmd_hash_key)

    for name, text in (("approvals", "list the calls that wait for a person"), ("approve", "approve one call"), ("reject", "reject one call")):
        cmd = sub.add_parser(name, help=text)
        cmd.add_argument("--url", default="http://127.0.0.1:8090", help="gateway address (default: http://127.0.0.1:8090)")
        if name != "approvals":
            cmd.add_argument("id", type=_request_id, help="request id from `mcp-guard approvals`")
        cmd.set_defaults(func=cmd_approvals if name == "approvals" else cmd_decide)

    ver = sub.add_parser("verify-audit", help="check that the audit log chain is intact")
    ver.add_argument("--log", help="audit log path (default: from the policy)")
    ver.set_defaults(func=cmd_verify)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
