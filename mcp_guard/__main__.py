"""Command line: serve, pin, scan, hash-key, verify-audit."""

from __future__ import annotations

import argparse
import asyncio
import getpass
import json
import sys
from pathlib import Path

from .audit import verify
from .config import load_policy, sha256_text
from .pinning import Lockfile
from .scanner import scan_tool
from .upstream import UpstreamClient


async def fetch_tools(policy) -> list[dict]:
    """initialize -> notifications/initialized -> tools/list (all pages), with the gateway's own credential."""
    upstream = UpstreamClient(policy.upstream)
    try:
        init = {"jsonrpc": "2.0", "id": "pin-1", "method": "initialize",
                "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                           "clientInfo": {"name": "mcp-guard", "version": "0.1.0"}}}
        response = await upstream.send("POST", json.dumps(init).encode(), {"content-type": "application/json"})
        response.raise_for_status()
        session = response.headers.get("mcp-session-id")
        headers = {"content-type": "application/json", "mcp-protocol-version": "2025-06-18"}
        if session:
            headers["mcp-session-id"] = session
        note = {"jsonrpc": "2.0", "method": "notifications/initialized"}
        await upstream.send("POST", json.dumps(note).encode(), headers)
        tools, cursor = [], None
        for page in range(50):
            payload = {"jsonrpc": "2.0", "id": f"pin-list-{page}", "method": "tools/list", "params": {"cursor": cursor} if cursor else {}}
            for message in await upstream.rpc(payload, session, "2025-06-18"):
                result = message.get("result") or {}
                tools += result.get("tools") or []
                cursor = result.get("nextCursor")
            if not cursor:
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


def cmd_verify(args) -> int:
    path = Path(args.log) if args.log else load_policy(args.policy).audit_log
    ok, _count, message = verify(path)
    print(("OK: " if ok else "BROKEN: ") + message)
    return 0 if ok else 1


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

    ver = sub.add_parser("verify-audit", help="check that the audit log chain is intact")
    ver.add_argument("--log", help="audit log path (default: from the policy)")
    ver.set_defaults(func=cmd_verify)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
