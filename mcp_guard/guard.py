"""Policy decisions. No network code here, so every rule can be tested on its own."""

from __future__ import annotations

import json
from dataclasses import dataclass

from .config import Policy, Role, sha256_text
from .pinning import Lockfile
from .ratelimit import RateLimiter
from .redact import redact_value
from .scanner import scan_tool


@dataclass(frozen=True)
class Hidden:
    tool: str
    reason: str


class Gate:
    def __init__(self, policy: Policy, lockfile: Lockfile | None = None, limiter: RateLimiter | None = None):
        self.policy = policy
        self.lock = lockfile or Lockfile.load(policy.lockfile)
        self.limiter = limiter or RateLimiter()

    # -- tools/list -------------------------------------------------------------------------------
    def tool_problem(self, tool: dict, all_names: set[str]) -> str | None:
        """Why this tool must not reach any agent, or None. Independent of the caller's role."""
        status = self.lock.status(tool)
        if status == "unpinned":
            return "not pinned: review it and run `mcp-guard pin`"
        if status == "changed":
            return "definition changed since it was pinned (possible rug pull)"
        if self.policy.scan_block:
            findings = [f for f in scan_tool(tool, all_names) if f.severity == "block"]
            if findings:
                return "description scan: " + ", ".join(sorted({f.rule for f in findings}))
        return None

    def filter_tools(self, role: Role, tools: list[dict]) -> tuple[list[dict], list[Hidden]]:
        names = {t.get("name", "") for t in tools}
        visible: list[dict] = []
        hidden: list[Hidden] = []
        for tool in tools:
            name = tool.get("name", "")
            if name not in role.allow_tools:
                hidden.append(Hidden(name, f"not allowed for role {role.name}"))
                continue
            problem = self.tool_problem(tool, names)
            if problem:
                hidden.append(Hidden(name, problem))
                continue
            visible.append(tool)
        return visible, hidden

    def missing_scopes(self, name: str, scopes: frozenset[str] | None) -> tuple[str, ...]:
        """All scopes the call needs, if the caller lacks any of them. The client asks for them in one step."""
        rule = self.policy.tool_rules.get(name)
        if rule is None or set(rule.require_scopes) <= (scopes or frozenset()):
            return ()
        return rule.require_scopes

    def needs_approval(self, name: str) -> bool:
        rule = self.policy.tool_rules.get(name)
        return rule is not None and rule.require_approval

    # -- tools/call -------------------------------------------------------------------------------
    def check_call(self, client: str, role: Role, tool: dict | None, name: str, arguments: object, all_names: set[str]) -> str | None:
        """Reason to deny the call, or None to allow it."""
        if name not in role.allow_tools:
            return f"tool {name!r} is not allowed for role {role.name}"
        if tool is None:
            return f"tool {name!r} is not offered by the server"
        problem = self.tool_problem(tool, all_names)
        if problem:
            return f"tool {name!r} blocked: {problem}"
        if arguments is None:
            arguments = {}
        if not isinstance(arguments, dict):
            return "arguments must be an object"
        raw = json.dumps(arguments, ensure_ascii=False)
        if len(raw.encode("utf-8")) > role.max_argument_bytes:
            return f"arguments larger than {role.max_argument_bytes} bytes"
        rule = self.policy.tool_rules.get(name)
        if rule:
            for pattern in rule.deny_patterns:
                for value in _strings(arguments):
                    if pattern.search(value):
                        return f"argument matches deny pattern {pattern.pattern!r}"
        schema_problem = _schema_problem(tool.get("inputSchema") or {}, arguments)
        if schema_problem:
            return schema_problem
        if not self.limiter.allow(client, name, role.rate_limit_per_minute):
            return f"rate limit: more than {role.rate_limit_per_minute} calls a minute to {name!r}"
        return None

    def redact_result(self, result: object) -> tuple[object, dict[str, int]]:
        counts: dict[str, int] = {}
        return redact_value(result, self.policy.redact, counts), counts


def arguments_hash(arguments: object) -> str:
    return sha256_text(json.dumps(arguments, sort_keys=True, ensure_ascii=False))[:16]


def _strings(value: object):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from _strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from _strings(item)


_JSON_TYPES = {
    "string": (str,),
    "integer": (int,),
    "number": (int, float),
    "boolean": (bool,),
    "object": (dict,),
    "array": (list,),
}


def _schema_problem(schema: dict, arguments: dict) -> str | None:
    """A small top-level check: required keys, no unknown keys when closed, basic types."""
    properties = schema.get("properties") or {}
    for key in schema.get("required") or ():
        if key not in arguments:
            return f"missing required argument {key!r}"
    if schema.get("additionalProperties") is False:
        unknown = sorted(set(arguments) - set(properties))
        if unknown:
            return f"unknown arguments {unknown}"
    for key, value in arguments.items():
        expected = (properties.get(key) or {}).get("type")
        types = _JSON_TYPES.get(expected) if isinstance(expected, str) else None
        if types and (not isinstance(value, types) or (expected in ("integer", "number") and isinstance(value, bool))):
            return f"argument {key!r} must be {expected}"
    return None
