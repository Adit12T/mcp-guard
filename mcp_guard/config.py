"""Policy file loading and validation.

The policy is plain YAML. It never holds a secret: client keys are stored as SHA-256 hashes,
and the upstream token comes from an environment variable or a command.
"""

from __future__ import annotations

import hashlib
import hmac
import re
from dataclasses import dataclass, field
from pathlib import Path

import yaml

DEFAULT_METHODS = ("initialize", "ping", "notifications/*", "tools/list", "tools/call")
PII_KINDS = ("email", "ssn", "card", "phone")


class PolicyError(ValueError):
    """The policy file is not valid."""


@dataclass(frozen=True)
class Upstream:
    url: str
    token_env: str | None = None
    token_command: list[str] | None = None
    token_ttl_s: int = 240
    timeout_s: float = 30.0


@dataclass(frozen=True)
class Role:
    name: str
    allow_tools: frozenset[str]
    allow_methods: tuple[str, ...] = DEFAULT_METHODS
    rate_limit_per_minute: int = 60
    max_argument_bytes: int = 16384

    def allows_method(self, method: str) -> bool:
        for pattern in self.allow_methods:
            if pattern.endswith("/*") and method.startswith(pattern[:-1]):
                return True
            if method == pattern:
                return True
        return False


@dataclass(frozen=True)
class Client:
    name: str
    key_sha256: str
    role: str


@dataclass(frozen=True)
class ToolRule:
    deny_patterns: tuple[re.Pattern[str], ...] = ()


@dataclass
class Policy:
    upstream: Upstream
    roles: dict[str, Role]
    clients: list[Client]
    tool_rules: dict[str, ToolRule] = field(default_factory=dict)
    lockfile: Path = Path("tools.lock.json")
    audit_log: Path = Path("audit/audit.jsonl")
    redact: tuple[str, ...] = PII_KINDS
    scan_block: bool = True
    tool_cache_ttl_s: float = 0.0   # 0: read the tool definitions again before every call

    def client_for_key(self, key: str) -> Client | None:
        digest = sha256_text(key)
        found = None
        for client in self.clients:
            # compare_digest keeps the time independent of where the strings differ,
            # and the loop checks every client so timing does not reveal the position.
            if hmac.compare_digest(client.key_sha256, digest):
                found = client
        return found


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def load_policy(path: str | Path) -> Policy:
    path = Path(path)
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError) as exc:
        raise PolicyError(f"cannot read policy {path}: {exc}") from exc
    return parse_policy(raw, base_dir=path.parent)


def parse_policy(raw: dict, base_dir: Path = Path(".")) -> Policy:
    if not isinstance(raw, dict):
        raise PolicyError("policy must be a mapping")

    up = raw.get("upstream") or {}
    if not up.get("url"):
        raise PolicyError("upstream.url is required")
    command = up.get("token_command")
    if isinstance(command, str):
        command = command.split()
    upstream = Upstream(
        url=str(up["url"]),
        token_env=up.get("token_env"),
        token_command=list(command) if command else None,
        token_ttl_s=int(up.get("token_ttl_s", 240)),
        timeout_s=float(up.get("timeout_s", 30)),
    )

    roles: dict[str, Role] = {}
    for name, spec in (raw.get("roles") or {}).items():
        spec = spec or {}
        roles[name] = Role(
            name=name,
            allow_tools=frozenset(spec.get("allow_tools") or ()),
            allow_methods=tuple(spec.get("allow_methods") or DEFAULT_METHODS),
            rate_limit_per_minute=int(spec.get("rate_limit_per_minute", 60)),
            max_argument_bytes=int(spec.get("max_argument_bytes", 16384)),
        )
    if not roles:
        raise PolicyError("at least one role is required")

    clients: list[Client] = []
    for spec in raw.get("clients") or ():
        key_hash = str(spec.get("key_sha256", "")).lower()
        if not re.fullmatch(r"[0-9a-f]{64}", key_hash):
            raise PolicyError(f"client {spec.get('name')!r}: key_sha256 must be 64 hex characters")
        if spec.get("role") not in roles:
            raise PolicyError(f"client {spec.get('name')!r}: unknown role {spec.get('role')!r}")
        clients.append(Client(name=str(spec["name"]), key_sha256=key_hash, role=spec["role"]))
    if not clients:
        raise PolicyError("at least one client is required")

    tool_rules: dict[str, ToolRule] = {}
    for tool, spec in (raw.get("tools") or {}).items():
        try:
            patterns = tuple(re.compile(p, re.IGNORECASE) for p in (spec or {}).get("deny_patterns") or ())
        except re.error as exc:
            raise PolicyError(f"tools.{tool}: bad deny pattern: {exc}") from exc
        tool_rules[tool] = ToolRule(deny_patterns=patterns)

    redact = raw.get("redact", list(PII_KINDS))
    if redact is False:
        redact = []
    unknown = set(redact) - set(PII_KINDS)
    if unknown:
        raise PolicyError(f"redact: unknown kinds {sorted(unknown)}; use {list(PII_KINDS)}")

    return Policy(
        upstream=upstream,
        roles=roles,
        clients=clients,
        tool_rules=tool_rules,
        lockfile=base_dir / raw.get("lockfile", "tools.lock.json"),
        audit_log=base_dir / raw.get("audit_log", "audit/audit.jsonl"),
        redact=tuple(redact),
        scan_block=bool(raw.get("scan_block", True)),
        tool_cache_ttl_s=float(raw.get("tool_cache_ttl_s", 0)),
    )
