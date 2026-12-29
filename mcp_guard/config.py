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
from urllib.parse import urlsplit

import yaml

DEFAULT_METHODS = ("initialize", "server/discover", "ping", "notifications/*", "tools/list", "tools/call")
PII_KINDS = ("email", "ssn", "card", "phone")
# Asymmetric only: with a shared-secret algorithm, anyone who can check a token could also make one.
TOKEN_ALGORITHMS = ("RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA")
SCOPE = re.compile(r"[\x21\x23-\x5b\x5d-\x7e]+")   # RFC 6749 scope-token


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
    require_scopes: tuple[str, ...] = ()
    require_approval: bool = False


@dataclass(frozen=True)
class Issuer:
    issuer: str
    jwks_url: str
    algorithms: tuple[str, ...] = ("RS256", "ES256")


@dataclass(frozen=True)
class Agent:
    """An OAuth client that may use the gateway."""

    client_id: str
    issuer: str
    role: str
    name: str


@dataclass(frozen=True)
class Identity:
    resource: str
    issuers: tuple[Issuer, ...]
    agents: tuple[Agent, ...]


@dataclass(frozen=True)
class Approver:
    name: str
    key_sha256: str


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
    identity: Identity | None = None
    approvers: tuple[Approver, ...] = ()
    approvals_db: Path = Path("approvals.sqlite")
    approval_ttl_s: int = 900
    allowed_origins: frozenset[str] = frozenset()

    def client_for_key(self, key: str) -> Client | None:
        return self._match(key, self.clients)

    def approver_for_key(self, key: str) -> Approver | None:
        return self._match(key, self.approvers)

    @staticmethod
    def _match(key: str, entries):
        digest = sha256_text(key)
        found = None
        for client in entries:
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
        key_hash = _key_hash(spec, "client")
        clients.append(Client(name=str(spec["name"]), key_sha256=key_hash, role=_role(spec, roles, "client")))
    identity = _identity(raw["identity"], roles) if raw.get("identity") else None
    if not clients and identity is None:
        raise PolicyError("at least one client or an identity section is required")
    names = [c.name for c in clients] + [a.name for a in (identity.agents if identity else ())]
    if len(set(names)) != len(names):
        raise PolicyError("two agents have the same name; the audit log could not tell them apart")

    approvers = tuple(Approver(name=str(spec["name"]), key_sha256=_key_hash(spec, "approver"))
                      for spec in raw.get("approvers") or ())
    if {a.key_sha256 for a in approvers} & {c.key_sha256 for c in clients}:
        raise PolicyError("an approver must not share a key with an agent")

    tool_rules: dict[str, ToolRule] = {}
    for tool, spec in (raw.get("tools") or {}).items():
        try:
            patterns = tuple(re.compile(p, re.IGNORECASE) for p in (spec or {}).get("deny_patterns") or ())
        except re.error as exc:
            raise PolicyError(f"tools.{tool}: bad deny pattern: {exc}") from exc
        scopes = _strings_of((spec or {}).get("require_scopes"), f"tools.{tool}.require_scopes")
        if any(not SCOPE.fullmatch(s) for s in scopes):
            raise PolicyError(f"tools.{tool}: a scope cannot hold spaces, quotes or backslashes")
        if scopes and identity is None:
            raise PolicyError(f"tools.{tool}: require_scopes needs an identity section (a static key has no scopes)")
        approval = (spec or {}).get("require_approval", False)
        if not isinstance(approval, bool):
            raise PolicyError(f"tools.{tool}: require_approval must be true or false")
        if approval and not approvers:
            raise PolicyError(f"tools.{tool}: require_approval needs at least one approver")
        tool_rules[tool] = ToolRule(deny_patterns=patterns, require_scopes=scopes, require_approval=approval)

    redact = raw.get("redact", list(PII_KINDS))
    if redact is False:
        redact = []
    unknown = set(redact) - set(PII_KINDS)
    if unknown:
        raise PolicyError(f"redact: unknown kinds {sorted(unknown)}; use {list(PII_KINDS)}")

    approval_ttl_s = int(raw.get("approval_ttl_s", 900))
    if approval_ttl_s <= 0:
        raise PolicyError("approval_ttl_s must be positive")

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
        identity=identity,
        approvers=approvers,
        approvals_db=base_dir / raw.get("approvals_db", "approvals.sqlite"),
        approval_ttl_s=approval_ttl_s,
        allowed_origins=frozenset(_strings_of(raw.get("allowed_origins"), "allowed_origins")),
    )


def _strings_of(value: object, where: str) -> tuple[str, ...]:
    if value is None:
        return ()
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise PolicyError(f"{where} must be a list of strings")   # a bare string would be read letter by letter
    return tuple(value)


def _key_hash(spec: dict, kind: str) -> str:
    key_hash = str(spec.get("key_sha256", "")).lower()
    if not spec.get("name"):
        raise PolicyError(f"every {kind} needs a name")
    if not re.fullmatch(r"[0-9a-f]{64}", key_hash):
        raise PolicyError(f"{kind} {spec.get('name')!r}: key_sha256 must be 64 hex characters")
    return key_hash


def _role(spec: dict, roles: dict[str, Role], kind: str) -> str:
    if spec.get("role") not in roles:
        raise PolicyError(f"{kind} {spec.get('name') or spec.get('client_id')!r}: unknown role {spec.get('role')!r}")
    return spec["role"]


def _identity(raw: dict, roles: dict[str, Role]) -> Identity:
    resource = str(raw.get("resource") or "")
    parts = urlsplit(resource)
    if parts.scheme not in ("https", "http") or not parts.netloc or parts.fragment or parts.query or '"' in resource:
        raise PolicyError("identity.resource must be this gateway's own URL, for example https://mcp.example.com/mcp")
    issuers = []
    for spec in raw.get("issuers") or ():
        issuer, jwks_url = str(spec.get("issuer") or ""), str(spec.get("jwks_url") or "")
        if not issuer or not jwks_url:
            raise PolicyError("each identity issuer needs issuer and jwks_url")
        url = urlsplit(jwks_url)
        # Whoever can change the keys on the way can sign tokens, so plain http is for this machine only.
        if url.scheme != "https" and not (url.scheme == "http" and url.hostname in ("localhost", "127.0.0.1", "::1")):
            raise PolicyError(f"issuer {issuer!r}: jwks_url must use https")
        algorithms = _strings_of(spec.get("algorithms"), "identity algorithms") or Issuer.algorithms
        if set(algorithms) - set(TOKEN_ALGORITHMS):
            raise PolicyError(f"issuer {issuer!r}: algorithms must be some of {list(TOKEN_ALGORITHMS)}")
        issuers.append(Issuer(issuer=issuer, jwks_url=jwks_url, algorithms=algorithms))
    if not issuers or len({i.issuer for i in issuers}) != len(issuers):
        raise PolicyError("identity needs at least one issuer, each listed once")
    agents = []
    for spec in raw.get("agents") or ():
        client_id = str(spec.get("client_id") or "")
        issuer = str(spec.get("issuer") or (issuers[0].issuer if len(issuers) == 1 else ""))
        if not client_id or issuer not in {i.issuer for i in issuers}:
            raise PolicyError(f"agent {client_id!r}: client_id and a known issuer are required")
        agents.append(Agent(client_id=client_id, issuer=issuer, role=_role(spec, roles, "agent"), name=str(spec.get("name") or client_id)))
    if not agents or len({(a.issuer, a.client_id) for a in agents}) != len(agents):
        raise PolicyError("identity needs at least one agent, each client_id listed once")
    return Identity(resource=resource, issuers=tuple(issuers), agents=tuple(agents))
