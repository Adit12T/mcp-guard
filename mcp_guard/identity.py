"""Agent identity from OAuth access tokens (MCP authorization, revision 2026-07-28).

A static client key says "one of my agents". An access token also says for whom the agent acts, what it
may do (scopes) and until when. The gateway is an OAuth resource server: it only accepts tokens that a
configured issuer signed, that name this gateway as the audience, and that have not expired.
"""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass
from urllib.parse import urlsplit

import httpx
import jwt

from .config import Identity, Policy

LEEWAY_S = 30
MIN_REFRESH_S = 30.0   # an unknown key id must not let a caller hammer the issuer
MAX_AGE_S = 3600.0     # read the keys again now and then, so a revoked key stops working


@dataclass(frozen=True)
class Caller:
    """Who sent this request. `scopes` is None for a static key, which carries no scopes."""

    name: str
    role: str
    scopes: frozenset[str] | None = None
    subject: str | None = None   # the token's `sub`: the person or service the token was issued for
    actor: str | None = None     # RFC 8693 `act.sub`, when the agent acts on behalf of the subject


class KeySet:
    """The issuer's public keys, cached."""

    def __init__(self, url: str, http: httpx.AsyncClient, clock=time.monotonic):
        self.url = url
        self.http = http
        self._clock = clock
        self._keys: dict[str, jwt.PyJWK] = {}
        self._tried: float | None = None
        self._loaded = 0.0
        self._lock = asyncio.Lock()

    async def get(self, kid: str) -> jwt.PyJWK | None:
        if kid not in self._keys or self._clock() - self._loaded > MAX_AGE_S:
            async with self._lock:
                now = self._clock()
                stale = kid not in self._keys or now - self._loaded > MAX_AGE_S
                if stale and (self._tried is None or now - self._tried >= MIN_REFRESH_S):
                    self._tried = now
                    await self._load()
        if self._clock() - self._loaded > 2 * MAX_AGE_S:
            return None   # the issuer has been unreachable for too long to trust the old keys
        return self._keys.get(kid)

    async def _load(self) -> None:
        try:
            response = await self.http.get(self.url, headers={"accept": "application/json"})
            response.raise_for_status()
            parsed = jwt.PyJWKSet.from_dict(response.json())
        except (httpx.HTTPError, jwt.PyJWTError, ValueError, AttributeError, TypeError):
            return   # keep the old keys; a token with an unknown key is refused
        self._keys = {k.key_id: k for k in parsed.keys if k.key_id}
        self._loaded = self._clock()


class TokenVerifier:
    def __init__(self, cfg: Identity, http: httpx.AsyncClient | None = None):
        self.cfg = cfg
        http = http or httpx.AsyncClient(timeout=10)
        self.keys = {i.issuer: KeySet(i.jwks_url, http) for i in cfg.issuers}
        self.agents = {(a.issuer, a.client_id): a for a in cfg.agents}

    async def verify(self, token: str) -> tuple[Caller | None, str]:
        """Return (caller, "") or (None, why not). The reason goes to the audit log, not to the agent."""
        try:
            header = jwt.get_unverified_header(token)
            # Read the issuer only to choose the key set. The signature check below proves it.
            claimed = jwt.decode(token, options={"verify_signature": False}).get("iss")
        except (jwt.PyJWTError, ValueError):
            return None, "not a valid token"
        issuer = next((i for i in self.cfg.issuers if i.issuer == claimed), None)
        if issuer is None:
            return None, "unknown issuer"
        kid = header.get("kid")
        key = await self.keys[issuer.issuer].get(kid) if isinstance(kid, str) else None
        if key is None:
            return None, "unknown signing key"
        try:
            claims = jwt.decode(token, key=key, algorithms=list(issuer.algorithms), audience=self.cfg.resource,
                                issuer=issuer.issuer, leeway=LEEWAY_S, options={"require": ["exp", "iss", "aud"]})
        except (jwt.PyJWTError, ValueError, TypeError) as exc:
            return None, f"token refused: {type(exc).__name__}"

        client_id = claims.get("client_id") or claims.get("azp")
        agent = self.agents.get((issuer.issuer, client_id)) if isinstance(client_id, str) else None
        if agent is None:
            return None, "token is valid, but its client is not a registered agent"
        scope = claims.get("scope", claims.get("scp", ""))
        scopes = scope.split() if isinstance(scope, str) else [s for s in scope if isinstance(s, str)] if isinstance(scope, list) else []
        act = claims.get("act")
        return Caller(name=agent.name, role=agent.role, scopes=frozenset(scopes), subject=_text(claims.get("sub")),
                      actor=_text(act.get("sub")) if isinstance(act, dict) else None), ""


def _text(value: object) -> str | None:
    return value[:200] if isinstance(value, str) else None


def metadata_url(resource: str) -> str:
    """RFC 9728: the well-known segment goes between the host and the path of the resource."""
    parts = urlsplit(resource)
    return f"{parts.scheme}://{parts.netloc}/.well-known/oauth-protected-resource{parts.path.rstrip('/')}"


def metadata(policy: Policy) -> dict:
    """Protected resource metadata (RFC 9728), so a client can find out where to get a token."""
    assert policy.identity is not None
    scopes = sorted({s for rule in policy.tool_rules.values() for s in rule.require_scopes})
    body: dict = {"resource": policy.identity.resource,
                  "authorization_servers": [i.issuer for i in policy.identity.issuers],
                  "bearer_methods_supported": ["header"]}
    if scopes:
        body["scopes_supported"] = scopes
    return body


def challenge(policy: Policy, error: str | None = None, scopes: tuple[str, ...] = ()) -> str:
    """The WWW-Authenticate header for a 401 or a 403 (RFC 6750, MCP scope challenge)."""
    parts = ['realm="mcp-guard"']
    if error:
        parts.append(f'error="{error}"')
    if scopes:
        parts.append(f'scope="{" ".join(scopes)}"')
    if policy.identity:
        parts.append(f'resource_metadata="{metadata_url(policy.identity.resource)}"')
    return "Bearer " + ", ".join(parts)
