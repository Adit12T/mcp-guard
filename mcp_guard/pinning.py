"""Pin reviewed tool definitions (OWASP MCP03:2025, "rug pull").

A server can show a harmless description when you approve a tool and change it later.
The lockfile stores a SHA-256 hash of each approved definition. A tool whose current
definition does not match its pinned hash is hidden and cannot be called until a person
reviews the change and pins it again.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from .config import sha256_text

HASHED_FIELDS = ("name", "title", "description", "inputSchema", "outputSchema", "annotations")


def tool_hash(tool: dict) -> str:
    """Hash the parts of a tool definition that the model sees, in a stable form."""
    canonical = {key: tool[key] for key in HASHED_FIELDS if key in tool}
    return sha256_text(json.dumps(canonical, sort_keys=True, separators=(",", ":"), ensure_ascii=False))


@dataclass
class Lockfile:
    path: Path
    tools: dict[str, dict]

    @classmethod
    def load(cls, path: Path) -> "Lockfile":
        if not path.exists():
            return cls(path=path, tools={})
        data = json.loads(path.read_text(encoding="utf-8"))
        return cls(path=path, tools=dict(data.get("tools") or {}))

    def status(self, tool: dict) -> str:
        """'pinned', 'changed' or 'unpinned'."""
        entry = self.tools.get(tool.get("name", ""))
        if entry is None:
            return "unpinned"
        return "pinned" if entry.get("sha256") == tool_hash(tool) else "changed"

    def diff(self, tools: list[dict]) -> dict[str, list[str]]:
        current = {t.get("name"): t for t in tools}
        return {
            "added": sorted(n for n in current if n not in self.tools),
            "changed": sorted(n for n, t in current.items() if n in self.tools and self.status(t) == "changed"),
            "removed": sorted(n for n in self.tools if n not in current),
        }

    def save(self, tools: list[dict], upstream: str) -> None:
        now = datetime.now(timezone.utc).isoformat(timespec="seconds")
        self.tools = {
            t["name"]: {"sha256": tool_hash(t), "description": str(t.get("description", ""))[:200], "pinned_at": now}
            for t in sorted(tools, key=lambda t: t["name"])
        }
        self.path.parent.mkdir(parents=True, exist_ok=True)
        body = {"upstream": upstream, "tools": self.tools}
        self.path.write_text(json.dumps(body, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
