"""Hash-chained audit log (OWASP MCP08:2025 Lack of Audit and Telemetry).

One JSON line per decision. Each line holds the hash of the line before it, so an edited,
removed or inserted line breaks the chain and `verify` reports where. The log stores a hash
of the tool arguments, never their values.
"""

from __future__ import annotations

import json
import threading
from datetime import datetime, timezone
from pathlib import Path

from .config import sha256_text

GENESIS = "0" * 64


class AuditLog:
    def __init__(self, path: Path):
        self.path = path
        self._lock = threading.Lock()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._last = self._read_last_hash()

    def _read_last_hash(self) -> str:
        if not self.path.exists():
            return GENESIS
        last = GENESIS
        with self.path.open(encoding="utf-8") as handle:
            for line in handle:
                if line.strip():
                    last = json.loads(line)["hash"]
        return last

    def record(self, **event) -> dict:
        with self._lock:
            entry = {"ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"), **event, "prev": self._last}
            entry["hash"] = sha256_text(_canonical(entry))
            with self.path.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(entry, ensure_ascii=False) + "\n")
            self._last = entry["hash"]
            return entry


def _canonical(entry: dict) -> str:
    body = {k: v for k, v in entry.items() if k != "hash"}
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def verify(path: Path) -> tuple[bool, int, str]:
    """Return (intact, lines checked, message)."""
    previous = GENESIS
    count = 0
    if not path.exists():
        return True, 0, "no audit log yet"
    with path.open(encoding="utf-8") as handle:
        for number, line in enumerate(handle, start=1):
            if not line.strip():
                continue
            try:
                entry = json.loads(line)
            except json.JSONDecodeError:
                return False, count, f"line {number}: not valid JSON"
            if entry.get("prev") != previous:
                return False, count, f"line {number}: chain broken (a line before it was removed, added or edited)"
            if sha256_text(_canonical(entry)) != entry.get("hash"):
                return False, count, f"line {number}: content does not match its hash (edited)"
            previous = entry["hash"]
            count += 1
    return True, count, f"{count} entries, chain intact"
