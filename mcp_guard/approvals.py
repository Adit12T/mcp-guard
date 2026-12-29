"""Human approval for dangerous tools.

A call to a tool with `require_approval: true` does not reach the server until a person approves it. The
approval is for one exact call: the same agent, the same user, the same tool, the same arguments, the same
tool definition. It works once and it expires, so an approval cannot be reused for something else.
"""

from __future__ import annotations

import json
import secrets
import sqlite3
import threading
import time
from dataclasses import dataclass
from pathlib import Path

from .config import sha256_text
from .identity import Caller

PENDING, APPROVED, REJECTED, USED, EXPIRED = "pending", "approved", "rejected", "used", "expired"
KEEP_S = 7 * 24 * 3600   # closed requests are deleted after a week; the audit log keeps the decision


class ApprovalError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


@dataclass(frozen=True)
class Outcome:
    allowed: bool
    id: str
    status: str
    expires_at: float
    approver: str | None = None
    created: bool = False


class ApprovalStore:
    """SQLite, so a pending request survives a restart and two gateway processes cannot spend one approval twice."""

    def __init__(self, path: Path | str, ttl_s: int = 900, max_pending: int = 20, clock=time.time):
        if str(path) != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.ttl_s = ttl_s
        self.max_pending = max_pending
        self._clock = clock
        self._lock = threading.Lock()
        self._db = sqlite3.connect(str(path), check_same_thread=False, isolation_level=None, timeout=10)
        self._db.row_factory = sqlite3.Row
        self._db.execute("""create table if not exists approval (
            id text primary key, fingerprint text not null, client text not null, subject text, tool text not null,
            arguments text, status text not null, created_at real not null, expires_at real not null,
            approver text, decided_at real)""")
        self._db.execute("create index if not exists approval_fingerprint on approval (fingerprint, status)")

    def close(self) -> None:
        self._db.close()

    # -- agent side -------------------------------------------------------------------------------
    def request(self, caller: Caller, tool: str, arguments: object, definition_sha256: str) -> Outcome:
        """Spend an approval for this exact call if there is one; otherwise open (or find) a request."""
        body = json.dumps(arguments if arguments is not None else {}, sort_keys=True, ensure_ascii=False)
        fingerprint = sha256_text(json.dumps([caller.name, caller.subject, caller.actor, tool, body, definition_sha256]))
        with self._transaction():
            now = self._expire()
            row = self._db.execute("select * from approval where fingerprint = ? and status in (?, ?, ?) "
                                   "order by created_at desc limit 1", (fingerprint, APPROVED, PENDING, REJECTED)).fetchone()
            if row and row["status"] == APPROVED:
                self._close(row["id"], USED)
                return Outcome(True, row["id"], USED, row["expires_at"], row["approver"])
            if row and (row["status"] == PENDING or row["expires_at"] > now):
                return Outcome(False, row["id"], row["status"], row["expires_at"], row["approver"])
            waiting = self._db.execute("select count(*) from approval where client = ? and status = ?",
                                       (caller.name, PENDING)).fetchone()[0]
            if waiting >= self.max_pending:
                raise ApprovalError(429, f"{waiting} requests from this agent already wait for a person")
            request_id = secrets.token_hex(8)
            self._db.execute("insert into approval (id, fingerprint, client, subject, tool, arguments, status, created_at, "
                             "expires_at) values (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                             (request_id, fingerprint, caller.name, caller.subject, tool, body, PENDING, now, now + self.ttl_s))
            return Outcome(False, request_id, PENDING, now + self.ttl_s, created=True)

    # -- approver side ----------------------------------------------------------------------------
    def pending(self) -> list[dict]:
        with self._transaction():
            self._expire()
            rows = self._db.execute("select * from approval where status = ? order by created_at", (PENDING,)).fetchall()
        return [{"id": r["id"], "client": r["client"], "subject": r["subject"], "tool": r["tool"],
                 "arguments": json.loads(r["arguments"]), "created_at": r["created_at"], "expires_at": r["expires_at"]}
                for r in rows]

    def decide(self, request_id: str, approver: str, approve: bool) -> dict:
        with self._transaction():
            now = self._expire()
            row = self._db.execute("select * from approval where id = ?", (request_id,)).fetchone()
            if row is None:
                raise ApprovalError(404, "no such request")
            if row["status"] != PENDING:
                raise ApprovalError(409, f"the request is already {row['status']}")
            if approver in (row["client"], row["subject"]):
                raise ApprovalError(403, "the requester cannot decide their own request")
            status = APPROVED if approve else REJECTED
            # Both answers hold for one more period: the agent has that long to retry, and a rejected call
            # does not come straight back into the queue.
            self._db.execute("update approval set status = ?, approver = ?, decided_at = ?, expires_at = ? where id = ?",
                             (status, approver, now, now + self.ttl_s, request_id))
            if not approve:
                self._db.execute("update approval set arguments = null where id = ?", (request_id,))
            return {"id": request_id, "status": status, "client": row["client"], "tool": row["tool"], "expires_at": now + self.ttl_s}

    # -- internals --------------------------------------------------------------------------------
    def _transaction(self) -> "_Transaction":
        return _Transaction(self._lock, self._db)

    def _expire(self) -> float:
        now = self._clock()
        self._db.execute("update approval set status = ?, arguments = null where status in (?, ?) and expires_at <= ?",
                         (EXPIRED, PENDING, APPROVED, now))
        self._db.execute("delete from approval where status not in (?, ?) and expires_at <= ?", (PENDING, APPROVED, now - KEEP_S))
        return now

    def _close(self, request_id: str, status: str) -> None:
        # The arguments can hold personal data, so they are kept only while a person may need to read them.
        self._db.execute("update approval set status = ?, arguments = null where id = ?", (status, request_id))


class _Transaction:
    """`begin immediate` takes the write lock first, so reading and spending an approval is one step."""

    def __init__(self, lock: threading.Lock, db: sqlite3.Connection):
        self.lock, self.db = lock, db

    def __enter__(self) -> None:
        self.lock.acquire()
        try:
            self.db.execute("begin immediate")
        except BaseException:
            self.lock.release()
            raise

    def __exit__(self, kind, _value, _trace) -> None:
        try:
            self.db.execute("commit" if kind is None else "rollback")
        finally:
            self.lock.release()
