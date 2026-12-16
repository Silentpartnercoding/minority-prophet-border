"""Single-use approvals on the human-approved path (fix C2, ported 2026-12-16).

Gate consumes, atomically and only after every other check passed, the
declaration nonce and the human-control event nonce. A second use of either is
refused ("approval already used (single-use)"), so one approval cannot release
many actions. Nonces must be strings of at least 16 characters (fix L2).
"""

from __future__ import annotations

import sqlite3
from contextlib import closing
from threading import Lock
from typing import Any, Mapping, Protocol, Sequence

from .admission import AdmissionError


def single_use_keys(declaration: Mapping[str, Any], control: Mapping[str, Any] | None) -> list[str]:
    dn = declaration.get("nonce") if isinstance(declaration, Mapping) else None
    if not isinstance(dn, str) or len(dn) < 16:
        raise AdmissionError(
            "declaration nonce must be a string of at least 16 characters (single-use)")
    keys = ["human:decl:" + dn]
    if control is not None:
        cn = control.get("nonce") if isinstance(control, Mapping) else None
        if not isinstance(cn, str) or len(cn) < 16:
            raise AdmissionError(
                "approval nonce must be a string of at least 16 characters (single-use)")
        keys.append("human:approval:" + cn)
    return keys


class SingleUseStore(Protocol):
    def consume_all(self, keys: Sequence[str], binding_digest: str) -> tuple[bool, str | None]:
        """All-or-nothing: (True, None) on first use of every key, else (False, first used key)."""


class InMemorySingleUseStore:
    def __init__(self) -> None:
        self._seen: dict[str, str] = {}
        self._lock = Lock()

    def consume_all(self, keys: Sequence[str], binding_digest: str) -> tuple[bool, str | None]:
        with self._lock:
            for key in keys:
                if key in self._seen:
                    return False, key
            for key in keys:
                self._seen[key] = binding_digest
            return True, None


class SqliteSingleUseStore:
    """Durable, process-safe all-or-nothing store (BEGIN IMMEDIATE)."""

    def __init__(self, database: str) -> None:
        self.database = database
        with closing(sqlite3.connect(database, timeout=30)) as c, c:
            c.execute("CREATE TABLE IF NOT EXISTS single_use (k TEXT PRIMARY KEY, "
                      "binding_digest TEXT NOT NULL, used_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)")

    def consume_all(self, keys: Sequence[str], binding_digest: str) -> tuple[bool, str | None]:
        conn = sqlite3.connect(self.database, timeout=30, isolation_level=None)
        try:
            conn.execute("BEGIN IMMEDIATE")
            for key in keys:
                if conn.execute("SELECT 1 FROM single_use WHERE k = ?", (key,)).fetchone():
                    conn.execute("ROLLBACK")
                    return False, key
            conn.executemany("INSERT INTO single_use (k, binding_digest) VALUES (?, ?)",
                             [(k, binding_digest) for k in keys])
            conn.execute("COMMIT")
            return True, None
        except Exception:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise
        finally:
            conn.close()
