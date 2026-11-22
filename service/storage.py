"""
Scan history (SQLite)
=====================
One table: indexed id / target / created / status columns, the record without
its results as one JSON blob and the results as another (so listing history
never loads full results). Only the documented record keys are stored — the
options are ``ScanOptions.public()``, so auth header values and cookies never
reach the database.
"""

from __future__ import annotations

import json
import os
import sqlite3
import threading
from contextlib import closing, contextmanager
from pathlib import Path
from typing import Iterator

PROJECT_DIR = Path(__file__).resolve().parent.parent
RECORD_KEYS = ("id", "target", "categories", "options", "status", "created", "finished",
               "progress", "current", "summary", "error")


def default_path() -> str:
    return os.environ.get("WEBTESTER_DB") or str(PROJECT_DIR / "webtester.db")


class Storage:
    def __init__(self, path: str | None = None):
        self.path = path or default_path()
        self._lock = threading.Lock()
        if not os.path.exists(self.path):  # history can contain sensitive findings: owner-only file
            os.close(os.open(self.path, os.O_CREAT | os.O_WRONLY, 0o600))
        with self._connect() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS scans (
                              id TEXT PRIMARY KEY, target TEXT NOT NULL, created TEXT NOT NULL,
                              status TEXT NOT NULL, record TEXT NOT NULL, results TEXT NOT NULL)""")
            db.execute("CREATE INDEX IF NOT EXISTS scans_created ON scans (created)")
            db.execute("CREATE INDEX IF NOT EXISTS scans_target ON scans (target)")
            db.execute("CREATE INDEX IF NOT EXISTS scans_status ON scans (status)")

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        """One serialised connection per call; commits on success, rolls back on error."""
        with self._lock, closing(sqlite3.connect(self.path, timeout=30)) as db, db:
            yield db

    def save(self, scan: dict) -> None:
        record = {k: scan.get(k) for k in RECORD_KEYS}
        with self._connect() as db:
            db.execute("INSERT OR REPLACE INTO scans VALUES (?, ?, ?, ?, ?, ?)",
                       (record["id"], record["target"], record["created"], record["status"],
                        json.dumps(record), json.dumps(scan.get("results") or {})))

    def get(self, scan_id: str) -> dict | None:
        with self._connect() as db:
            row = db.execute("SELECT record, results FROM scans WHERE id = ?", (scan_id,)).fetchone()
        return {**json.loads(row[0]), "results": json.loads(row[1])} if row else None

    def list(self, limit: int = 50) -> list[dict]:
        """Newest first, without results."""
        with self._connect() as db:
            rows = db.execute("SELECT record FROM scans ORDER BY created DESC, rowid DESC LIMIT ?",
                              (limit,)).fetchall()
        return [json.loads(r[0]) for r in rows]

    def delete(self, scan_id: str) -> bool:
        with self._connect() as db:
            return db.execute("DELETE FROM scans WHERE id = ?", (scan_id,)).rowcount > 0

    def prune(self, keep: int) -> int:
        """Delete all but the newest ``keep`` finished scans; returns how many were removed."""
        with self._connect() as db:
            return db.execute("""DELETE FROM scans WHERE status NOT IN ('queued', 'running') AND id NOT IN (
                                     SELECT id FROM scans ORDER BY created DESC, rowid DESC LIMIT ?)""",
                              (keep,)).rowcount

    def unfinished(self) -> list[dict]:
        with self._connect() as db:
            rows = db.execute("SELECT id FROM scans WHERE status IN ('queued', 'running')").fetchall()
        return [s for s in (self.get(r[0]) for r in rows) if s]

