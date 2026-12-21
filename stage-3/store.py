"""Durable storage: SQLite in WAL mode with synchronous=FULL.

Three tables: the reset body, the append-only log of accepted events and the idempotency
records (completed responses, refusals included). A request commits its event and its
idempotency record in one transaction *before* the response is sent.
"""
from __future__ import annotations

import json
import os
import sqlite3


class Store:
    def __init__(self, directory: str):
        os.makedirs(directory, exist_ok=True)
        self.path = os.path.join(directory, "exposure.db")
        self.db = sqlite3.connect(self.path, check_same_thread=False, isolation_level=None)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS events (
                seq INTEGER PRIMARY KEY AUTOINCREMENT, body TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS idem (
                seq INTEGER PRIMARY KEY AUTOINCREMENT, scope TEXT NOT NULL, key TEXT NOT NULL,
                path TEXT NOT NULL, bodyhash TEXT NOT NULL, status INTEGER NOT NULL,
                response TEXT NOT NULL, UNIQUE (scope, key));
        """)

    def load(self):
        """(reset body or None, [event], [idempotency row]) in commit order."""
        row = self.db.execute("SELECT v FROM meta WHERE k='reset'").fetchone()
        reset = json.loads(row[0]) if row else None
        events = [json.loads(b) for (b,) in
                  self.db.execute("SELECT body FROM events ORDER BY seq")]
        idem = self.db.execute(
            "SELECT scope, key, path, bodyhash, status, response FROM idem ORDER BY seq"
        ).fetchall()
        return reset, events, idem

    def load_floor(self) -> int:
        """The earliest day reads of the past may name (set by an import of an older format)."""
        row = self.db.execute("SELECT v FROM meta WHERE k='floor'").fetchone()
        return int(row[0]) if row else 0

    def commit(self, event, record) -> None:
        """One transaction: an optional event and the idempotency record of the response."""
        db = self.db
        db.execute("BEGIN IMMEDIATE")
        try:
            if event is not None:
                db.execute("INSERT INTO events (body) VALUES (?)",
                           (json.dumps(event, separators=(",", ":")),))
            if record is not None:
                db.execute("INSERT INTO idem (scope, key, path, bodyhash, status, response) "
                           "VALUES (?,?,?,?,?,?)", record)
            db.execute("COMMIT")
        except BaseException:
            try:
                db.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise

    def replace_all(self, reset, events, idem, floor: int = 0) -> None:
        """Atomically replace everything (reset and import)."""
        db = self.db
        db.execute("BEGIN IMMEDIATE")
        try:
            db.execute("DELETE FROM events")
            db.execute("DELETE FROM idem")
            db.execute("DELETE FROM meta")
            db.execute("DELETE FROM sqlite_sequence WHERE name IN ('events','idem')")
            db.execute("INSERT INTO meta (k, v) VALUES ('reset', ?)",
                       (json.dumps(reset, separators=(",", ":")),))
            if floor:
                db.execute("INSERT INTO meta (k, v) VALUES ('floor', ?)", (str(floor),))
            db.executemany("INSERT INTO events (body) VALUES (?)",
                           [(json.dumps(e, separators=(",", ":")),) for e in events])
            db.executemany("INSERT INTO idem (scope, key, path, bodyhash, status, response) "
                           "VALUES (?,?,?,?,?,?)", [tuple(r) for r in idem])
            db.execute("COMMIT")
        except BaseException:
            try:
                db.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise
