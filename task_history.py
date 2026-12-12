"""Durable local task history, keyed by archive path."""

from contextlib import closing, suppress
import json
import os
from pathlib import Path
import sqlite3
from threading import RLock
import time


class TaskHistory:
    def __init__(self, path):
        self.path = path
        self._entries = {}
        self._lock = RLock()
        self.storage_error = False
        try:
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
            with self._lock, closing(self._connect()) as db, db:
                with suppress(sqlite3.Error):
                    db.execute("PRAGMA journal_mode=WAL").fetchone()
                db.execute("""CREATE TABLE IF NOT EXISTS tasks (
                    archive_key TEXT PRIMARY KEY, source TEXT NOT NULL,
                    recorded_at INTEGER NOT NULL, result TEXT
                )""")
                for key, source, timestamp, raw in db.execute(
                    "SELECT archive_key, source, recorded_at, result FROM tasks"
                ):
                    result = json.loads(raw) if raw else None
                    self._entries[key] = (source, timestamp, result)
        except (OSError, sqlite3.Error, ValueError):
            self.storage_error = True

    def _connect(self):
        db = sqlite3.connect(self.path, timeout=.25)
        with suppress(sqlite3.Error):
            db.execute("PRAGMA synchronous=NORMAL")
        return db

    @staticmethod
    def _key(source):
        return os.path.normcase(os.path.abspath(source))

    def __contains__(self, source):
        with self._lock:
            return bool(source) and self._key(source) in self._entries

    def result(self, source):
        with self._lock:
            if source in self:
                return self._entries[self._key(source)][2]
            return None

    def ordered(self, *, include_results=False):
        with self._lock:
            rows = sorted(self._entries.values(), key=lambda row: (-row[1], row[0]))
            return rows if include_results else [(source, timestamp) for source, timestamp, _ in rows]

    def remember(self, source):
        """Record a newly selected archive. Revisiting a task is read-only."""
        with self._lock:
            key = self._key(source)
            current = self._entries.get(key)
            if current:
                return current[0]

            timestamp = time.time_ns()
            try:
                with closing(self._connect()) as db, db:
                    db.execute("INSERT OR IGNORE INTO tasks VALUES (?, ?, ?, NULL)", (key, source, timestamp))
                    saved_source, saved_at, raw = db.execute(
                        "SELECT source, recorded_at, result FROM tasks WHERE archive_key=?", (key,)
                    ).fetchone()
                source, timestamp, result = saved_source, saved_at, json.loads(raw) if raw else None
            except (sqlite3.Error, ValueError):
                self.storage_error = True
                result = None
            self._entries[key] = (source, timestamp, result)
            return source

    def begin(self, source):
        with self._lock:
            key = self._key(source)
            timestamp = time.time_ns()
            self._entries[key] = (source, timestamp, None)
            self._write("""INSERT INTO tasks VALUES (?, ?, ?, NULL)
                ON CONFLICT(archive_key) DO UPDATE SET source=excluded.source,
                    recorded_at=excluded.recorded_at, result=NULL
                WHERE excluded.recorded_at >= tasks.recorded_at""", (key, source, timestamp))

    def finish(self, source, result):
        with self._lock:
            key = self._key(source)
            current = self._entries.get(key)
            if not current:
                return
            source, timestamp, _ = current
            snapshot = {
                "ok": result["ok"], "total": result["total"],
                "open_dir": result.get("open_dir"), "cancelled": bool(result.get("cancelled")),
                "error": bool(result.get("error")), "password_layer": result.get("password_layer"),
            }
            for field in ("error_code", "log_path", "verified_files", "output_id", "reached_end"):
                if result.get(field):
                    snapshot[field] = result[field]
            self._entries[key] = (source, timestamp, snapshot)
            self._write("UPDATE tasks SET result=? WHERE archive_key=? AND recorded_at=?",
                        (json.dumps(snapshot, ensure_ascii=False), key, timestamp))

    def remove(self, source):
        with self._lock:
            key = self._key(source)
            if not self._write("DELETE FROM tasks WHERE archive_key=?", (key,)):
                return False
            self._entries.pop(key, None)
            return True

    def clear(self):
        with self._lock:
            if not self._write("DELETE FROM tasks", ()):
                return False
            self._entries.clear()
            return True

    def _write(self, sql, args):
        try:
            with closing(self._connect()) as db, db:
                db.execute(sql, args)
        except sqlite3.Error:
            self.storage_error = True
            return False
        return True

