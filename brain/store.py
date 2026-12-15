"""Маленький SQLite-кэш: всё, что дорого получать повторно (разведка по IP, анализ файлов, вердикты ИИ, сводки)."""
import json
import sqlite3
import threading
import time

from config import STATE_DIR

_db = sqlite3.connect(STATE_DIR / "sentinel.db", check_same_thread=False)
_db.execute("PRAGMA journal_mode=WAL")
_lock = threading.Lock()
_db.executescript(
    """
    CREATE TABLE IF NOT EXISTS kv (ns TEXT, k TEXT, v TEXT, ts REAL, PRIMARY KEY (ns, k));
    CREATE TABLE IF NOT EXISTS briefs (ts REAL PRIMARY KEY, text TEXT);
    """
)


def get(ns: str, k: str, max_age: float | None = None):
    with _lock:
        row = _db.execute("SELECT v, ts FROM kv WHERE ns=? AND k=?", (ns, k)).fetchone()
    if not row or (max_age is not None and time.time() - row[1] > max_age):
        return None
    return json.loads(row[0])


def put(ns: str, k: str, v) -> None:
    with _lock:
        _db.execute("INSERT OR REPLACE INTO kv VALUES (?,?,?,?)", (ns, k, json.dumps(v), time.time()))
        _db.commit()


def all_in(ns: str) -> dict:
    with _lock:
        rows = _db.execute("SELECT k, v FROM kv WHERE ns=?", (ns,)).fetchall()
    return {k: json.loads(v) for k, v in rows}


def add_brief(text: str) -> None:
    with _lock:
        _db.execute("INSERT INTO briefs VALUES (?,?)", (time.time(), text))
        _db.commit()


def last_brief():
    with _lock:
        row = _db.execute("SELECT ts, text FROM briefs ORDER BY ts DESC LIMIT 1").fetchone()
    return {"ts": row[0], "text": row[1]} if row else None
