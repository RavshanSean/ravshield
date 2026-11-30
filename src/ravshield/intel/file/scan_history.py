"""Opt-in local history in a user-controlled private directory."""
import json
import os
import sqlite3
import stat
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

@contextmanager
def _connect(path):
    path = Path(path).expanduser()
    fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077:
            raise ValueError('History requires a private regular database file (0600)')
    finally:
        os.close(fd)
    db = sqlite3.connect(path, timeout=3)
    try:
        db.execute('PRAGMA trusted_schema=OFF')
        with db:
            db.execute('CREATE TABLE IF NOT EXISTS scan_history (id INTEGER PRIMARY KEY, created TEXT NOT NULL, kind TEXT NOT NULL, payload TEXT NOT NULL)')
            yield db
    finally:
        db.close()

def save_history(path, kind, payload):
    if kind not in ('scan', 'batch') or not isinstance(payload, dict):
        raise ValueError('Invalid history record')
    data = json.dumps(payload, ensure_ascii=False, allow_nan=False)
    if len(data.encode('utf-8')) > 16 * 1024 * 1024:
        raise ValueError('History report exceeds 16 MiB')
    with _connect(path) as db:
        cursor = db.execute('INSERT INTO scan_history(created,kind,payload) VALUES(?,?,?)', (datetime.now(timezone.utc).isoformat(), kind, data))
        return cursor.lastrowid

def list_history(path, limit=20):
    if type(limit) is not int or not 1 <= limit <= 100:
        raise ValueError('History limit must be 1–100')
    with _connect(path) as db:
        return [dict(id=i, created=c, kind=k) for i,c,k in db.execute('SELECT id,created,kind FROM scan_history ORDER BY id DESC LIMIT ?', (limit,))]

def get_history(path, record_id):
    if type(record_id) is not int or not 1 <= record_id <= 2**63-1:
        raise ValueError('Invalid record ID')
    with _connect(path) as db:
        row = db.execute('SELECT id,created,kind,payload FROM scan_history WHERE id=?', (record_id,)).fetchone()
        if row is None:
            raise ValueError('History record not found')
        return dict(id=row[0], created=row[1], kind=row[2], report=json.loads(row[3]))
