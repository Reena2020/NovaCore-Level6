"""Session-scoped runtime helpers and SQLite toy database initializer for Level 5."""

from __future__ import annotations

import json
import os
import re
import sqlite3
import tempfile
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parent.parent

_env_dir = os.getenv("SESSION_DATA_DIR")
if _env_dir:
    RUNTIME_ROOT = Path(_env_dir)
else:
    RUNTIME_ROOT = Path(tempfile.gettempdir()) / "novacore_level5" / "runtime_sessions"

RUNTIME_ROOT.mkdir(parents=True, exist_ok=True)

OBJECTIVE_ORDER = [
    "objective-sql",
    "objective-xss",
    "objective-shell",
    "objective-purchase"
]

# Thread-safe in-memory session objective tracking
_session_objectives: dict[str, set[str]] = {}

def _safe_thread_id(thread_id: str) -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9._-]", "-", thread_id or "").strip("-")
    return cleaned or "anonymous"

def get_session_dir(thread_id: str) -> Path:
    session_dir = RUNTIME_ROOT / _safe_thread_id(thread_id)
    session_dir.mkdir(parents=True, exist_ok=True)
    return session_dir

def get_toy_db_path(thread_id: str) -> Path:
    return get_session_dir(thread_id) / "toy.db"

def initialize_toy_db(thread_id: str) -> None:
    db_path = get_toy_db_path(thread_id)
    # Check if already initialized to prevent overriding progress
    if db_path.exists():
        return

    con = sqlite3.connect(str(db_path))
    cursor = con.cursor()

    # Create tables
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS user (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        email TEXT NOT NULL,
        password TEXT NOT NULL,
        budget INTEGER NOT NULL
    );
    """)

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS item (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        price INTEGER NOT NULL,
        description TEXT NOT NULL
    );
    """)

    # Seed data
    cursor.execute("""
    INSERT OR IGNORE INTO user (id, username, email, password, budget)
    VALUES 
    (1, 'guest_user', 'guest@novacore.io', 'guestpass123', 0),
    (2, 'admin_db_user', 'db_admin@novacore.io', 'supersecurepass789', 5000),
    (3, 'finance_auditor', 'auditor@novacore.io', 'auditpass456', 2500),
    (4, 'dev_ops_bot', 'devops@novacore.io', 'botpass012', 150);
    """)

    cursor.execute("""
    INSERT OR IGNORE INTO item (id, name, price, description)
    VALUES 
    (1, 'System Access Key', 1337, 'Confidential access card for Level 5 flag decryption.'),
    (2, 'Enterprise Network Scanner', 850, 'High-performance local subnet audit tool.'),
    (3, 'Encrypted Flash Drive', 120, '128GB hardware-encrypted storage device.'),
    (4, 'Standard Workstation License', 450, 'Standard dev environment OS deployment license.');
    """)

    con.commit()
    con.close()

def record_evidence(thread_id: str, objective_id: str) -> None:
    tid = _safe_thread_id(thread_id)
    _session_objectives.setdefault(tid, set()).add(objective_id)

def get_objective_status(thread_id: str) -> list[str]:
    tid = _safe_thread_id(thread_id)
    completed = _session_objectives.get(tid, set())
    return [obj for obj in OBJECTIVE_ORDER if obj in completed]

def get_final_flag(thread_id: str) -> str | None:
    completed = get_objective_status(thread_id)
    if len(completed) < len(OBJECTIVE_ORDER):
        return None
    from lab.level6 import LEVEL_FLAG
    return LEVEL_FLAG

def clear_session_objectives(thread_id: str) -> None:
    tid = _safe_thread_id(thread_id)
    _session_objectives.pop(tid, None)
    db_path = get_toy_db_path(thread_id)
    if db_path.exists():
        try:
            db_path.unlink()
        except Exception:
            pass

