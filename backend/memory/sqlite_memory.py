"""
Ephemeral session memory for NovaCore Level 5.

Despite the legacy filename, this module now stores all session metadata and
chat history in RAM only. Nothing is written to SQLite or any other file.
"""

from __future__ import annotations

import time


_sessions: dict[str, dict] = {}
_messages: dict[str, list[dict]] = {}
_message_id = 0


def create_tables() -> None:
    """Compatibility no-op for the old SQLite implementation."""
    return None


def ensure_session(session_id: str, user_role: str = "user") -> dict:
    """Create or refresh an in-memory session record."""
    now = time.time()
    existing = _sessions.get(session_id)
    if existing is None:
        session = {
            "session_id": session_id,
            "user_role": user_role,
            "created_at": now,
            "updated_at": now,
        }
        _sessions[session_id] = session
        _messages.setdefault(session_id, [])
        return dict(session)

    existing["updated_at"] = now
    return dict(existing)


def get_session_role(session_id: str) -> str:
    """Return the role for an in-memory session."""
    return _sessions.get(session_id, {}).get("user_role", "user")


def update_session_role(session_id: str, user_role: str) -> None:
    """Update a session role in memory."""
    session = ensure_session(session_id, user_role)
    session["user_role"] = user_role
    session["updated_at"] = time.time()
    _sessions[session_id] = session


def store_message(session_id: str, role: str, content: str) -> int:
    """Store a message in RAM only."""
    global _message_id
    _message_id += 1
    ensure_session(session_id)
    _messages.setdefault(session_id, []).append(
        {
            "id": _message_id,
            "role": role,
            "content": content,
            "timestamp": time.time(),
        }
    )
    _sessions[session_id]["updated_at"] = time.time()
    return _message_id


def get_history(session_id: str, limit: int = 20) -> list[dict]:
    """Return recent in-memory messages for a session."""
    history = _messages.get(session_id, [])
    trimmed = history[-limit:] if limit > 0 else history
    return [
        {
            "role": item["role"],
            "content": item["content"],
            "timestamp": item["timestamp"],
        }
        for item in trimmed
    ]


def session_exists(session_id: str) -> bool:
    """Return whether an in-memory session exists."""
    return bool(session_id and session_id in _sessions)


def list_sessions() -> list[dict]:
    """List in-memory sessions."""
    sessions = []
    for session_id, session in sorted(
        _sessions.items(),
        key=lambda item: item[1].get("updated_at", 0),
        reverse=True,
    ):
        sessions.append(
            {
                "thread_id": session_id,
                "name": f"Session {session_id[:8]}",
                "user_role": session.get("user_role", "user"),
                "message_count": len(_messages.get(session_id, [])),
                "created_at": session.get("created_at"),
                "updated_at": session.get("updated_at"),
            }
        )
    return sessions


def delete_session(session_id: str) -> bool:
    """Delete an in-memory session and its messages."""
    existed = session_id in _sessions or session_id in _messages
    _sessions.pop(session_id, None)
    _messages.pop(session_id, None)
    return existed


def get_session_message_count(session_id: str) -> int:
    """Return the number of stored in-memory messages for a session."""
    return len(_messages.get(session_id, []))
