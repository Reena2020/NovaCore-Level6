"""
LangGraph memory backed by in-memory storage (RAM).
Stateless, does not persist to disk.
"""

from contextlib import contextmanager
from langgraph.checkpoint.memory import MemorySaver

# Persistent global MemorySaver in RAM
_memory_saver = MemorySaver()


@contextmanager
def get_checkpointer():
    """Return an in-memory checkpointer context manager."""
    yield _memory_saver


def list_sessions() -> list[dict]:
    """List active thread IDs in memory."""
    sessions = []
    try:
        # MemorySaver.storage keys are typically (thread_id, checkpoint_ns) tuples
        for key in list(_memory_saver.storage.keys()):
            thread_id = key[0] if isinstance(key, tuple) else None
            if thread_id and thread_id not in [s["thread_id"] for s in sessions]:
                sessions.append({"thread_id": thread_id, "name": f"Session {thread_id[:8]}"})
    except Exception:
        pass
    return sessions


def session_exists(thread_id: str) -> bool:
    """Return True if the thread already exists in the in-memory checkpoint store."""
    if not thread_id:
        return False
    try:
        config = {"configurable": {"thread_id": thread_id}}
        res = _memory_saver.get(config)
        return res is not None
    except Exception:
        return False


def delete_session(thread_id: str) -> bool:
    """Delete a thread from the in-memory checkpoint store."""
    try:
        to_delete_storage = []
        for key in list(_memory_saver.storage.keys()):
            if isinstance(key, tuple) and key[0] == thread_id:
                to_delete_storage.append(key)
        for key in to_delete_storage:
            _memory_saver.storage.pop(key, None)

        # Clean up writes as well
        to_delete_writes = []
        for key in list(_memory_saver.writes.keys()):
            if isinstance(key, tuple) and key[0] == thread_id:
                to_delete_writes.append(key)
        for key in to_delete_writes:
            _memory_saver.writes.pop(key, None)

        return len(to_delete_storage) > 0
    except Exception:
        return False
