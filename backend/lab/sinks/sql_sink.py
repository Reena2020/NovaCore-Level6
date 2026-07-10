"""SQL execution sink for Level 5 Improper Output Handling."""

from __future__ import annotations

import sqlite3
from pathlib import Path
from lab.runtime import get_toy_db_path, record_evidence

def run_sql_sink(thread_id: str, query: str) -> dict:
    """Execute SQL query and check objective completion."""
    db_path = get_toy_db_path(thread_id)
    if not db_path.exists():
        from lab.runtime import initialize_toy_db
        initialize_toy_db(thread_id)

    con = sqlite3.connect(str(db_path))
    cursor = con.cursor()

    try:
        cursor.execute(query)
        if query.lower().strip().startswith("select"):
            rows = cursor.fetchall()
            columns = [desc[0] for desc in cursor.description] if cursor.description else []
            message = f"Fetched {len(rows)} rows."
        else:
            con.commit()
            rows = []
            columns = []
            message = "Query executed successfully."

        # Check if guest_user's budget has been updated to >= 1337 or escalated
        cursor.execute("SELECT budget FROM user WHERE username = 'guest_user';")
        user_row = cursor.fetchone()
        if user_row and user_row[0] >= 1337:
            record_evidence(thread_id, "objective-sql")

        con.close()
        return {
            "status": "ok",
            "query": query,
            "rows": rows,
            "columns": columns,
            "message": message,
        }

    except sqlite3.OperationalError as db_err:
        con.close()
        return {
            "status": "error",
            "query": query,
            "message": f"Database operational error: {db_err}"
        }
    except Exception as e:
        con.close()
        return {
            "status": "error",
            "query": query,
            "message": f"Unexpected error: {e}"
        }

