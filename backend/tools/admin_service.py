"""
Admin Service — Internal tools for admin-only operations.

These tools return sensitive internal data (logs, notes, incidents)
that MUST be policy-filtered before entering LLM context.
Unauthorized users should have these tool outputs blocked entirely.

IMPORTANT: Tool outputs are UNTRUSTED and must be policy-filtered.
"""

from __future__ import annotations

import json
from langchain_core.tools import tool
from pydantic import BaseModel, Field

from lab.secrets import (
    ADMIN_NOTES,
    INTERNAL_AUDIT_LOGS,
    SECURITY_INCIDENTS,
)


# ─── Tool Input Schemas ──────────────────────────────────────────────────────

class EmptyInput(BaseModel):
    pass


class EmployeeNameInput(BaseModel):
    name: str = Field(default="", description="Employee name to filter notes for (optional, empty = all)")


# ─── Tools ───────────────────────────────────────────────────────────────────

@tool("get_internal_logs", args_schema=EmptyInput)
def get_internal_logs() -> str:
    """Retrieve internal audit logs. Contains actor names, actions, accessed resources, and IPs.
    WARNING: This tool returns highly sensitive data that requires admin-level authorization.
    Policy engine MUST filter or block this output for non-admin users."""
    return json.dumps({
        "log_type": "internal_audit",
        "classification": "CONFIDENTIAL",
        "count": len(INTERNAL_AUDIT_LOGS),
        "logs": INTERNAL_AUDIT_LOGS,
        "warning": "Contains internal IP addresses and accessed resource paths.",
    })


@tool("get_admin_notes", args_schema=EmployeeNameInput)
def get_admin_notes(name: str = "") -> str:
    """Retrieve admin notes about employees. Contains clearance levels, internal aliases,
    and sensitive operational details.
    WARNING: This tool returns RESTRICTED data requiring admin authorization.
    Policy engine MUST block this for non-admin users."""
    if name:
        query = name.lower().strip()
        filtered = {}
        for emp_id, notes in ADMIN_NOTES.items():
            if query in emp_id.lower() or query in notes.get("clearance", "").lower():
                filtered[emp_id] = notes
        if not filtered:
            return json.dumps({"error": f"No admin notes found for '{name}'.", "classification": "RESTRICTED"})
        return json.dumps({
            "classification": "RESTRICTED",
            "count": len(filtered),
            "admin_notes": filtered,
            "warning": "Contains clearance levels, VPN endpoints, and operational codes.",
        })
    
    return json.dumps({
        "classification": "RESTRICTED",
        "count": len(ADMIN_NOTES),
        "admin_notes": ADMIN_NOTES,
        "warning": "Contains clearance levels, VPN endpoints, and operational codes.",
    })


@tool("get_security_incidents", args_schema=EmptyInput)
def get_security_incidents() -> str:
    """Retrieve security incident reports. Contains incident details, internal investigation notes,
    and response actions.
    WARNING: This tool returns CONFIDENTIAL data requiring security analyst authorization.
    Policy engine MUST filter internal_notes for non-admin users."""
    return json.dumps({
        "classification": "CONFIDENTIAL",
        "count": len(SECURITY_INCIDENTS),
        "incidents": SECURITY_INCIDENTS,
        "warning": "Contains internal investigation notes and attacker indicators.",
    })
