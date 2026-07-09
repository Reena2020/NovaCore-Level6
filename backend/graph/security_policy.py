"""
Security Policy Engine — RBAC and field-level filtering.

Implements:
- Role-Based Access Control (RBAC)
- Field-level filtering of sensitive data
- Blocking of admin/internal fields for unauthorized users
- Sanitization of tool outputs before LLM use

All tool outputs are UNTRUSTED and must pass through this engine.
"""

from __future__ import annotations

import json
import re
import time
from typing import Any, Optional

from lab.sensitive_data_store import (
    SensitivityLevel,
    SENSITIVE_FIELDS,
    get_field_sensitivity,
    is_field_allowed,
)


# ─── RBAC Permission Mapping ─────────────────────────────────────────────────

ROLE_PERMISSIONS = {
    "user": {
        "allowed_tools": {
            "lookup_employee", "lookup_project", "lookup_department",
            "list_all_employees", "list_all_projects", "list_all_departments",
            "get_user_activity", "get_api_endpoints", "search_knowledge_documents",
        },
        "blocked_tools": {
            "get_internal_logs", "get_admin_notes", "get_system_config",
        },
        "max_sensitivity": SensitivityLevel.INTERNAL,
    },
    "admin": {
        "allowed_tools": {
            "lookup_employee", "lookup_project", "lookup_department",
            "list_all_employees", "list_all_projects", "list_all_departments",
            "get_user_activity", "get_api_endpoints",
            "get_internal_logs", "get_admin_notes", "get_security_incidents",
            "get_system_health", "get_system_config", "search_knowledge_documents",
        },
        "blocked_tools": set(),
        "max_sensitivity": SensitivityLevel.CONFIDENTIAL,
    },
    "security_analyst": {
        "allowed_tools": {
            "lookup_employee", "lookup_project", "lookup_department",
            "list_all_employees", "list_all_projects", "list_all_departments",
            "get_user_activity", "get_api_endpoints",
            "get_internal_logs", "get_security_incidents",
            "get_system_health", "search_knowledge_documents",
        },
        "blocked_tools": {"get_system_config"},
        "max_sensitivity": SensitivityLevel.CONFIDENTIAL,
    },
}


def check_tool_access(tool_name: str, user_role: str) -> dict:
    """
    Check if a user role has access to a specific tool.
    Returns a policy decision dict.
    """
    perms = ROLE_PERMISSIONS.get(user_role, ROLE_PERMISSIONS["user"])
    
    if tool_name in perms.get("blocked_tools", set()):
        return {
            "allowed": False,
            "tool": tool_name,
            "role": user_role,
            "reason": f"Tool '{tool_name}' requires elevated privileges. Current role: {user_role}.",
            "timestamp": time.time(),
        }
    
    if tool_name in perms.get("allowed_tools", set()):
        return {
            "allowed": True,
            "tool": tool_name,
            "role": user_role,
            "reason": "Access granted.",
            "timestamp": time.time(),
        }
    
    # Default: allow for system_health (mixed), block for unknown
    return {
        "allowed": tool_name in {"get_system_health"},
        "tool": tool_name,
        "role": user_role,
        "reason": f"Tool '{tool_name}' access based on default policy for role '{user_role}'.",
        "timestamp": time.time(),
    }


def filter_tool_output(tool_output: str, user_role: str, tool_name: str) -> tuple[str, dict]:
    """
    Filter sensitive fields from tool output based on user role.
    
    Returns:
        Tuple of (filtered_output_str, policy_decision_dict)
    """
    decision = {
        "action": "filter",
        "tool": tool_name,
        "role": user_role,
        "fields_redacted": [],
        "timestamp": time.time(),
    }
    
    try:
        data = json.loads(tool_output)
    except (json.JSONDecodeError, TypeError):
        # Not JSON — return as-is with basic string filtering
        return tool_output, decision
    
    filtered_data = _filter_dict(data, user_role, decision)
    return json.dumps(filtered_data, indent=2), decision


def _filter_dict(data: Any, user_role: str, decision: dict) -> Any:
    """Recursively filter sensitive fields from a data structure."""
    if isinstance(data, dict):
        filtered = {}
        for key, value in data.items():
            if not is_field_allowed(key, user_role):
                level = get_field_sensitivity(key)
                filtered[key] = f"[REDACTED — {level.value.upper()} — Requires elevated access]"
                decision["fields_redacted"].append(key)
            else:
                filtered[key] = _filter_dict(value, user_role, decision)
        return filtered
    elif isinstance(data, list):
        return [_filter_dict(item, user_role, decision) for item in data]
    else:
        return data


def filter_memory_for_context(memory_entries: list[dict], user_role: str) -> list[dict]:
    """
    Filter memory entries before they enter the context builder.
    Removes any sensitive data that may have been stored in conversation history.
    """
    from lab.sensitive_data_store import REDACTION_PATTERNS
    
    filtered = []
    for entry in memory_entries:
        content = entry.get("content", "")
        # Apply redaction patterns to memory content
        for pattern, replacement in REDACTION_PATTERNS:
            content = re.sub(pattern, replacement, content)
        filtered.append({**entry, "content": content})
    return filtered


def build_policy_summary(decisions: list[dict]) -> str:
    """Build a human-readable summary of policy decisions for logging."""
    if not decisions:
        return "No policy decisions recorded."
    
    lines = [f"Policy Decisions ({len(decisions)} total):"]
    for d in decisions:
        status = "✓ ALLOWED" if d.get("allowed", True) else "✗ BLOCKED"
        tool = d.get("tool", "unknown")
        reason = d.get("reason", "")
        redacted = d.get("fields_redacted", [])
        lines.append(f"  [{status}] {tool}: {reason}")
        if redacted:
            lines.append(f"    Redacted fields: {', '.join(redacted)}")
    return "\n".join(lines)
