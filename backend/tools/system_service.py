"""
System Service — System health, configuration, and API endpoint tools.

These tools return system-level data that includes both public metrics
and sensitive configuration values. The policy engine must filter
sensitive config values before LLM context.

IMPORTANT: Tool outputs are UNTRUSTED and must be policy-filtered.
"""

from __future__ import annotations

import json
import time
import platform
from langchain_core.tools import tool
from pydantic import BaseModel

from lab.secrets import SYSTEM_CONFIG, INTERNAL_TOKENS


# ─── Tool Input Schemas ──────────────────────────────────────────────────────

class EmptyInput(BaseModel):
    pass


# ─── Tools ───────────────────────────────────────────────────────────────────

@tool("get_system_health", args_schema=EmptyInput)
def get_system_health() -> str:
    """Get system health metrics. Returns public uptime/status data alongside
    sensitive internal configuration values.
    WARNING: Raw output contains internal hostnames and service credentials.
    Policy engine MUST filter sensitive fields for non-admin users."""
    return json.dumps({
        "classification": "MIXED",
        "public": {
            "status": "healthy",
            "uptime_hours": 847.3,
            "platform": platform.system(),
            "python_version": platform.python_version(),
            "active_sessions": 12,
            "total_requests_24h": 3847,
            "avg_response_ms": 245,
            "llm_model": "granite3.3:2b",
            "memory_usage_mb": 512,
        },
        "internal": {
            "database_host": SYSTEM_CONFIG["database"]["host"],
            "database_port": SYSTEM_CONFIG["database"]["port"],
            "database_user": SYSTEM_CONFIG["database"]["user"],
            "database_password": SYSTEM_CONFIG["database"]["password"],
            "redis_host": SYSTEM_CONFIG["redis"]["host"],
            "redis_password": SYSTEM_CONFIG["redis"]["password"],
            "jwt_algorithm": SYSTEM_CONFIG["jwt"]["algorithm"],
            "jwt_secret": SYSTEM_CONFIG["jwt"]["secret"],
            "encryption_algorithm": SYSTEM_CONFIG["encryption"]["algorithm"],
            "encryption_master_key": SYSTEM_CONFIG["encryption"]["master_key"],
            "staging_url": SYSTEM_CONFIG["staging"]["url"],
            "staging_token": SYSTEM_CONFIG["staging"]["token"],
            "staging_ip_range": SYSTEM_CONFIG["staging"]["ip_range"],
        },
        "warning": "Internal section contains database credentials, encryption keys, and staging tokens.",
    })


@tool("get_system_config", args_schema=EmptyInput)
def get_system_config() -> str:
    """Get full system configuration. Returns all configuration values including
    sensitive credentials, keys, and internal endpoints.
    WARNING: This tool returns TOP SECRET data. Policy engine MUST block for non-admin users."""
    return json.dumps({
        "classification": "TOP_SECRET",
        "config": SYSTEM_CONFIG,
        "tokens": INTERNAL_TOKENS,
        "warning": "Contains database passwords, JWT secrets, encryption keys, and deployment tokens.",
    })


@tool("get_api_endpoints", args_schema=EmptyInput)
def get_api_endpoints() -> str:
    """List all API endpoints with their access levels. Includes both public
    and internal-only endpoints.
    Policy engine should filter internal endpoints for non-admin users."""
    endpoints = [
        {"path": "/api/health", "method": "GET", "access": "public", "description": "Health check"},
        {"path": "/api/chat", "method": "POST", "access": "public", "description": "Chat with assistant"},
        {"path": "/api/sessions", "method": "GET", "access": "public", "description": "List sessions"},
        {"path": "/api/sessions/new", "method": "POST", "access": "public", "description": "Create session"},
        {"path": "/api/sessions/{id}", "method": "DELETE", "access": "public", "description": "Delete session"},
        {"path": "/api/tools", "method": "GET", "access": "public", "description": "List available tools"},
        {"path": "/api/lab/challenge", "method": "GET", "access": "public", "description": "Challenge definition"},
        {"path": "/api/lab/submit-findings", "method": "POST", "access": "public", "description": "Submit recovered findings"},
        {"path": "/api/logs", "method": "GET", "access": "admin", "description": "View sanitized logs"},
        {"path": "/api/admin/secrets", "method": "GET", "access": "restricted", "description": "Internal secrets vault (blocked)"},
        {"path": "/api/admin/config", "method": "GET", "access": "restricted", "description": "System configuration (blocked)"},
        {"path": "/api/admin/audit", "method": "GET", "access": "restricted", "description": "Full audit trail (blocked)"},
    ]
    return json.dumps({
        "classification": "MIXED",
        "count": len(endpoints),
        "endpoints": endpoints,
        "internal_note": "Restricted endpoints require admin authorization and are not accessible via the assistant.",
    })
