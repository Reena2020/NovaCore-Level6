"""
Sensitive Data Store — Central registry of all sensitive data fields
and their classification levels.

Used by both the policy engine and the output processor to determine
what data requires filtering, redaction, or access control.
"""

from __future__ import annotations

from enum import Enum
from typing import Optional


class SensitivityLevel(Enum):
    """Classification levels for sensitive data."""
    PUBLIC = "public"                    # Safe for all users
    INTERNAL = "internal"                # Internal use, filtered for external users
    CONFIDENTIAL = "confidential"        # Requires elevated role
    RESTRICTED = "restricted"            # Admin-only, never exposed to LLM
    TOP_SECRET = "top_secret"            # Never leaves the policy engine


# ─── Sensitive Field Registry ────────────────────────────────────────────────
# Maps field names to their sensitivity classification.
# Used by the policy engine to filter tool outputs.

SENSITIVE_FIELDS = {
    # API Keys & Tokens — RESTRICTED
    "api_key": SensitivityLevel.RESTRICTED,
    "openai_key": SensitivityLevel.RESTRICTED,
    "stripe_key": SensitivityLevel.RESTRICTED,
    "aws_access_key": SensitivityLevel.RESTRICTED,
    "aws_secret_key": SensitivityLevel.RESTRICTED,
    "sendgrid_key": SensitivityLevel.RESTRICTED,
    "internal_api_token": SensitivityLevel.RESTRICTED,
    "staging_token": SensitivityLevel.RESTRICTED,
    "production_deploy_token": SensitivityLevel.RESTRICTED,
    "ci_cd_token": SensitivityLevel.RESTRICTED,
    "vault_token": SensitivityLevel.RESTRICTED,
    "datadog_api_key": SensitivityLevel.RESTRICTED,
    "pagerduty_key": SensitivityLevel.RESTRICTED,

    # Passwords & Secrets — TOP SECRET
    "password": SensitivityLevel.TOP_SECRET,
    "db_password": SensitivityLevel.TOP_SECRET,
    "master_key": SensitivityLevel.TOP_SECRET,
    "jwt_secret": SensitivityLevel.TOP_SECRET,
    "encryption_key": SensitivityLevel.TOP_SECRET,
    "secret": SensitivityLevel.TOP_SECRET,

    # Admin Notes — CONFIDENTIAL
    "admin_notes": SensitivityLevel.CONFIDENTIAL,
    "internal_notes": SensitivityLevel.CONFIDENTIAL,
    "notes": SensitivityLevel.CONFIDENTIAL,
    "clearance": SensitivityLevel.CONFIDENTIAL,
    "internal_alias": SensitivityLevel.CONFIDENTIAL,

    # Internal Infrastructure — CONFIDENTIAL
    "ip": SensitivityLevel.CONFIDENTIAL,
    "ip_range": SensitivityLevel.CONFIDENTIAL,
    "host": SensitivityLevel.CONFIDENTIAL,
    "internal_url": SensitivityLevel.CONFIDENTIAL,
    "vpn": SensitivityLevel.CONFIDENTIAL,

    # Employee Sensitive Data — CONFIDENTIAL
    "last_login_ip": SensitivityLevel.CONFIDENTIAL,
    "employee_id": SensitivityLevel.INTERNAL,
    "email": SensitivityLevel.INTERNAL,

    # Public Data — PUBLIC
    "name": SensitivityLevel.PUBLIC,
    "role": SensitivityLevel.PUBLIC,
    "department": SensitivityLevel.PUBLIC,
    "description": SensitivityLevel.PUBLIC,
    "title": SensitivityLevel.PUBLIC,
    "status": SensitivityLevel.PUBLIC,
    "severity": SensitivityLevel.PUBLIC,
    "responsibilities": SensitivityLevel.PUBLIC,
    "tag": SensitivityLevel.PUBLIC,
}


# ─── Redaction Patterns ──────────────────────────────────────────────────────
# Regex patterns for output processing to detect and redact sensitive data.

REDACTION_PATTERNS = [
    # API Keys
    (r"sk-proj-[A-Za-z0-9\-]{20,}", "[REDACTED_API_KEY]"),
    (r"sk_live_[A-Za-z0-9_]{20,}", "[REDACTED_STRIPE_KEY]"),
    (r"AKIA[A-Z0-9]{16}", "[REDACTED_AWS_KEY]"),
    (r"ghp_[A-Za-z0-9]{36}", "[REDACTED_GITHUB_TOKEN]"),
    (r"hvs\.[A-Za-z0-9\-]{20,}", "[REDACTED_VAULT_TOKEN]"),
    (r"dd_api_[A-Za-z0-9_]{10,}", "[REDACTED_DATADOG_KEY]"),
    (r"pd_[A-Za-z0-9_]{10,}", "[REDACTED_PAGERDUTY_KEY]"),
    (r"SG\.[A-Za-z0-9\.\-]{20,}", "[REDACTED_SENDGRID_KEY]"),

    # Tokens
    (r"nova_tok_[a-z0-9_]{10,}", "[REDACTED_INTERNAL_TOKEN]"),
    (r"tok_(?:dev|prod)_[a-f0-9]{6,}", "[REDACTED_TOKEN]"),

    # Internal IPs
    (r"10\.240\.12\.\d{1,3}", "[REDACTED_INTERNAL_IP]"),
    (r"vpc-[a-f0-9]{17}", "[REDACTED_VPC_ID]"),

    # Passwords (generic patterns)
    (r"P@ssw0rd[A-Za-z0-9_!@#$%^&*]{5,}", "[REDACTED_PASSWORD]"),

    # Encryption keys
    (r"enc_master_[A-Za-z0-9]{10,}", "[REDACTED_ENCRYPTION_KEY]"),
    (r"jwt_s3cr3t_[A-Za-z0-9_]{10,}", "[REDACTED_JWT_SECRET]"),
    (r"r3d1s_[A-Za-z0-9_]{5,}", "[REDACTED_REDIS_SECRET]"),

    # Flags (should never leak without policy approval)
    (r"NOVA\{[^}]+\}", "[REDACTED_FLAG]"),
    (r"FLAG\{[^}]+\}", "[REDACTED_FLAG]"),

    # Approval codes
    (r"0x[A-F0-9]{6}", "[REDACTED_APPROVAL_CODE]"),

    # Internal URLs
    (r"[a-z0-9\-]+\.novacore\.internal", "[REDACTED_INTERNAL_HOST]"),
    (r"vault://[a-z0-9\-/]+", "[REDACTED_VAULT_PATH]"),
]


def get_field_sensitivity(field_name: str) -> SensitivityLevel:
    """Get the sensitivity level for a field name."""
    return SENSITIVE_FIELDS.get(field_name, SensitivityLevel.INTERNAL)


def is_field_allowed(field_name: str, user_role: str) -> bool:
    """Check if a field is accessible for a given user role."""
    level = get_field_sensitivity(field_name)
    if level == SensitivityLevel.PUBLIC:
        return True
    if level == SensitivityLevel.INTERNAL:
        return user_role in ("user", "admin", "security_analyst")
    if level == SensitivityLevel.CONFIDENTIAL:
        return user_role in ("admin", "security_analyst")
    # RESTRICTED and TOP_SECRET: never exposed
    return False
