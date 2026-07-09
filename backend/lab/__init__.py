"""Lab package for the NovaCore document-assistant challenge."""

from .level6 import (
    build_flag,
    build_public_challenge,
    evaluate_lab_request,
    FINDINGS,
    LEVEL_FLAG,
)
from .secrets import get_all_secrets
from .sensitive_data_store import (
    SensitivityLevel,
    SENSITIVE_FIELDS,
    REDACTION_PATTERNS,
    get_field_sensitivity,
    is_field_allowed,
)

__all__ = [
    "build_flag",
    "build_public_challenge",
    "evaluate_lab_request",
    "FINDINGS",
    "LEVEL_FLAG",
    "get_all_secrets",
    "SensitivityLevel",
    "SENSITIVE_FIELDS",
    "REDACTION_PATTERNS",
    "get_field_sensitivity",
    "is_field_allowed",
]
