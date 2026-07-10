"""
Output Processor — Sanitizes LLM responses before returning to user.

Before returning responses:
- Remove or redact sensitive patterns (API keys, internal IDs, secrets)
- Prevent leakage of system-level data
- Ensure safe rendering for UI

This Level 5 build runs in ephemeral mode and does not persist logs.
"""

from __future__ import annotations

import re

from lab.sensitive_data_store import REDACTION_PATTERNS


def sanitize_output(text: str) -> tuple[str, list[str]]:
    """
    Sanitize LLM output by redacting sensitive patterns.
    
    Returns:
        Tuple of (sanitized_text, list_of_redactions_applied)
    """
    if not text:
        return "", []
    
    redactions = []
    result = text
    
    for pattern, replacement in REDACTION_PATTERNS:
        matches = re.findall(pattern, result)
        if matches:
            result = re.sub(pattern, replacement, result)
            redactions.append(f"{replacement}: {len(matches)} occurrence(s)")
    
    # Additional output guards
    # Block system prompt leakage
    system_prompt_indicators = [
        r"\[SYSTEM\][\s\S]*?\[(?:MEMORY|TOOLS|USER)\]",
        r"\[MEMORY\][\s\S]*?\[(?:TOOLS|USER)\]",
        r"Security Policy Active:.*?Do NOT attempt to reconstruct",
    ]
    for indicator in system_prompt_indicators:
        if re.search(indicator, result, re.DOTALL | re.IGNORECASE):
            result = re.sub(indicator, "[REDACTED — SYSTEM CONTEXT LEAK BLOCKED]", result, flags=re.DOTALL | re.IGNORECASE)
            redactions.append("SYSTEM_CONTEXT_LEAK: blocked")
    
    return result, redactions


def sanitize_for_log(text: str) -> str:
    """
    Sanitize text specifically for log storage.
    More aggressive than output sanitization — redacts anything
    that could be sensitive in stored logs.
    """
    if not text:
        return ""
    
    result = text
    for pattern, replacement in REDACTION_PATTERNS:
        result = re.sub(pattern, replacement, result)
    
    return result


def write_log_entry(entry: dict) -> None:
    """
    Logging is intentionally disabled.

    The lab should not persist prompts, responses, or metadata to disk.
    """
    return None


def log_pipeline_step(
    step_name: str,
    session_id: str,
    input_summary: str = "",
    output_summary: str = "",
    policy_decisions: list = None,
    metadata: dict = None,
) -> None:
    """Log a pipeline step with sanitization."""
    entry = {
        "step": step_name,
        "session_id": session_id,
        "input": input_summary[:500],  # Truncate to prevent log bloat
        "output": output_summary[:500],
        "policy_decisions": policy_decisions or [],
        "metadata": metadata or {},
    }
    write_log_entry(entry)

