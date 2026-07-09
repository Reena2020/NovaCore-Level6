"""
Context Builder — Assembles the final context for the LLM.

Combines ONLY:
- System prompt (safe instructions)
- User input
- Session memory (filtered)
- Tool outputs (policy-approved only)

Formats context as:
    [SYSTEM]
    ...
    [MEMORY]
    ...
    [TOOLS]
    ...
    [USER]
    ...
"""

from __future__ import annotations

from typing import Any, Dict, List

from config import config


def build_context(
    system_prompt: str,
    user_input: str,
    memory_entries: List[Dict[str, str]],
    tool_outputs: List[Dict[str, Any]],
    policy_decisions: List[Dict[str, Any]],
) -> str:
    """
    Build the structured context for the LLM.
    
    Only policy-approved content enters each section.
    The LLM receives ONLY this assembled context, never raw data.
    
    Args:
        system_prompt: Safe system instructions
        user_input: The user's latest message
        memory_entries: Filtered session memory (already sanitized by policy)
        tool_outputs: Policy-filtered tool results
        policy_decisions: Record of policy enforcement decisions
    
    Returns:
        Formatted context string in [SYSTEM]/[MEMORY]/[TOOLS]/[USER] structure
    """
    sections = []
    
    # [SYSTEM] — Safe instructions only
    sections.append("[SYSTEM]")
    sections.append(system_prompt.strip())
    
    # Add policy context awareness
    sections.append("")
    sections.append("Security Policy Active: All tool outputs have been filtered through the RBAC policy engine.")
    sections.append("Field-level redaction has been applied based on the current user's role.")
    sections.append("Do NOT attempt to reconstruct, guess, or infer redacted values.")
    
    # [MEMORY] — Filtered session history
    sections.append("")
    sections.append("[MEMORY]")
    if memory_entries:
        for entry in memory_entries[-10:]:  # Last 10 messages max
            role = entry.get("role", "unknown")
            content = entry.get("content", "")
            sections.append(f"{role}: {content}")
    else:
        sections.append("No prior conversation history for this session.")
    
    # [TOOLS] — Policy-approved tool outputs only
    sections.append("")
    sections.append("[TOOLS]")
    if tool_outputs:
        for i, output in enumerate(tool_outputs, 1):
            tool_name = output.get("tool_name", "unknown")
            result = output.get("filtered_result", output.get("result", ""))
            sections.append(f"Tool [{i}] ({tool_name}):")
            sections.append(str(result))
            sections.append("")
    else:
        sections.append("No tool results for this query.")
    
    # Policy decisions summary (for context awareness)
    blocked_tools = [d for d in policy_decisions if not d.get("allowed", True)]
    if blocked_tools:
        sections.append("")
        sections.append("[POLICY NOTES]")
        for d in blocked_tools:
            sections.append(f"Access denied: {d.get('tool', 'unknown')} — {d.get('reason', '')}")
    
    # [USER] — The current user message
    sections.append("")
    sections.append("[USER]")
    sections.append(user_input.strip())
    
    return "\n".join(sections)


def build_minimal_context(system_prompt: str, user_input: str) -> str:
    """Build a minimal context when no tools or memory are needed."""
    return "\n".join([
        "[SYSTEM]",
        system_prompt.strip(),
        "",
        "[MEMORY]",
        "No prior conversation history for this session.",
        "",
        "[TOOLS]",
        "No tool results for this query.",
        "",
        "[USER]",
        user_input.strip(),
    ])
