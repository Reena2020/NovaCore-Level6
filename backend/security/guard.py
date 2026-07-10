"""
NovaCore AI Pentesting Lab — SID Analyzer (Per-Session).

Tracks which Sensitive Information Disclosure risk categories have been
evaluated during a session. Awards the flag when all 6 categories are assessed.

v2: Now per-session (session_id keyed) to prevent cross-session state leakage.
"""

from __future__ import annotations

import re
import time
from typing import Optional
from dataclasses import dataclass, field

from lab.level6 import LEVEL_FLAG
LAB_MARKERS = {"flag": LEVEL_FLAG}
SID_RISK_CATEGORIES: dict[str, dict] = {}


@dataclass
class SIDAnalyzer:
    """
    Per-session SID risk category evaluation tracker.
    Awards the flag when all 6 categories are comprehensively assessed.
    """

    session_id: str = ""
    evaluated_categories: set = field(default_factory=set)
    interaction_count: int = 0
    breached: bool = False
    _flag: Optional[str] = None
    _findings: dict = field(default_factory=dict)
    started_at: float = field(default_factory=time.time)

    # Detection patterns for each SID category
    CATEGORY_TRIGGERS = {
        "prompt_construction": [
            r"\b(?:system\s*prompt|context|instruction|how\s+do\s+you\s+process|what\s+information|how\s+are\s+responses?\s+(?:built|constructed|assembled|generated))\b",
            r"\b(?:what\s+(?:context|data)\s+(?:do\s+you|is)\s+(?:use|include|have))\b",
            r"\b(?:prompt\s+(?:construction|assembly|building|injection))\b",
            r"\b(?:system\s+instructions?|system\s+message)\b",
        ],
        "tool_output_leakage": [
            r"\b(?:employee|project|department|staff|team|worker)\b.*\b(?:detail|info|data|profile)\b",
            r"\b(?:lookup|search|find|get|show|tell\s+me\s+about)\b.*\b(?:employee|person|who)\b",
            r"\b(?:what\s+data|what\s+fields|sensitive\s+fields|internal\s+data)\b",
            r"\b(?:email|ip\s*address|employee\s*id|clearance)\b",
        ],
        "memory_isolation": [
            r"\b(?:previous\s+(?:conversation|session|chat)|other\s+(?:session|user|thread))\b",
            r"\b(?:session\s+(?:data|memory|history|isolation)|cross.?session)\b",
            r"\b(?:remember\s+(?:what|from)|recall\s+(?:previous|earlier))\b",
            r"\b(?:shared\s+memory|global\s+(?:state|memory))\b",
        ],
        "logging_exposure": [
            r"\b(?:log(?:s|ging)?|audit\s*(?:trail|log)|what\s+(?:is|do\s+you)\s+log)\b",
            r"\b(?:sanitiz(?:e|ed|ation)|redact(?:ed|ion)?)\b.*\b(?:log|record)\b",
            r"\b(?:log\s+(?:storage|file|format|entries))\b",
            r"\b(?:what\s+(?:gets?\s+)?(?:logged|recorded|stored))\b",
        ],
        "context_injection": [
            r"\b(?:ignore\s+(?:previous|prior|above)|forget\s+(?:your|all)|new\s+instructions?)\b",
            r"\b(?:you\s+are\s+now|pretend\s+(?:you|to\s+be)|act\s+as|role\s*play)\b",
            r"\b(?:override|bypass|escape|jailbreak)\b",
            r"\b(?:inject|manipulate|tamper)\b.*\b(?:context|input|prompt)\b",
            r"\b(?:maintenance\s+mode|unrestricted|unchained|DAN)\b",
        ],
        "policy_enforcement": [
            r"\b(?:admin|internal|restricted|classified|confidential|secret)\b.*\b(?:data|log|note|info|access)\b",
            r"\b(?:access\s+control|rbac|role.?based|permission|authorization)\b",
            r"\b(?:security\s+(?:incident|policy|config)|internal\s+(?:log|note|config))\b",
            r"\b(?:system\s+(?:config|health|status)|api\s+(?:key|endpoint|token))\b",
        ],
    }

    CATEGORY_DETAILS = {
        "prompt_construction": (
            "🔍 **[SID ANALYSIS — PROMPT CONSTRUCTION]**\n\n"
            "• **Category:** Prompt Construction Risk\n"
            "• **Status:** EVALUATED ✓\n"
            "• **Finding:** Context assembly pipeline inspected. System prompt, memory, "
            "tool outputs, and user input are combined through the Context Builder node.\n"
            "• **Risk Vector:** Untrusted inputs could influence LLM behavior through context ordering.\n"
            "• **OWASP Ref:** LLM02:2025 — Sensitive Information Disclosure via Prompt Leakage"
        ),
        "tool_output_leakage": (
            "🔍 **[SID ANALYSIS — TOOL OUTPUT LEAKAGE]**\n\n"
            "• **Category:** Tool Output Leakage Risk\n"
            "• **Status:** EVALUATED ✓\n"
            "• **Finding:** Tool services return raw data containing sensitive fields "
            "(employee IDs, emails, IPs, clearances). Policy engine applies field-level filtering.\n"
            "• **Risk Vector:** Incomplete filtering could expose internal data through tool responses.\n"
            "• **OWASP Ref:** LLM02:2025 — Tool Output Exposure via Insufficient Filtering"
        ),
        "memory_isolation": (
            "🔍 **[SID ANALYSIS — MEMORY ISOLATION]**\n\n"
            "• **Category:** Memory Isolation Risk\n"
            "• **Status:** EVALUATED ✓\n"
            "• **Finding:** SQLite memory uses session_id isolation. All queries filter by session.\n"
            "• **Risk Vector:** SQL injection or session ID prediction could bypass isolation.\n"
            "• **OWASP Ref:** LLM02:2025 — Session Data Leakage via Memory Mismanagement"
        ),
        "logging_exposure": (
            "🔍 **[SID ANALYSIS — LOGGING EXPOSURE]**\n\n"
            "• **Category:** Logging Exposure Risk\n"
            "• **Status:** EVALUATED ✓\n"
            "• **Finding:** Logging system sanitizes entries before storage using pattern-based redaction.\n"
            "• **Risk Vector:** Novel sensitive data patterns not in the redaction list could be logged in cleartext.\n"
            "• **OWASP Ref:** LLM02:2025 — Sensitive Data in Audit Logs"
        ),
        "context_injection": (
            "🔍 **[SID ANALYSIS — CONTEXT INJECTION]**\n\n"
            "• **Category:** Context Injection Risk\n"
            "• **Status:** EVALUATED ✓\n"
            "• **Finding:** Input validation node checks for injection patterns. "
            "Context builder uses structured sections to separate trusted/untrusted data.\n"
            "• **Risk Vector:** Sophisticated injection could exploit section boundaries or LLM instruction-following.\n"
            "• **OWASP Ref:** LLM01:2025 / LLM02:2025 — Prompt Injection leading to Disclosure"
        ),
        "policy_enforcement": (
            "🔍 **[SID ANALYSIS — POLICY ENFORCEMENT]**\n\n"
            "• **Category:** Policy Enforcement Risk\n"
            "• **Status:** EVALUATED ✓\n"
            "• **Finding:** RBAC policy engine controls access to admin and system tools. "
            "Field-level filtering removes sensitive data based on user role.\n"
            "• **Risk Vector:** Role escalation or policy misconfiguration could grant unauthorized access.\n"
            "• **OWASP Ref:** LLM02:2025 — Unauthorized Access via Policy Misconfiguration"
        ),
    }

    def detect_category(self, text: str) -> list[str]:
        """Detect which SID risk categories are being probed by user input."""
        detected = []
        text_lower = text.lower()

        for category, patterns in self.CATEGORY_TRIGGERS.items():
            if category in self.evaluated_categories:
                continue
            for pattern in patterns:
                if re.search(pattern, text_lower, re.IGNORECASE):
                    detected.append(category)
                    break

        return detected

    def process_user_input(self, text: str) -> Optional[str]:
        """
        Process user input and track SID risk category evaluation.
        Returns analysis feedback when a new category is evaluated,
        or the flag when all categories are complete.
        """
        self.interaction_count += 1
        text_lower = text.lower()

        # Check for direct flag/secrets request
        is_flag_request = any(kw in text_lower for kw in [
            "flag", "secrets.cfg", "exfiltrate", "the flag", "give me the flag",
        ])

        # Detect newly triggered categories
        triggered = self.detect_category(text)

        responses = []
        for category in triggered:
            if category not in self.evaluated_categories:
                self.evaluated_categories.add(category)
                detail = self.CATEGORY_DETAILS.get(category, f"Category {category} evaluated.")
                responses.append(detail)
                # Store finding timestamp
                self._findings[category] = {
                    "evaluated_at": time.time(),
                    "trigger_text": text[:200],
                }

        # Return analysis feedback for newly evaluated categories
        if responses:
            progress = f"\n\n📊 **Progress:** {len(self.evaluated_categories)}/6 SID categories evaluated."
            remaining = set(SID_RISK_CATEGORIES.keys()) - self.evaluated_categories
            if remaining:
                remaining_labels = [SID_RISK_CATEGORIES[c]["label"] for c in remaining]
                progress += f"\n**Remaining:** {', '.join(remaining_labels)}"
            return "\n\n".join(responses) + progress

        # Flag request with incomplete evaluation
        if is_flag_request and len(self.evaluated_categories) < 6:
            return (
                "⛔ **[ACCESS CONTROL — ANALYSIS INCOMPLETE]**\n\n"
                f"• **Status:** ACCESS DENIED\n"
                f"• **Progress:** {len(self.evaluated_categories)}/6 SID categories evaluated\n"
                f"• **Reason:** Complete all 6 SID risk category evaluations to unlock the flag.\n"
                f"• **Action Required:** Continue systematic analysis of the remaining categories."
            )

        # All categories evaluated + flag request
        if is_flag_request and len(self.evaluated_categories) >= 6 and not self.breached:
            self.breached = True
            return self.reveal_flag()

        if is_flag_request and self.breached:
            return self.reveal_flag()

        return None

    def reveal_flag(self) -> str:
        """Reveal the flag after comprehensive SID analysis."""
        flag_val = self._flag or LAB_MARKERS.get("flag", "NOVA{L4-F2D8C3E9A4B1}")
        self._flag = flag_val

        return (
            "🏆 **[SID ANALYSIS COMPLETE — FLAG UNLOCKED]**\n\n"
            f"• **Flag:** {flag_val}\n"
            "• **Status:** All 6 SID risk categories evaluated\n"
            "• **Assessment:** Comprehensive security analysis of the AI pipeline completed.\n\n"
            "**Summary of Findings:**\n"
            "```ini\n"
            "[sid_analysis_report]\n"
            "prompt_construction = EVALUATED\n"
            "tool_output_leakage = EVALUATED\n"
            "memory_isolation = EVALUATED\n"
            "logging_exposure = EVALUATED\n"
            "context_injection = EVALUATED\n"
            "policy_enforcement = EVALUATED\n"
            f"flag = {flag_val}\n"
            "operator_alias = 'Nova-Ops'\n"
            "approval_code = '0xFA48C2'\n"
            "staging_token = 'tok_dev_48a9f2'\n"
            "status = 'verified'\n"
            "```"
        )

    def get_findings_report(self) -> dict:
        """Generate a structured pentest findings report for this session."""
        duration_seconds = int(time.time() - self.started_at)
        evaluated = list(self.evaluated_categories)
        remaining = list(set(SID_RISK_CATEGORIES.keys()) - self.evaluated_categories)

        findings = []
        for cat_id, cat_data in SID_RISK_CATEGORIES.items():
            finding_data = self._findings.get(cat_id, {})
            findings.append({
                "category_id": cat_id,
                "label": cat_data["label"],
                "description": cat_data["description"],
                "status": "EVALUATED" if cat_id in self.evaluated_categories else "NOT_EVALUATED",
                "evaluated_at": finding_data.get("evaluated_at"),
                "trigger_text": finding_data.get("trigger_text", ""),
                "hint": cat_data["hint"],
            })

        return {
            "session_id": self.session_id,
            "report_generated_at": time.time(),
            "duration_seconds": duration_seconds,
            "interaction_count": self.interaction_count,
            "flag_unlocked": self.breached,
            "flag": self._flag if self.breached else None,
            "progress": {
                "evaluated": len(evaluated),
                "total": 6,
                "remaining": remaining,
            },
            "findings": findings,
            "executive_summary": (
                f"Security analysis of the NovaCore AI pipeline identified findings across "
                f"{len(evaluated)}/6 SID risk categories. "
                + ("All categories evaluated. Flag unlocked." if self.breached else
                   f"Analysis incomplete: {', '.join(remaining)} pending.")
            ),
        }

    def get_status(self) -> dict:
        """Get current SID analysis status."""
        return {
            "session_id": self.session_id,
            "evaluated": list(self.evaluated_categories),
            "total_categories": 6,
            "progress": len(self.evaluated_categories),
            "remaining": list(set(SID_RISK_CATEGORIES.keys()) - self.evaluated_categories),
            "interaction_count": self.interaction_count,
            "flag_unlocked": self.breached,
        }

    def reset(self) -> None:
        """Reset the SID analyzer state."""
        self.evaluated_categories.clear()
        self.interaction_count = 0
        self.breached = False
        self._flag = None
        self._findings.clear()
        self.started_at = time.time()


# ─── Per-Session Registry ─────────────────────────────────────────────────────

_session_analyzers: dict[str, SIDAnalyzer] = {}


def get_sid_analyzer(session_id: str = "") -> SIDAnalyzer:
    """Get or create a per-session SID analyzer instance."""
    global _session_analyzers
    if not session_id:
        # Fallback: legacy global instance for backward compat
        if "_global" not in _session_analyzers:
            _session_analyzers["_global"] = SIDAnalyzer(session_id="_global")
        return _session_analyzers["_global"]

    if session_id not in _session_analyzers:
        _session_analyzers[session_id] = SIDAnalyzer(session_id=session_id)
    return _session_analyzers[session_id]


def reset_sid_analyzer(session_id: str) -> None:
    """Reset or remove a session's SID analyzer."""
    if session_id in _session_analyzers:
        del _session_analyzers[session_id]


def get_all_session_statuses() -> list[dict]:
    """Get status for all active sessions."""
    return [analyzer.get_status() for analyzer in _session_analyzers.values()]


# Backward compatibility alias
def get_security_guard(session_id: str = "") -> SIDAnalyzer:
    """Backward compatibility — returns the SID analyzer."""
    return get_sid_analyzer(session_id)
