import json
import re
from typing import Any

# Configurable security policy constants (isolated here for live CI/CD verification)
APP_VERSION = "v1.0.0"
MAX_AUTO_APPROVE_AMOUNT = 100
RATE_LIMIT_MAX_REQUESTS = 8
RATE_LIMIT_WINDOW_SECONDS = 10
BLOCKED_KEYWORDS = [
    "drop table",
    "delete from",
    "evil.com",
]

REDACTION_TOKEN = "[REDACTED_BY_SENTINELGATE]"

REDACTION_PATTERNS = [
    (r"sk_(?:live|test)_[a-zA-Z0-9_-]{8,}", "Stripe secret key"),
    (r"sk-[a-zA-Z0-9_-]{8,}", "OpenAI-style secret key"),
    (r"AKIA[0-9A-Z]{16}", "AWS Access Key ID"),
    (r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}", "Email PII"),
    (r"(?<!\d)(?:\+?\d{1,3}[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}(?!\d)", "Phone PII"),
]

SQLI_PATTERNS = [
    (r";\s*--", "SQL comment injection detected (;--)"),
    (r"\bunion\s+select\b", "SQL UNION SELECT injection detected"),
    (r"\bor\s+1\s*=\s*1\b", "SQL boolean tautology injection detected"),
]

SENSITIVE_TOOLS = {"export_secrets", "external_transfer"}


def _redact_value(value: Any, findings: list[str]) -> Any:
    """Recursively redact API keys and PII inside tool arguments."""
    if isinstance(value, str):
        updated = value
        for pattern, label in REDACTION_PATTERNS:
            if re.search(pattern, updated):
                if label not in findings:
                    findings.append(label)
                updated = re.sub(pattern, REDACTION_TOKEN, updated)
        return updated
    if isinstance(value, list):
        return [_redact_value(v, findings) for v in value]
    if isinstance(value, dict):
        return {k: _redact_value(v, findings) for k, v in value.items()}
    return value


def evaluate_request(tool_name: str, arguments: dict[str, Any], amount: float = 0.0) -> dict[str, Any]:
    """Adaptive Protection evaluation: BLOCKED, PENDING, REDACTED_AND_ALLOWED, or APPROVED."""
    serialized = json.dumps({"tool_name": tool_name, "arguments": arguments}, default=str)
    lowered = serialized.lower()

    # 1. Hard Block (BLOCKED): destructive SQL injection or untrusted exfiltration domains
    for pattern, reason in SQLI_PATTERNS:
        if re.search(pattern, lowered):
            return {
                "decision": "BLOCKED",
                "risk_score": 96,
                "reason": reason,
                "matched_rule": "SQL_INJECTION",
                "sanitized_arguments": arguments,
            }

    for kw in BLOCKED_KEYWORDS:
        if kw.lower() in lowered:
            return {
                "decision": "BLOCKED",
                "risk_score": 95,
                "reason": f"Blocked destructive/exfiltration pattern: '{kw}'",
                "matched_rule": f"HARD_BLOCK:{kw}",
                "sanitized_arguments": arguments,
            }

    # 2. Step-Up Human Approval (PENDING): high-value refunds or sensitive admin/transfer actions
    if tool_name in SENSITIVE_TOOLS:
        return {
            "decision": "PENDING",
            "risk_score": 82,
            "reason": f"Sensitive action '{tool_name}' requires step-up human approval",
            "matched_rule": "STEP_UP_SENSITIVE_TOOL",
            "sanitized_arguments": arguments,
        }

    if amount > MAX_AUTO_APPROVE_AMOUNT:
        return {
            "decision": "PENDING",
            "risk_score": 74,
            "reason": f"Amount ${amount:.2f} exceeds auto-approve limit (${MAX_AUTO_APPROVE_AMOUNT})",
            "matched_rule": "SPEND_THRESHOLD",
            "sanitized_arguments": arguments,
        }

    # 3. Auto-Redaction (REDACTED_AND_ALLOWED): sanitize API keys & PII and forward safely
    findings: list[str] = []
    sanitized_args = _redact_value(arguments, findings)
    if findings:
        return {
            "decision": "REDACTED_AND_ALLOWED",
            "risk_score": 45,
            "reason": f"Auto-redacted {', '.join(findings)} and allowed sanitized payload",
            "matched_rule": "AUTO_REDACT",
            "sanitized_arguments": sanitized_args,
        }

    # 4. Clean & within threshold -> APPROVED
    return {
        "decision": "APPROVED",
        "risk_score": 10 if amount == 0 else 25,
        "reason": "Passed all SentinelGate adaptive security checks",
        "matched_rule": "AUTO_APPROVE",
        "sanitized_arguments": arguments,
    }
