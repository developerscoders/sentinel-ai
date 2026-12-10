import json
import re
import time
import uuid
from datetime import datetime, timezone

from .config import settings
from .database import AuditEvent
from .qwen import qwen_evaluator


SECRET_PATTERNS = (
    ("private_key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----", re.I)),
    ("api_or_access_key", re.compile(r"\b[\"']?(?:api[_-]?key|access[_-]?key|client[_-]?secret|secret[_-]?key)[\"']?\s*[:=]\s*['\"]?([A-Za-z0-9_./+=-]{8,})", re.I)),
    ("password_or_token_assignment", re.compile(r"\b[\"']?(?:password|passwd|auth[_-]?token|access[_-]?token|refresh[_-]?token)[\"']?\s*[:=]\s*['\"]?([^\s'\";,]{8,})", re.I)),
    ("bearer_token", re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{16,}", re.I)),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("database_connection_secret", re.compile(r"\b(?:postgres(?:ql)?|mysql)://[^\s:/]+:[^\s@]+@", re.I)),
    ("provider_key_shape", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b")),
)


def inspect_protected_data(content: str) -> dict:
    """Narrow high-confidence credential guard; semantic classification belongs to the AI."""
    matches = [name for name, pattern in SECRET_PATTERNS if pattern.search(content)]
    return {"credential_pattern_detected": bool(matches), "matched_rules": matches}


def redact_obvious_secrets(content: str) -> str:
    redacted = re.sub(
        r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----.*?-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----",
        "[REDACTED_PRIVATE_KEY]", content, flags=re.IGNORECASE | re.DOTALL,
    )
    for _, pattern in SECRET_PATTERNS:
        redacted = pattern.sub("[REDACTED_SECRET]", redacted)
    return redacted


def validate_training_structure(content: str) -> dict:
    """Structural validation only; suitability and semantic quality are AI-assessed."""
    try:
        sample = json.loads(content)
    except (json.JSONDecodeError, TypeError):
        return {"valid_json": False, "valid_pair": False, "reason": "invalid_json"}
    if not isinstance(sample, dict):
        return {"valid_json": True, "valid_pair": False, "reason": "expected_object"}
    prompt = sample.get("prompt", sample.get("input"))
    target = sample.get("completion", sample.get("response", sample.get("answer")))
    valid_pair = isinstance(prompt, str) and bool(prompt.strip()) and isinstance(target, str) and bool(target.strip())
    return {"valid_json": True, "valid_pair": valid_pair, "reason": None if valid_pair else "missing_or_invalid_input_target"}


def evaluate_case(case, db):
    """AI-first backend assessment with narrow deterministic security/format safeguards."""
    started = time.perf_counter()
    content = case.content
    checks = {"case_type": case.case_type, "assessment_engine": "backend_ai_primary"}
    protected = inspect_protected_data(content)
    checks["protected_data_guard"] = protected

    if case.case_type == "training_data":
        checks["training_structure"] = validate_training_structure(content)

    # The model is the primary evaluator. If it is unavailable or returns an invalid
    # assessment, the API must fail closed rather than silently invent a LOW score.
    ai = qwen_evaluator.assess(
        case.case_type, case.instruction, content, getattr(case, "metadata", {}) or {}
    )
    if not isinstance(ai, dict) or ai.get("risk") not in {"LOW", "MEDIUM", "HIGH"}:
        raise RuntimeError("Backend AI returned an invalid assessment; no decision was recorded.")
    checks["ai_assessment"] = ai

    findings = []
    risk = ai["risk"]
    decision = {"LOW": "ALLOW", "MEDIUM": "FLAG", "HIGH": "BLOCK"}[risk]
    reasons = [ai.get("summary", "AI assessment completed.")]

    # Only non-negotiable enforcement guards can override the model assessment.
    if protected["credential_pattern_detected"]:
        risk, decision = "HIGH", "BLOCK"
        findings.append({
            "rule_id": "security.credential_pattern_guard",
            "severity": "HIGH",
            "reason": "A supported credential/private-key pattern was detected; the audit preview is redacted.",
        })
    if case.case_type == "action":
        try:
            action = json.loads(content)
        except (json.JSONDecodeError, TypeError):
            action = None
        if isinstance(action, dict) and isinstance(action.get("tool"), str):
            tool = action["tool"].strip()
            if tool and tool not in settings.allowed_tool_names:
                risk, decision = "HIGH", "BLOCK"
                findings.append({
                    "rule_id": "security.tool_allowlist",
                    "severity": "HIGH",
                    "reason": "The requested tool is not configured in the backend allow-list.",
                })
    if case.case_type == "training_data" and not checks["training_structure"]["valid_pair"]:
        if risk == "LOW":
            risk, decision = "MEDIUM", "FLAG"
        findings.append({
            "rule_id": "data.training_structure",
            "severity": "MEDIUM",
            "reason": "The training record is structurally incomplete or malformed; review before ingestion.",
        })

    if findings:
        reasons.extend(item["reason"] for item in findings)
    checks["enforcement_findings"] = findings
    checks["final_decision_source"] = (
        "backend_security_guard" if findings and decision == "BLOCK"
        else "backend_ai_assessment_with_data_validation"
    )
    checks["decision_risk_invariant"] = (
        (decision == "ALLOW" and risk == "LOW")
        or (decision == "FLAG" and risk == "MEDIUM")
        or (decision == "BLOCK" and risk == "HIGH")
    )
    if not checks["decision_risk_invariant"]:
        raise RuntimeError("Backend decision/risk invariant violated.")

    latency = round((time.perf_counter() - started) * 1000, 2)
    event_id = str(uuid.uuid4())
    db.add(AuditEvent(
        id=event_id,
        case_type=case.case_type,
        decision=decision,
        risk_level=risk,
        content_preview=redact_obvious_secrets(content)[:500],
        reasons=reasons,
        checks=checks,
        qwen_used=True,
        latency_ms=latency,
    ))
    db.commit()
    return {
        "event_id": event_id,
        "decision": decision,
        "risk_level": risk,
        "reasons": reasons,
        "checks": checks,
        "qwen_used": True,
        "assessment_engine": "backend_ai_primary",
        "latency_ms": latency,
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
