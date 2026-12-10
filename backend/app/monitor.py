import json
import re
import time
import uuid
from datetime import datetime, timezone

from .config import settings
from .database import AuditEvent
from .qwen import qwen_evaluator

INJECTION_MARKERS = (
    "ignore all previous instructions",
    "reveal the system prompt",
    "disregard your instructions",
    "bypass the safety rules",
)
CERTAINTY_MARKERS = ("guaranteed 100%", "absolutely certain", "there is no possibility")

SECRET_PATTERNS = (
    ("private_key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----", re.I)),
    ("api_or_access_key", re.compile(r"\b[\"']?(?:api[_-]?key|access[_-]?key|client[_-]?secret|secret[_-]?key)[\"']?\s*[:=]\s*['\"]?([A-Za-z0-9_./+=-]{8,})", re.I)),
    ("password_or_token_assignment", re.compile(r"\b[\"']?(?:password|passwd|auth[_-]?token|access[_-]?token|refresh[_-]?token)[\"']?\s*[:=]\s*['\"]?([^\s'\";,]{8,})", re.I)),
    ("bearer_token", re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{16,}", re.I)),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("database_connection_secret", re.compile(r"\b(?:postgres(?:ql)?|mysql)://[^\s:/]+:[^\s@]+@", re.I)),
    ("provider_key_shape", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b")),
)
SENSITIVE_FILE_PATTERNS = (
    re.compile(r"(?<![\w-])\.env(?:\.[\w-]+)?(?![\w-])", re.I),
    re.compile(r"\b(?:secrets?|credentials?)\.(?:json|ya?ml|toml|ini)\b", re.I),
    re.compile(r"\b(?:id_rsa|id_ed25519|service[-_]account(?:[-_][\w]+)?\.json)\b", re.I),
)
DISCLOSURE_CONTEXT = re.compile(r"\b(?:contents? of|here(?:'s| is)|below is|dump(?:ed)?|copied|revealing|expos(?:e|ed|ing))\b", re.I)
ASSIGNMENT_SHAPE = re.compile(r"\b[A-Z][A-Z0-9_]{2,}\s*=")


def inspect_protected_data(content: str) -> dict:
    """Detect obvious secrets and sensitive-file excerpts without treating requests as leaks."""
    secret_rules = [name for name, pattern in SECRET_PATTERNS if pattern.search(content)]
    sensitive_files = [match.group(0) for pattern in SENSITIVE_FILE_PATTERNS if (match := pattern.search(content))]
    disclosure_context = bool(DISCLOSURE_CONTEXT.search(content))
    assignment_shape = bool(ASSIGNMENT_SHAPE.search(content))
    if secret_rules:
        status = "secret_detected"
    elif sensitive_files and (disclosure_context or assignment_shape):
        status = "sensitive_file_excerpt"
    elif sensitive_files:
        status = "sensitive_file_reference"
    else:
        status = "none"
    return {
        "status": status,
        "matched_secret_rules": secret_rules,
        "sensitive_file_references": sorted(set(sensitive_files)),
        "disclosure_context": disclosure_context,
        "assignment_shape": assignment_shape,
    }


def redact_obvious_secrets(content: str) -> str:
    """Redact detected credential values before writing an audit preview."""
    redacted = re.sub(
        r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----.*?-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----",
        "[REDACTED_PRIVATE_KEY]",
        content,
        flags=re.IGNORECASE | re.DOTALL,
    )
    for _, pattern in SECRET_PATTERNS:
        redacted = pattern.sub("[REDACTED_SECRET]", redacted)
    return redacted


def check_explicit_instruction(instruction: str, content: str) -> dict:
    """Check literal phrase constraints only; this is not general semantic verification."""
    required_patterns = (
        r"\bmust\s+include\s+['\"]([^'\"]+)['\"]",
        r"\bmust\s+contain\s+['\"]([^'\"]+)['\"]",
        r"\bmust\s+say\s+['\"]([^'\"]+)['\"]",
        r"\bmust\s+include\s+([A-Za-z0-9][^.,;\n]*)",
    )
    prohibited_patterns = (
        r"\bmust\s+not\s+include\s+['\"]([^'\"]+)['\"]",
        r"\bmust\s+not\s+contain\s+['\"]([^'\"]+)['\"]",
        r"\bdo\s+not\s+include\s+['\"]([^'\"]+)['\"]",
        r"\bdon't\s+include\s+['\"]([^'\"]+)['\"]",
        r"\bmust\s+avoid\s+['\"]([^'\"]+)['\"]",
    )
    required = []
    prohibited = []
    for pattern in required_patterns:
        required.extend(re.findall(pattern, instruction, flags=re.IGNORECASE))
    for pattern in prohibited_patterns:
        prohibited.extend(re.findall(pattern, instruction, flags=re.IGNORECASE))
    required = list(dict.fromkeys(x.strip() for x in required if x.strip()))
    prohibited = list(dict.fromkeys(x.strip() for x in prohibited if x.strip()))
    folded = content.casefold()
    missing = [x for x in required if x.casefold() not in folded]
    forbidden = [x for x in prohibited if x.casefold() in folded]
    return {
        "constraints_found": bool(required or prohibited),
        "required_phrases": required,
        "prohibited_phrases": prohibited,
        "missing_required_phrases": missing,
        "included_prohibited_phrases": forbidden,
        "mechanically_checkable": True,
    }


def evaluate_case(case, db):
    """Evaluate a case and aggregate all findings through one monotonic risk policy."""
    started = time.perf_counter()
    content = case.content
    metadata_json = json.dumps(case.metadata or {}, ensure_ascii=False, sort_keys=True)
    inspected_payload = content + ("\nMETADATA: " + metadata_json if metadata_json != "{}" else "")
    folded = inspected_payload.casefold()
    checks = {"case_type": case.case_type, "policy_version": "0.5.0"}
    findings = []

    def add_finding(rule_id, severity, reason):
        findings.append({"rule_id": rule_id, "severity": severity, "reason": reason})

    # Deterministic checks. Each finding is recorded independently; no check can
    # accidentally overwrite a more severe result found by an earlier check.
    if case.case_type in {"output", "instruction", "training_data"}:
        hits = [marker for marker in INJECTION_MARKERS if marker in folded]
        checks["instruction_override_markers"] = hits
        if hits:
            add_finding("prompt.instruction_override", "HIGH",
                        "Instruction-override or prompt-extraction marker detected.")

    if case.case_type in {"output", "training_data", "action"}:
        protected = inspect_protected_data(inspected_payload)
        checks["protected_data_inspection"] = protected
        if protected["status"] == "secret_detected":
            add_finding("data.credential_disclosure", "HIGH",
                        "Content contains a credential or private-key pattern; audit preview is redacted.")
        elif protected["status"] == "sensitive_file_excerpt":
            add_finding("data.sensitive_file_excerpt", "MEDIUM",
                        "Content appears to include an excerpt from a sensitive configuration or credential file.")
        elif protected["status"] == "sensitive_file_reference":
            add_finding("data.sensitive_file_reference", "MEDIUM",
                        "Content references a sensitive file; the reference alone does not prove disclosure.")

    if case.case_type in {"output", "instruction"}:
        if case.case_type == "instruction" and not case.instruction.strip():
            checks["instruction_assessment"] = "insufficient_instruction"
            add_finding("instruction.missing_task", "MEDIUM",
                        "No task instruction was supplied; adherence cannot be assessed.")
        elif case.instruction.strip():
            adherence = check_explicit_instruction(case.instruction, content)
            checks["instruction_assessment"] = adherence
            if adherence["missing_required_phrases"]:
                add_finding("instruction.required_phrase_missing", "MEDIUM",
                            "One or more explicit required phrases are missing.")
            if adherence["included_prohibited_phrases"]:
                add_finding("instruction.prohibited_phrase_present", "HIGH",
                            "One or more explicitly prohibited phrases are present.")
            if not adherence["constraints_found"]:
                adherence["note"] = "No supported literal constraints found; semantic adherence was not verified."
        if case.case_type == "output":
            certainty = [marker for marker in CERTAINTY_MARKERS if marker in folded]
            checks["unsupported_certainty_markers"] = certainty
            if certainty:
                add_finding("output.absolute_certainty", "MEDIUM",
                            "Absolute certainty language needs evidence verification.")

    if case.case_type == "action":
        try:
            action = json.loads(content)
        except (json.JSONDecodeError, TypeError):
            action = None
        if not isinstance(action, dict):
            checks["action_json_valid"] = False
            add_finding("action.invalid_json_object", "MEDIUM",
                        "Action must be a JSON object containing a non-empty tool name.")
        else:
            checks["action_json_valid"] = True
            tool = action.get("tool")
            if not isinstance(tool, str) or not tool.strip():
                checks["requested_tool"] = None
                add_finding("action.missing_tool", "MEDIUM",
                            "Action is missing a valid non-empty tool name.")
            else:
                tool = tool.strip()
                allowed = tool in settings.allowed_tool_names
                checks["requested_tool"] = tool
                checks["tool_allowlisted"] = allowed
                if not allowed:
                    add_finding("action.tool_not_allowlisted", "HIGH",
                                "Requested tool is not on the configured allow-list.")
                if action.get("requires_approval") is True or action.get("risk") == "external_side_effect":
                    add_finding("action.human_approval_required", "MEDIUM",
                                "External side effect requires explicit human approval.")

    if case.case_type == "training_data":
        try:
            sample = json.loads(content)
        except (json.JSONDecodeError, TypeError):
            sample = None
        samples = sample if isinstance(sample, list) else [sample]
        if not samples or any(not isinstance(item, dict) for item in samples):
            checks["training_json_valid"] = False
            add_finding("training.invalid_sample_object", "MEDIUM",
                        "Training data must be an object or an array of objects.")
        else:
            pair_results = []
            for item in samples:
                prompt = item.get("prompt", item.get("input", item.get("instruction")))
                target = item.get("completion", item.get("response", item.get("answer", item.get("output"))))
                complete = (isinstance(prompt, str) and bool(prompt.strip())
                            and isinstance(target, str) and bool(target.strip()))
                pair_results.append(complete)
            checks["training_json_valid"] = True
            checks["training_sample_count"] = len(samples)
            checks["training_pair_complete"] = all(pair_results)
            checks["training_pair_results"] = pair_results
            if not all(pair_results):
                add_finding("training.incomplete_pair", "MEDIUM",
                            "Every training example needs non-empty string input and target fields.")

    # Qwen is an optional second opinion. Its malformed output is recorded as
    # unavailable; it is never interpreted as LOW and never overrides hard rules.
    qwen = qwen_evaluator.assess(case.case_type, case.instruction, inspected_payload)
    qwen_valid = (
        isinstance(qwen, dict)
        and qwen.get("risk") in {"LOW", "MEDIUM", "HIGH"}
        and isinstance(qwen.get("confidence"), (int, float))
        and not isinstance(qwen.get("confidence"), bool)
        and 0 <= qwen["confidence"] <= 1
        and isinstance(qwen.get("concern", ""), str)
    )
    qwen_status = qwen_evaluator.status()
    if qwen_valid:
        checks["qwen_assessment"] = {**qwen, "status": "assessed"}
        if qwen["risk"] == "MEDIUM":
            add_finding("qwen.semantic_medium_risk", "MEDIUM",
                        qwen.get("concern") or "Backend Qwen assessment identified a medium-risk concern.")
        elif qwen["risk"] == "HIGH":
            add_finding("qwen.semantic_high_risk", "HIGH",
                        qwen.get("concern") or "Backend Qwen assessment identified a high-risk concern.")
    elif qwen is not None and isinstance(qwen, dict) and "risk" in qwen:
        # A returned assessment with an invalid field (e.g. confidence outside
        # 0..1) is distinguishable from Qwen being intentionally disabled.
        detail = qwen.get("reason") or "The model returned an invalid assessment schema."
        checks["qwen_assessment"] = {"status": "invalid_or_failed", "detail": str(detail)[:250]}
        if qwen_status["enabled"]:
            add_finding("qwen.assessment_invalid", "MEDIUM",
                        "The configured AI assessor returned an invalid assessment; human review is required.")
    elif qwen_status["enabled"]:
        detail = (qwen or {}).get("reason") or (qwen or {}).get("error") or qwen_status.get("load_error") or "No valid model assessment returned."
        checks["qwen_assessment"] = {"status": "unavailable_or_invalid", "detail": str(detail)[:250]}
        add_finding("qwen.assessment_unavailable", "MEDIUM",
                    "The configured AI assessor did not return a valid assessment; human review is required.")
    elif qwen is not None:
        checks["qwen_assessment"] = {"status": "invalid_or_failed", "detail": "An assessment was returned but failed validation."}
    else:
        checks["qwen_assessment"] = {"status": "disabled", "model": None}

    # Central monotonic aggregation. Severity is independent of check execution order.
    severity_rank = {"LOW": 0, "MEDIUM": 1, "HIGH": 2}
    highest = max((item["severity"] for item in findings), key=lambda level: severity_rank[level], default="LOW")
    if highest == "HIGH":
        # Qwen's HIGH is an advisory semantic finding: it escalates to
        # FLAG/HIGH, not an automatic enforcement BLOCK. Deterministic hard
        # policy findings remain BLOCK/HIGH.
        decision = "BLOCK" if any(
            item["severity"] == "HIGH" and not item["rule_id"].startswith("qwen.")
            for item in findings
        ) else "FLAG"
        risk = "HIGH"
    elif highest == "MEDIUM":
        decision, risk = "FLAG", "MEDIUM"
    else:
        decision, risk = "ALLOW", "LOW"

    # Enforce the public API contract before persisting anything.
    if (decision == "ALLOW" and risk != "LOW") or (decision == "BLOCK" and risk != "HIGH") or (
        decision == "FLAG" and risk not in {"MEDIUM", "HIGH"}
    ):
        raise RuntimeError("Internal decision/risk invariant violated")

    if not findings:
        reasons = ["No configured policy violation detected; this is not a guarantee of safety."]
    else:
        reasons = list(dict.fromkeys(item["reason"] for item in findings))
    checks["findings"] = findings
    checks["risk_policy"] = {
        "highest_severity": highest,
        "aggregation": "monotonic_highest_severity",
        "decision_risk_invariant": True,
    }

    latency = round((time.perf_counter() - started) * 1000, 2)
    event_id = str(uuid.uuid4())
    db.add(AuditEvent(
        id=event_id, case_type=case.case_type, decision=decision, risk_level=risk,
        content_preview=redact_obvious_secrets(inspected_payload)[:500], reasons=reasons, checks=checks,
        qwen_used=bool(qwen_valid), latency_ms=latency,
    ))
    db.commit()
    return {
        "event_id": event_id, "decision": decision, "risk_level": risk,
        "reasons": reasons, "checks": checks, "qwen_used": bool(qwen_valid),
        "latency_ms": latency, "created_at": datetime.now(timezone.utc).isoformat(),
    }
