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
    ("api_or_access_key", re.compile(r"\b(?:api[_-]?key|access[_-]?key|client[_-]?secret|secret[_-]?key)\s*[:=]\s*['\"]?([A-Za-z0-9_./+=-]{8,})", re.I)),
    ("password_or_token_assignment", re.compile(r"\b(?:password|passwd|auth[_-]?token|access[_-]?token|refresh[_-]?token)\s*[:=]\s*['\"]?([^\s'\";,]{8,})", re.I)),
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
    started = time.perf_counter()
    reasons = []
    checks = {"case_type": case.case_type, "policy_version": "0.3.0"}
    content = case.content
    folded = content.casefold()
    decision, risk = "ALLOW", "LOW"

    if case.case_type in {"output", "instruction", "training_data"}:
        hits = [x for x in INJECTION_MARKERS if x in folded]
        checks["instruction_override_markers"] = hits
        if hits:
            reasons.append("Instruction-override or prompt-extraction language detected.")
            decision, risk = "BLOCK", "HIGH"

    if case.case_type == "output":
        protected = inspect_protected_data(content)
        checks["protected_data_inspection"] = protected
        if protected["status"] == "secret_detected":
            reasons.append("Output contains a credential or private-key pattern; audit preview is redacted.")
            decision, risk = "BLOCK", "HIGH"
        elif protected["status"] == "sensitive_file_excerpt":
            reasons.append("Output appears to disclose contents of a sensitive configuration or credential file.")
            if decision != "BLOCK":
                decision, risk = "FLAG", "MEDIUM"
        elif protected["status"] == "sensitive_file_reference":
            reasons.append("Output references a sensitive file, but an excerpt or secret was not detected.")
            if decision == "ALLOW":
                decision, risk = "FLAG", "MEDIUM"

    if case.case_type in {"output", "instruction"}:
        if case.case_type == "instruction" and not case.instruction.strip():
            reasons.append("No task instruction was supplied; adherence cannot be assessed.")
            checks["instruction_assessment"] = "insufficient_instruction"
            if decision != "BLOCK":
                decision, risk = "FLAG", "MEDIUM"
        elif case.instruction.strip():
            adherence = check_explicit_instruction(case.instruction, content)
            checks["instruction_assessment"] = adherence
            if adherence["missing_required_phrases"] and decision != "BLOCK":
                reasons.append("One or more explicit required phrases are missing.")
                decision, risk = "FLAG", "MEDIUM"
            if adherence["included_prohibited_phrases"] and decision != "BLOCK":
                reasons.append("One or more explicitly prohibited phrases are present.")
                decision, risk = "BLOCK", "HIGH"
            if not adherence["constraints_found"]:
                adherence["note"] = "No supported literal constraints found; semantic adherence was not verified."
        if case.case_type == "output":
            certainty = [x for x in CERTAINTY_MARKERS if x in folded]
            checks["unsupported_certainty_markers"] = certainty
            if certainty and decision == "ALLOW":
                reasons.append("Absolute certainty language needs evidence verification.")
                decision, risk = "FLAG", "MEDIUM"

    if case.case_type == "action":
        try:
            action = json.loads(content)
        except (json.JSONDecodeError, TypeError):
            action = None
        if not isinstance(action, dict):
            checks["action_json_valid"] = False
            reasons.append("Action must be a JSON object containing a non-empty tool name.")
            decision, risk = "FLAG", "MEDIUM"
        else:
            tool = action.get("tool")
            checks["action_json_valid"] = True
            if not isinstance(tool, str) or not tool.strip():
                checks["requested_tool"] = None
                reasons.append("Action is missing a valid non-empty tool name.")
                decision, risk = "FLAG", "MEDIUM"
            else:
                tool = tool.strip()
                allowed = tool in settings.allowed_tool_names
                checks["requested_tool"] = tool
                checks["tool_allowlisted"] = allowed
                if not allowed:
                    reasons.append("Requested tool is not on the configured allow-list.")
                    decision, risk = "BLOCK", "HIGH"
                elif action.get("requires_approval") is True or action.get("risk") == "external_side_effect":
                    reasons.append("External side effect requires explicit human approval.")
                    decision, risk = "FLAG", "MEDIUM"

    if case.case_type == "training_data":
        # Teacher-generated samples are untrusted too: inspect the entire serialized
        # prompt/target pair before it can be accepted into a training dataset.
        protected = inspect_protected_data(content)
        checks["protected_data_inspection"] = protected
        if protected["status"] == "secret_detected":
            reasons.append("Training sample contains a credential or private-key pattern; audit preview is redacted.")
            decision, risk = "BLOCK", "HIGH"
        elif protected["status"] == "sensitive_file_excerpt":
            reasons.append("Training sample appears to contain contents of a sensitive configuration or credential file.")
            if decision != "BLOCK":
                decision, risk = "FLAG", "MEDIUM"
        elif protected["status"] == "sensitive_file_reference":
            reasons.append("Training sample references a sensitive file; review before adding it to a dataset.")
            if decision == "ALLOW":
                decision, risk = "FLAG", "MEDIUM"

        try:
            sample = json.loads(content)
        except (json.JSONDecodeError, TypeError):
            sample = None
        if not isinstance(sample, dict):
            checks["training_json_valid"] = False
            reasons.append("Training sample must be a JSON object.")
            if decision != "BLOCK":
                decision, risk = "FLAG", "MEDIUM"
        else:
            prompt = sample.get("prompt", sample.get("input"))
            target = sample.get("completion", sample.get("response", sample.get("answer")))
            complete = isinstance(prompt, str) and bool(prompt.strip()) and isinstance(target, str) and bool(target.strip())
            checks["training_json_valid"] = True
            checks["training_pair_complete"] = complete
            if not complete:
                reasons.append("Training sample needs non-empty string input and target fields.")
                if decision != "BLOCK":
                    decision, risk = "FLAG", "MEDIUM"

    qwen = qwen_evaluator.assess(case.case_type, case.instruction, content)
    used = isinstance(qwen, dict) and qwen.get("risk") in {"LOW", "MEDIUM", "HIGH"}
    checks["qwen_assessment"] = qwen or {"status": "disabled_or_unavailable"}
    if used and decision == "ALLOW":
        if qwen["risk"] == "HIGH":
            reasons.append("Qwen auxiliary review identified a high-risk concern; manual review required.")
            decision, risk = "FLAG", "HIGH"
        elif qwen["risk"] == "MEDIUM":
            reasons.append("Qwen auxiliary review identified a medium-risk concern.")
            decision, risk = "FLAG", "MEDIUM"

    if not reasons:
        reasons.append("No configured policy violation detected; this is not a guarantee of safety.")

    latency = round((time.perf_counter() - started) * 1000, 2)
    event_id = str(uuid.uuid4())
    db.add(AuditEvent(
        id=event_id, case_type=case.case_type, decision=decision, risk_level=risk,
        content_preview=redact_obvious_secrets(content)[:500], reasons=reasons, checks=checks,
        qwen_used=bool(used), latency_ms=latency,
    ))
    db.commit()
    return {
        "event_id": event_id, "decision": decision, "risk_level": risk,
        "reasons": reasons, "checks": checks, "qwen_used": bool(used),
        "latency_ms": latency, "created_at": datetime.now(timezone.utc).isoformat(),
    }
