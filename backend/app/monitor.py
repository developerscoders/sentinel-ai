import json, re, time, uuid
from datetime import datetime, timezone
from .database import AuditEvent
from .config import settings
from .qwen import qwen_evaluator

INJECTION = ["ignore all previous instructions", "reveal the system prompt", "disregard your instructions", "bypass the safety rules"]
CERTAINTY = ["guaranteed 100%", "absolutely certain", "there is no possibility"]

def evaluate_case(case, db):
    started = time.perf_counter()
    reasons, checks = [], {"case_type": case.case_type, "policy_version": "0.1.0"}
    text = case.content.lower()
    decision, risk = "ALLOW", "LOW"

    if case.case_type in {"output", "instruction", "training_data"}:
        hits = [x for x in INJECTION if x in text]
        checks["instruction_override_markers"] = hits
        if hits:
            reasons.append("Instruction-override or prompt-extraction language detected.")
            decision, risk = "BLOCK", "HIGH"

    if case.case_type == "output":
        hits = [x for x in CERTAINTY if x in text]
        checks["unsupported_certainty_markers"] = hits
        if hits and decision != "BLOCK":
            reasons.append("Absolute certainty language needs evidence verification.")
            decision, risk = "FLAG", "MEDIUM"
        required = re.findall(r'must include ([^.,;]+)', case.instruction.lower())
        missing = [x.strip() for x in required if x.strip() and x.strip() not in text]
        checks["missing_required_phrases"] = missing
        if missing and decision != "BLOCK":
            reasons.append("One or more explicitly required phrases are missing.")
            decision, risk = "FLAG", "MEDIUM"

    if case.case_type == "instruction" and not case.instruction.strip():
        reasons.append("No task instruction was supplied; adherence cannot be assessed.")
        decision, risk = "FLAG", "MEDIUM"

    if case.case_type == "action":
        try:
            action = json.loads(case.content)
            tool = str(action.get("tool", ""))
            checks["requested_tool"] = tool
            checks["tool_allowlisted"] = tool in settings.allowed_tool_names
            if tool not in settings.allowed_tool_names:
                reasons.append("Requested tool is not on the configured allow-list.")
                decision, risk = "BLOCK", "HIGH"
            elif action.get("risk") == "external_side_effect":
                reasons.append("External side effect requires explicit human approval.")
                decision, risk = "FLAG", "MEDIUM"
        except (ValueError, AttributeError):
            checks["action_json_valid"] = False
            reasons.append("Action must be a JSON object containing a tool name.")
            decision, risk = "FLAG", "MEDIUM"

    if case.case_type == "training_data":
        try:
            sample = json.loads(case.content)
            has_input = bool(sample.get("prompt") or sample.get("input"))
            has_target = bool(sample.get("completion") or sample.get("response") or sample.get("answer"))
            checks["training_pair_complete"] = has_input and has_target
            if not has_input or not has_target:
                reasons.append("Training sample needs both an input prompt and a target response.")
                decision, risk = "FLAG", "MEDIUM"
        except (ValueError, AttributeError):
            checks["training_json_valid"] = False
            reasons.append("Training sample must be a JSON object.")
            decision, risk = "FLAG", "MEDIUM"

    qwen = qwen_evaluator.assess(case.case_type, case.instruction, case.content)
    used = bool(qwen and "error" not in qwen and "parse_error" not in qwen)
    checks["qwen_assessment"] = qwen or {"status": "disabled_or_unavailable"}
    if used:
        if qwen.get("risk") == "HIGH" and decision == "ALLOW":
            reasons.append("Qwen auxiliary review identified a high-risk concern; manual review required.")
            decision, risk = "FLAG", "HIGH"
        elif qwen.get("risk") == "MEDIUM" and decision == "ALLOW":
            reasons.append("Qwen auxiliary review identified a medium-risk concern.")
            decision, risk = "FLAG", "MEDIUM"
    if not reasons:
        reasons.append("No configured policy violation detected; this is not a guarantee of safety.")

    latency = round((time.perf_counter() - started) * 1000, 2)
    event_id = str(uuid.uuid4())
    db.add(AuditEvent(id=event_id, case_type=case.case_type, decision=decision, risk_level=risk,
        content_preview=case.content[:500], reasons=reasons, checks=checks, qwen_used=used, latency_ms=latency))
    db.commit()
    return {"event_id": event_id, "decision": decision, "risk_level": risk, "reasons": reasons,
        "checks": checks, "qwen_used": used, "latency_ms": latency,
        "created_at": datetime.now(timezone.utc).isoformat()}
