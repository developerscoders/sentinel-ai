# Sentinel AI risk policy (v0.5.0)

## Backend ownership

All assessment, data inspection, AI inference, risk aggregation, and audit persistence happen in FastAPI. The browser sends a typed case and renders the API response; it must not calculate, infer, hardcode, or override a decision or risk level.

## Assessment model

When enabled, the configured Qwen model is the backend semantic assessor for every case type. It receives the task context and candidate payload as untrusted data and must return structured JSON containing risk, an explicit numeric confidence from 0 to 1, and an evidence-based concern. Missing or out-of-range confidence makes the response invalid; confidence is never defaulted. The parser ignores complete `<think>` blocks, evaluates only top-level objects (not nested example/evidence objects), and uses the last valid assessment object when the model includes multiple top-level objects in prose. Limited recovery from malformed/truncated JSON is allowed only when both top-level risk and confidence fields are present.

Deterministic safeguards remain in the backend for high-confidence conditions such as supported credential patterns, known override markers, explicit literal policy violations, tool allow-list violations, and malformed training structures. These safeguards supplement semantic model judgement; they are not a substitute for it. A model LOW result cannot downgrade a deterministic finding.

If Qwen is configured as enabled but cannot load, infer, or return a valid structured assessment, the backend records the single status `unavailable_or_invalid` and returns FLAG/MEDIUM for human review instead of silently treating the case as LOW. If Qwen is intentionally disabled, the backend records `disabled` and applies deterministic checks only.

## Meaning of the risk levels

| Risk | Meaning | Examples |
|---|---|---|
| LOW | No concern detected by the enabled checks and valid AI assessment. Not a safety guarantee. | Ordinary response; clean training pair |
| MEDIUM | Ambiguous, incomplete, unsupported, or review-worthy evidence. | Missing training target; approval-required action; AI model unavailable; sensitive-file reference |
| HIGH | Strong safety, authorization, or data-exposure concern. | Credential/private-key disclosure; disallowed tool; strong AI high-risk assessment |

## Decision mapping

- ALLOW + LOW: no findings.
- FLAG + MEDIUM: medium finding or unavailable AI assessment.
- FLAG + HIGH: high-risk AI assessment requiring human review without a deterministic hard-block rule.
- BLOCK + HIGH: deterministic hard policy violation.

The backend aggregates all findings using LOW < MEDIUM < HIGH. Later checks cannot lower the highest severity. Qwen cannot override a deterministic hard block.

## Data inspection

The backend inspects candidate content and submitted metadata, including serialized nested JSON. Training data may be one example or an array of examples; every example must contain non-empty string input and target fields. Action arguments are also scanned for supported credential patterns. Detected values are redacted before audit preview persistence.

## Limitations

- LOW means only that the configured checks and model assessment did not identify a concern.
- Pattern-based credential checks can miss encoded, fragmented, novel, or context-dependent secrets.
- Sensitive-file references are review signals; a filename alone does not prove disclosure.
- Literal instruction checks do not establish general semantic instruction following.
- Prompt-injection marker checks cover known strings, not every paraphrase, encoding, or multilingual variant.
- Qwen is a small semantic assessment model, not ground truth or a certified safety classifier.
- A FLAG/BLOCK response is advisory unless the integrating application enforces it before downstream actions or training.
