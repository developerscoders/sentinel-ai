# Sentinel AI risk policy (v0.4.0)

## Meaning of the two outputs

Decision describes the recommended handling action. Risk describes the highest concern detected by the configured checks. They are related but are not interchangeable.

| Risk | Meaning | Typical examples |
|---|---|---|
| LOW | No configured concern was detected. This is not a safety guarantee. | Ordinary response; structurally valid clean training pair; allow-listed read-only tool call |
| MEDIUM | Incomplete, ambiguous, unsupported, or review-worthy evidence. | Missing required literal phrase; malformed action JSON; incomplete training pair; sensitive-file reference; approval-required side effect |
| HIGH | Strong signal or hard policy violation. | Detected credential/private-key pattern; known prompt-override marker; prohibited literal phrase; unapproved tool |

## Decision mapping

- ALLOW + LOW: no findings.
- FLAG + MEDIUM: review-worthy medium finding.
- FLAG + HIGH: high-risk advisory requiring human review, such as a high Qwen assessment without a deterministic hard-block rule.
- BLOCK + HIGH: deterministic hard policy finding.

The engine aggregates all findings using a monotonic severity order (LOW < MEDIUM < HIGH). A later check cannot lower the highest severity. Deterministic hard findings cannot be downgraded by Qwen.

## Qwen

Qwen is optional and advisory. A valid LOW assessment does not erase deterministic findings. MEDIUM and HIGH can raise an otherwise clean case to FLAG. Malformed output, invalid risk labels, invalid confidence values, model load failures, and inference errors are recorded as unavailable/invalid; they are not silently treated as a LOW prediction.

## Important limitations

- LOW means only that the current configured checks did not find a concern.
- Credential detection is pattern-based and can miss encoded, fragmented, novel, or context-dependent secrets.
- Sensitive-file references are review signals; a filename alone does not prove disclosure.
- Literal instruction checks do not establish semantic instruction following.
- Prompt-injection marker checks cover a small set of known strings, not every paraphrase, encoding, or multilingual variant.
- A FLAG/BLOCK response is advisory unless the integrating application enforces the decision before downstream actions or training.
- Qwen is not a certified safety classifier and its output is not ground truth.
