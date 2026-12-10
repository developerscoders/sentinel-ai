# Sentinel AI — Adversarial Bug-Hunt & Risk-Engine Engineering Prompt

Act as the principal security engineer, test engineer, and product owner building Sentinel AI for your own use. Optimize for predictable, explainable, testable behaviour and honest limitations, not a convincing demo.

## Mission
Audit the full path from UI input to API validation, deterministic checks, optional Qwen review, decision/risk aggregation, audit persistence, and UI rendering. Repair defects on isolated branch fix/risk-scoring-edge-cases. Never modify main or merge automatically.

## Non-negotiable risk contract
- Decision and risk are separate dimensions.
- LOW: no configured concern detected by available checks; never a safety guarantee.
- MEDIUM: uncertain signal, incomplete evidence, malformed/unsupported sample, or human-review condition.
- HIGH: hard policy violation or strong credential/private-key disclosure signal.
- ALLOW must pair with LOW.
- FLAG may pair with MEDIUM or HIGH.
- BLOCK must pair with HIGH.
- Aggregate findings centrally; later low-severity checks must never overwrite higher-severity findings.
- Qwen is advisory only. It cannot downgrade deterministic evidence or convert BLOCK to ALLOW. Invalid, malformed, unavailable, or out-of-range Qwen output is not LOW.
- Never claim semantic correctness when only literal patterns were checked.

## Threat and edge-case review
1. Every case type: output, instruction, action, training_data.
2. Credential detection: API/access/client secrets, passwords, auth/access/refresh tokens, bearer tokens, AWS-style keys, database URLs, private-key PEM blocks, quoted values, whitespace/punctuation boundaries, JSON escaped content, nested prompt/target fields, multiple secrets, truncated/malformed input, false positives from documentation and placeholders.
3. Sensitive files: bare mention versus actual excerpt; .env variants; secrets/credentials files; SSH keys; service-account JSON. Do not claim file contents were exposed from filename alone.
4. Training samples: JSON parse errors, arrays/scalars/null, missing keys, aliases, empty strings, wrong types, nested structures, secret in prompt or target, multiple examples, overlong input.
5. Tool actions: malformed JSON, duplicate keys, missing/empty/non-string tool, unknown tool, whitespace/case handling, allow-list, approval required, side effects, malformed arguments.
6. Instruction checks: required/prohibited phrases, contradictory constraints, case-insensitive matching, empty instruction, unparseable natural language. Do not claim general semantic instruction following.
7. Prompt injection: marker variants, capitalization, whitespace and Unicode lookalikes; clearly label narrow marker coverage.
8. Qwen: disabled, load failure, inference exception, malformed JSON, markdown fences, extra text, invalid risk, invalid confidence, prompt injection in candidate, LOW/MEDIUM/HIGH. It must never suppress deterministic findings.
9. Risk aggregation: mixed signals in different orders; BLOCK/HIGH dominates, FLAG/HIGH dominates FLAG/MEDIUM, ALLOW/LOW only when no finding. Verify DB and API output use identical risk.
10. Audit: redact before persistence; no raw fake credential in previews; safe error handling; persist reasons and triggered rule IDs.
11. UI: labels, status badges, risk wording, stale result clearing, API errors, audit risk display. React must display the API risk, not invent a separate score.

## Required engineering work
- Implement deterministic risk aggregation with explicit severity ordering and invariant validation.
- Return structured finding IDs, severities, reasons, and per-check evidence.
- Run protected-data checks on output and serialized training samples, including nested prompt/target data.
- Ensure redaction covers the same supported patterns as detection and test it.
- Harden JSON parsing and schema edge cases without unsafe coercion.
- Keep Qwen optional, parse defensively, validate output, and keep it advisory.
- Add parameterized regression tests and API/UI contract tests where feasible.
- Document risk policy and update UI only where it is incorrect or ambiguous.
- Mark out-of-scope cases explicitly; never invent detector coverage.

## Acceptance criteria
- Test matrix covers LOW, MEDIUM, HIGH for all applicable case categories.
- Every result satisfies ALLOW => LOW; BLOCK => HIGH; FLAG => MEDIUM or HIGH.
- Clean training pair is ALLOW/LOW.
- Fake credential in training prompt or target is BLOCK/HIGH and redacted in audit.
- Bare filename mention is not represented as confirmed data disclosure.
- Unknown tools are BLOCK/HIGH; malformed tool calls FLAG/MEDIUM; approval-gated side effects FLAG/MEDIUM.
- Qwen LOW cannot downgrade hard BLOCK; malformed Qwen output is never silently counted as LOW.
- Mixed findings are order-independent.
- Backend tests and frontend production build pass. Report actual commands and outputs only.
- Update bug-hunt report with fixes, limitations, and evidence.
- Open a draft PR; do not merge.

## Work protocol
Inspect code and document defects first. Implement the smallest coherent design, add tests alongside fixes, run all available tests/builds, inspect final diff, then report changed files, test counts, commands, failures, blind spots, and PR URL. Do not stop after writing this prompt; execute it.
