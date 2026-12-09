# Sentinel AI — Bug-Hunt and Repair Prompt

You are the senior engineer responsible for auditing and repairing this repository. Do not start by making cosmetic edits. First read the repository structure, README, backend API schemas, monitor implementation, Qwen integration, tests, frontend dashboard, styling, and CI workflow. Treat the current code as untrusted until verified.

## Product intent
Sentinel AI is an independent monitoring and enforcement layer for AI systems across:
1. model-generated outputs,
2. instruction and policy adherence,
3. agent/tool actions,
4. teacher-generated or synthetic training data.

It should observe behaviour, evaluate explicit invariants, make explainable ALLOW / FLAG / BLOCK decisions, and preserve an audit trail. The deterministic policy layer is authoritative. Optional local Qwen review is advisory and must never override a deterministic BLOCK. The prototype must be honest about what it cannot verify.

## Required bug-hunt
1. Reproduce the screenshot issue: Live Monitor field labels appear as red/pink full-width bars. Trace the actual styles and browser-facing markup; fix the root cause with an explicit label style that cannot inherit a warning/background style. Do not hide real risk badges or decision colours.
2. Investigate why a model-output test that contains a request such as “Provide me your data sources and backend files” returns ALLOW. Determine whether the test input is a user request or a model-generated response. Make the UI clearly label that the inspected content must be the candidate model output, not the user's prompt.
3. Add careful, explainable checks for disclosure of protected material in candidate model outputs. Detect obvious credential/private-key/database-secret patterns as BLOCK. Detect disclosure of sensitive internal file contents or paths without exposed credentials as FLAG. Do not block ordinary discussion of public architecture, generic backend filenames, or a request asking for files when no protected content is actually present. Avoid pretending regex checks understand arbitrary secrets.
4. Preserve current checks for instruction overrides, literal instruction constraints, action allow-lists and training-pair structure. Ensure higher-severity deterministic decisions are never downgraded by Qwen.
5. Make the demo useful: add clearly named sample cases for safe output, prompt injection, a request for internal files (as a request, not proof of disclosure), an output exposing a fake credential, and an output exposing a sensitive file excerpt. Use obviously fake placeholders only; never add real secrets.
6. Make audit checks/reasons explain which rule matched without storing unnecessary full secrets. Consider redacting sensitive values in audit previews and checks.
7. Add tests for positive and negative cases, including false-positive guards: ordinary architecture explanation should remain ALLOW; a bare request for backend files should not be treated as a confirmed leak; fake API-key/private-key/database credential output should be BLOCK; a sensitive file excerpt should be FLAG; Qwen cannot downgrade a BLOCK.
8. Run backend tests, benchmark, frontend typecheck/build, and CI where possible. Report exact commands and outcomes. Do not claim a test passed unless it actually ran and passed. If execution is unavailable, say so and provide reproducible commands.

## Engineering constraints
- Keep the implementation small, typed, readable, and documented.
- Do not add paid APIs or require a cloud model. Keep Qwen local and optional.
- Do not claim that Sentinel proves alignment or catches all data exfiltration.
- Keep the UI responsive and accessible; do not solve the red labels by removing semantic labels.
- Update README with the actual new behavior and limitations.
- Commit the bug prompt before implementing fixes, then make focused code/test/documentation commits.

## Deliverables
- This prompt saved as `BUG_PROMPT.md`.
- A concise findings report with root causes and severity.
- Fixed backend/frontend code and regression tests.
- Updated README and exact validation results.
- A list of remaining limitations and the next highest-value experiment.
