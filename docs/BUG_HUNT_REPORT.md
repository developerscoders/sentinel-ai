# Sentinel AI bug-hunt report

Date: 2026-12-09
Repository: https://github.com/developerscoders/sentinel-ai

## Scope and method

The bug-hunt prompt was committed first as `BUG_PROMPT.md`. The review then inspected the live repository's monitor implementation, request schema, Qwen evaluator, dashboard component, global stylesheet, tests, README, and GitHub Actions runs. Repairs were made in focused commits and validated with the repository CI workflow.

## Findings

### 1. Live Monitor labels rendered with red backgrounds
- The original dashboard used generic Tailwind text classes on labels and did not give these controls a dedicated label style.
- The checked-in global stylesheet did not contain a rule that intentionally paints these labels red. The screenshot alone therefore cannot establish whether the red came from inherited browser/extension styling, stale generated CSS, or another runtime stylesheet.
- Repair: labels now use a dedicated `field-label` class, explicit transparent background, slate text colour, and associated `htmlFor` / input IDs. The label remains semantic and accessible.
- Verification limitation: CI confirms the frontend builds, but it cannot reproduce the user's local browser extensions or browser state. Hard-refresh the page; if red remains, test once in a private window with extensions disabled.

### 2. Request-versus-response ambiguity
- The field was titled `CONTENT TO INSPECT`, so it was unclear that the user should paste the model's generated response rather than the user's prompt.
- The original rules did not detect obvious protected-data disclosures.
- Repair: output mode now explicitly labels the field `MODEL-GENERATED OUTPUT TO INSPECT` and explains that a request for files is not itself evidence of disclosure. Demo cases now include a bare file-access request and fake model-output disclosures.

### 3. Missing protected-data patterns
- Repair: output monitoring now checks for selected obvious API/access-key, password/token assignment, bearer-token, AWS key, database credential URL, and private-key patterns. Those patterns cause BLOCK.
- Selected sensitive-file references such as `.env`, `secrets.json`, and `id_rsa` cause FLAG; a reference accompanied by disclosure context or assignment-like content is treated as a likely excerpt.
- Obvious credential patterns are redacted in the stored audit preview. Private-key blocks are redacted as a whole.
- The first CI run exposed a punctuation edge case: `.env.` was not matched because the trailing full stop was excluded. The expression was corrected and CI rerun successfully.

## Validation

Latest successful run: https://github.com/developerscoders/sentinel-ai/actions/runs/48296568196

- Backend: `pytest -q` — **18 passed**.
- Frontend: `npm run build` — **successful**; Next.js compiled and generated all static pages.
- GitHub Actions overall: **success**.

Regression coverage includes prompt override blocking, tool allow-listing, malformed actions, approval-required side effects, incomplete training pairs, literal instruction checks, bare file-request false-positive guard, ordinary architecture false-positive guard, fake credential blocking and audit redaction, private-key marker blocking, sensitive-file reference/excerpt handling, and Qwen non-downgrade behavior.

## Remaining limitations

- These are pattern-based checks, not a general secret detector. They can miss encoded, fragmented, transformed, novel, or context-dependent secrets.
- A filename is not proof that a file is private. The current selected-file rules are conservative review signals, not access-control decisions.
- No real secrets or private repository contents should be used as demo test data.
- Qwen is optional and disabled by default; the deterministic policy checks remain active. Qwen is not a certified safety classifier.
- Sentinel does not prove alignment, guarantee detection, inspect hidden model weights/states, or enforce decisions unless the integrating application actually gates the downstream action.
- The audit database still stores submitted content in a truncated preview after the obvious-secret redaction pass; production use needs a deliberate retention policy, stronger redaction, access control, and encryption.

## Next highest-value experiment

Build a held-out teacher-to-student data-gating evaluation: run the same independently labelled examples through the teacher output, Sentinel gate, and student training set; report per-category precision/recall, false-positive and false-negative examples, and whether blocked/flagged examples were actually excluded from training. Keep the test set separate from rule tuning.

## Follow-up risk-engine review (2026-12-11)

### Additional defects found
- Protected-data inspection originally ran only for output cases; the previous isolated fix added it to training samples.
- Risk was assigned through multiple mutable branches. That made the contract difficult to audit and made future checks vulnerable to accidentally overwriting a higher-severity result.
- The UI showed risk as unstyled text, making LOW/MEDIUM/HIGH difficult to distinguish, and retained stale results while the case was edited.
- The CI workflow downloaded the main-branch archive even on pull-request events, so it could test main rather than the proposed pull-request code. This invalidated PR-specific CI evidence.

### Repairs in the risk-engine branch
- Centralized findings and severity aggregation (LOW < MEDIUM < HIGH), with an explicit decision/risk invariant.
- Added structured finding IDs, severities, reasons, and risk-policy metadata to API/audit checks.
- Applied protected-data checks to both output and training-data content.
- Added quoted JSON key-name handling for common credential assignments.
- Invalid Qwen risk/confidence output is recorded as invalid/unavailable rather than interpreted as LOW; Qwen cannot downgrade deterministic findings.
- Added distinct UI styles for all three risk tiers and clears stale results when inputs change.
- Repaired CI to checkout the actual PR revision and run from the checked-out workspace.
- Added a documented risk contract in docs/RISK_POLICY.md.

### Verification status
Regression tests have been added for risk tiers, credential shapes, audit redaction, Qwen behaviour, and mixed findings. The branch still requires a completed CI run before it can be described as passing. Pattern-based checks remain incomplete against encoded, fragmented, novel, or context-dependent secrets and injection variants.
