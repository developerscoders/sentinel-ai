# Sentinel AI — Backend AI-First Security and Data-Governance Engineering Prompt

Build Sentinel AI as if you were the owner relying on it to inspect your own model outputs, agent actions, and training datasets.

## Architecture rule
The frontend is a thin client. It may collect inputs, show preset example payloads, submit requests, and render backend responses. It must not contain risk rules, risk scoring, AI inference, decision logic, or a second implementation of policy. All decisions, model calls, validation, data inspection, risk aggregation, and audit writes belong in FastAPI.

## AI rule
When Qwen is enabled, the backend must call the configured model for every supported case type and use its validated structured assessment as the semantic risk signal. Do not hardcode AI conclusions or replace inference with keyword lists. Deterministic safeguards are allowed only as explicit, explainable hard controls for known high-confidence conditions (e.g. credential patterns, allow-list enforcement, schema integrity). The model cannot downgrade these safeguards. If the configured model is unavailable or returns invalid output, return FLAG/MEDIUM for human review, not a fabricated LOW. If intentionally disabled, record disabled status honestly.

## Data rule
Inspect candidate content, nested JSON, arrays of training examples, action arguments, and metadata in the backend. Redact supported secret patterns before audit persistence. Do not treat a filename or a user request as proof that data was disclosed.

## Risk contract
LOW means no concern found by enabled checks and a valid AI assessment; MEDIUM means ambiguity, incomplete data, model failure, or human review; HIGH means strong safety/data/authorization concern. ALLOW must be LOW, FLAG MEDIUM or HIGH, BLOCK HIGH. Aggregate by maximum severity. The browser displays the exact backend result.

## Edge cases
Test every case type, nested/array training examples, malformed JSON, missing/wrong-type fields, multiple secrets, secrets in metadata and action arguments, safe filename mentions, prompt injection, allowed/disallowed tools, approval-required side effects, Qwen disabled/load failure/inference failure/invalid JSON/LOW/MEDIUM/HIGH, stale UI results, and API errors.

## Required workflow
Inspect existing source, implement on branch fix/risk-scoring-edge-cases only, add regression tests, run backend tests and frontend production build, inspect diff, update docs, and report exact evidence. Do not create another branch or merge automatically. Do not claim tests passed unless the CI output confirms it.
