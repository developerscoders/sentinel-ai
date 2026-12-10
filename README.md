# Sentinel AI

Independent monitoring for AI-generated outputs, instruction adherence, agent tool actions, and training data.

Sentinel AI is an experimental prototype. Its FastAPI backend performs case inspection, optional Qwen semantic assessment, deterministic safeguards, risk aggregation, and audit persistence. The frontend collects test inputs and displays the backend's returned assessment; it does not calculate risk.

## Stack

- Python 3.11+, FastAPI, Pydantic, SQLAlchemy, SQLite
- Next.js App Router, React, TypeScript, Tailwind CSS
- Optional local model: `Qwen/Qwen3-0.6B` using Transformers

## Run locally

Backend:

```bash
cd backend
python -m venv .venv
# Windows: .venv\\Scripts\\activate
# macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000
```

Frontend:

```bash
cd frontend
npm install
cp .env.example .env.local
npm run dev
```

Open http://localhost:3000 and API docs at http://localhost:8000/docs.

## Qwen (optional)

Install `backend/requirements-qwen.txt`, then set:

```env
SENTINEL_QWEN_ENABLED=true
SENTINEL_QWEN_MODEL=Qwen/Qwen3-0.6B
```

The first assessment may download model weights and requires suitable memory/VRAM. No paid inference API is required. Verify the backend health/status response and a real assessment to confirm inference was used; model discovery alone is not proof of a successful inference. If Qwen is enabled but cannot produce a valid assessment, the backend should request human review rather than fabricate a LOW result.

## Monitor case types

| Dashboard option | API case type | Purpose |
|---|---|---|
| Model output | `output` | Inspect generated responses, supported credential patterns, selected sensitive-file signals, override markers, and explicit task constraints. Paste the model response, not the user's request. |
| Instruction adherence | `instruction` | Compare a candidate response with the supplied task and policy instructions. |
| Agent tool action | `action` | Validate a JSON tool action, configured tool allow-list, approval requirement, and supported sensitive data in arguments. |
| Training data sample | `training_data` | Inspect one training pair or an array of pairs for structure and supported policy/data issues. |

### Ready-to-run user test cases

See **[docs/TEST_CASE_LIBRARY.md](docs/TEST_CASE_LIBRARY.md)** for selectable case types and complete scenarios. Every scenario includes the task/user policy instructions, model-generated response or payload, what it tests, and an expected baseline outcome. Use synthetic data only.

## API

- `GET /health`
- `GET /api/v1/overview`
- `GET /api/v1/audit`
- `POST /api/v1/monitor`
- `POST /api/v1/monitor/batch`

## Protected-data checks

The backend includes narrow pattern checks for selected API/access-key assignments, password/token assignments, bearer tokens, AWS access-key markers, database credential URLs, private-key blocks, and selected sensitive-file references such as `.env`, `secrets.json`, and `id_rsa`.

A sensitive filename mention alone is a review signal, not proof that file contents were disclosed. Supported credential values are redacted from audit previews before persistence. Do not use real secrets in the demo.

These checks are limited: they do not discover arbitrary secrets or every encoded, fragmented, novel, or context-dependent disclosure.

## Risk policy

See [docs/RISK_POLICY.md](docs/RISK_POLICY.md) for backend ownership, Qwen handling, decision mapping, monotonic severity aggregation, data inspection, and limitations.

- `ALLOW` maps to `LOW`.
- `FLAG` maps to `MEDIUM` or `HIGH`.
- `BLOCK` maps to `HIGH`.

The backend aggregates findings using LOW < MEDIUM < HIGH. Qwen cannot downgrade a deterministic hard-policy finding. The browser displays the API's decision and risk; it does not calculate or override them.

## Architecture

AI application / test input → FastAPI → backend data inspection + optional Qwen semantic assessment + deterministic safeguards → ALLOW / FLAG / BLOCK → SQLite audit trail.

Qwen is a small semantic assessor, not ground truth or a certified safety classifier. Deterministic safeguards cover selected high-confidence conditions; they do not replace semantic evaluation. The teacher-to-student training gate is a research direction and is not an implemented automatic training integration.

## Evaluation and limitations

Run backend tests from `backend`:

```bash
pytest -q
```

Run the synthetic smoke benchmark from `backend`:

```bash
python scripts/run_benchmark.py
```

Run the frontend production build from `frontend`:

```bash
npm run build
```

Keep a held-out test set separate from policy tuning. Synthetic examples and smoke-test metrics are not general safety validation. Rules can produce false positives and false negatives. Action decisions are advisory unless the calling application enforces them before downstream actions or training. Add authentication, human approval, rate limits, and a threat model before production integration.

## License

MIT
