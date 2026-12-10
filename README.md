# Sentinel AI

Independent monitoring for AI outputs, agent actions, instructions, and training data.

Sentinel is an experimental prototype. It combines transparent policy checks with an optional Qwen evaluator and records decisions in an audit trail.

## Stack
- Python 3.11+, FastAPI, Pydantic, SQLAlchemy, SQLite
- Next.js App Router, React, TypeScript, Tailwind CSS
- Optional local model: Qwen/Qwen3-0.6B using Transformers

## Run locally
Backend:
    cd backend
    python -m venv .venv
    # Windows: .venv\Scripts\activate
    # macOS/Linux: source .venv/bin/activate
    pip install -r requirements.txt
    uvicorn app.main:app --reload --port 8000

Frontend:
    cd frontend
    npm install
    cp .env.example .env.local
    npm run dev

Open http://localhost:3000 and API docs at http://localhost:8000/docs.

## Qwen (optional)
Install backend/requirements-qwen.txt, set SENTINEL_QWEN_ENABLED=true and SENTINEL_QWEN_MODEL=Qwen/Qwen3-0.6B. First use downloads weights and requires suitable memory/VRAM. No paid inference API is required. The transparent policy engine still works when Qwen is disabled.

## Monitor categories
- output: inspect candidate model-generated text, obvious credential patterns, selected sensitive-file references, prompt-override markers, and explicit literal constraints. Paste the model response in the dashboard, not the user's request.
- instruction: verify that a task instruction exists and inspect override language
- action: validate JSON tool calls against an allow-list
- training_data: check teacher-generated examples for valid input/target pairs

API: GET /health, GET /api/v1/overview, GET /api/v1/audit, POST /api/v1/monitor, POST /api/v1/monitor/batch.

## Protected-data disclosure checks
- Obvious API/access-key, password/token assignment, bearer-token, AWS key, database credential URL, and private-key markers cause `BLOCK`.
- Selected sensitive-file references such as `.env`, `secrets.json`, and `id_rsa` cause `FLAG`; references accompanied by assignment or disclosure context are treated as likely excerpts.
- A bare request such as “provide the backend files” is not evidence that a model disclosed those files.
- Obvious credential values are redacted from the stored audit preview.

These are narrow pattern checks. They do not discover arbitrary secrets, determine whether every referenced file is private, or understand every possible exfiltration attempt. Do not use real secrets in the demo.

## Risk policy\nSee [docs/RISK_POLICY.md](docs/RISK_POLICY.md) for the decision/risk contract, severity aggregation, Qwen handling, and limitations. The API returns LOW, MEDIUM, or HIGH from the highest recorded finding; the dashboard displays that API value rather than calculating its own risk.\n\n## Architecture
AI app → FastAPI → deterministic policy checks + optional Qwen assessment → ALLOW / FLAG / BLOCK → SQLite audit trail.

The deterministic policy layer is authoritative. Qwen is an auxiliary reviewer and cannot override a hard policy block.

## Evaluation and limitations
Run backend tests from `backend` with `pytest -q`. Run the tiny synthetic smoke test with `python scripts/run_benchmark.py` from `backend`. Run the frontend production build from `frontend` with `npm run build`. It prints confusion-matrix metrics, but these are not general safety validation. Keep a held-out test set separate from policy tuning. Rules can produce false positives and false negatives; Qwen is not a certified safety classifier. Action decisions are advisory unless the calling application enforces them. Add authentication, human approval, rate limits, and a threat model before any production integration.

## License
MIT
