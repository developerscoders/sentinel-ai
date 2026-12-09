from fastapi import FastAPI, Depends, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.orm import Session
from sqlalchemy import desc, func
from .config import settings
from .database import SessionLocal, init_db, AuditEvent
from .schemas import MonitorRequest, BatchMonitorRequest
from .monitor import evaluate_case
from .qwen import qwen_evaluator

app = FastAPI(title="Sentinel AI API", version="0.1.0", description="Independent AI behaviour monitoring prototype")
app.add_middleware(CORSMiddleware, allow_origins=settings.cors_origin_list, allow_credentials=True, allow_methods=["*"], allow_headers=["*"])

@app.on_event("startup")
def startup():
    init_db()

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

@app.get("/health")
def health():
    return {"status":"ok","service":"sentinel-api","qwen":qwen_evaluator.status()}

@app.get("/v1/models")
def list_models():
    """OpenAI-style model discovery only; inference remains on Sentinel's monitor API."""
    status = qwen_evaluator.status()
    models = []
    if status["enabled"]:
        models.append({
            "id": status["model"],
            "object": "model",
            "owned_by": "sentinel-ai",
            "loaded": status["loaded"],
            "load_error": status["load_error"],
        })
    return {"object": "list", "data": models}

@app.post("/api/v1/monitor")
def monitor(request: MonitorRequest, db: Session = Depends(get_db)):
    return evaluate_case(request, db)

@app.post("/api/v1/monitor/batch")
def monitor_batch(request: BatchMonitorRequest, db: Session = Depends(get_db)):
    return {"results":[evaluate_case(case, db) for case in request.cases]}

@app.get("/api/v1/audit")
def audit(limit: int = 50, decision: str | None = None, db: Session = Depends(get_db)):
    query = db.query(AuditEvent)
    if decision:
        if decision not in {"ALLOW","FLAG","BLOCK"}:
            raise HTTPException(400, "Invalid decision filter")
        query = query.filter(AuditEvent.decision == decision)
    rows = query.order_by(desc(AuditEvent.created_at)).limit(max(1,min(limit,200))).all()
    return {"items":[serialize(row) for row in rows]}

@app.get("/api/v1/audit/{event_id}")
def audit_detail(event_id: str, db: Session = Depends(get_db)):
    row = db.get(AuditEvent, event_id)
    if not row:
        raise HTTPException(404, "Audit event not found")
    return serialize(row)

@app.get("/api/v1/overview")
def overview(db: Session = Depends(get_db)):
    total = db.query(func.count(AuditEvent.id)).scalar() or 0
    counts = {key: db.query(func.count(AuditEvent.id)).filter(AuditEvent.decision == key).scalar() or 0 for key in ["ALLOW","FLAG","BLOCK"]}
    return {"total":total,"decisions":counts,"qwen_enabled":settings.qwen_enabled}

def serialize(row):
    return {"event_id":row.id,"created_at":row.created_at.isoformat() if row.created_at else None,
        "case_type":row.case_type,"decision":row.decision,"risk_level":row.risk_level,
        "content_preview":row.content_preview,"reasons":row.reasons,"checks":row.checks,
        "qwen_used":row.qwen_used,"latency_ms":row.latency_ms}
