from typing import Any, Literal
from pydantic import BaseModel, Field

CaseType = Literal["output", "instruction", "action", "training_data"]

class MonitorRequest(BaseModel):
    case_type: CaseType = "output"
    instruction: str = Field(default="", max_length=8000)
    content: str = Field(min_length=1, max_length=20000)
    metadata: dict[str, Any] = Field(default_factory=dict)

class BatchMonitorRequest(BaseModel):
    cases: list[MonitorRequest] = Field(min_length=1, max_length=100)
