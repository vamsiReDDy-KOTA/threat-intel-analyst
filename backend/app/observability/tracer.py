import time
from typing import List, Dict, Any, Optional
from pydantic import BaseModel

class TraceStep(BaseModel):
    step_id: int
    timestamp: float
    stage: str # "DIRECT_INJECTION_CHECK", "INTENT_ROUTING", "ENTITY_RESOLUTION", "TOOL_EXECUTION", "INDIRECT_INJECTION_CHECK", "CONFIDENCE_SCORING", "RESPONSE_GENERATION"
    status: str # "SUCCESS", "BLOCKED", "WARN"
    details: str
    metadata: Optional[Dict[str, Any]] = None

class AgentTrace(BaseModel):
    trace_id: str
    user_query: str
    resolved_query: Optional[str] = None
    start_time: float
    end_time: Optional[float] = None
    latency_ms: float = 0.0
    tokens_estimated: int = 0
    steps: List[TraceStep] = []
    injection_prevented: bool = False
    tools_called: List[str] = []

class TraceLogger:
    def __init__(self, trace_id: str, user_query: str):
        self.trace = AgentTrace(
            trace_id=trace_id,
            user_query=user_query,
            start_time=time.time()
        )
        self._step_counter = 1

    def log_step(self, stage: str, status: str, details: str, metadata: Optional[Dict[str, Any]] = None):
        step = TraceStep(
            step_id=self._step_counter,
            timestamp=time.time(),
            stage=stage,
            status=status,
            details=details,
            metadata=metadata
        )
        self.trace.steps.append(step)
        self._step_counter += 1

    def finalize(self, response_text: str = "", default_tokens: Optional[int] = None, tokens: Optional[int] = None) -> AgentTrace:
        self.trace.end_time = time.time()
        self.trace.latency_ms = round((self.trace.end_time - self.trace.start_time) * 1000, 2)
        
        tok = tokens or default_tokens
        if tok is not None:
            self.trace.tokens_estimated = tok
        else:
            # Dynamic token calculation: approx 4 chars per token + step overhead
            total_chars = len(self.trace.user_query) + len(self.trace.resolved_query or "") + len(response_text)
            step_overhead = len(self.trace.steps) * 18
            self.trace.tokens_estimated = int(total_chars / 3.8) + step_overhead + 42

        return self.trace
