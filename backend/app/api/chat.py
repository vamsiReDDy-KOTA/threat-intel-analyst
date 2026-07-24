from fastapi import APIRouter, HTTPException
from pydantic import BaseModel
from typing import Dict, Any, Optional
from backend.app.agent.orchestrator import AgentOrchestrator

router = APIRouter()

# Global agent instance per server process
agent_instance = AgentOrchestrator()

class ChatRequest(BaseModel):
    message: str
    reset_memory: Optional[bool] = False

@router.post("/chat")
async def chat_endpoint(request: ChatRequest):
    if not request.message or not request.message.strip():
        raise HTTPException(status_code=400, detail="Query message cannot be empty.")

    if request.reset_memory:
        global agent_instance
        agent_instance = AgentOrchestrator()

    response_payload, trace = await agent_instance.process_query(request.message)

    return {
        "status": "success",
        "response": response_payload,
        "trace": trace.dict()
    }

@router.post("/reset")
async def reset_context():
    global agent_instance
    agent_instance = AgentOrchestrator()
    return {"status": "success", "message": "Conversational context memory reset."}
