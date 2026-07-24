from typing import Any, Dict, List, Optional
from pydantic import BaseModel

class ToolResult(BaseModel):
    success: bool
    tool_name: str
    data: Dict[str, Any]
    source_attribution: List[str]
    raw_response: Optional[Dict[str, Any]] = None
    error_message: Optional[str] = None
    confidence_score: float = 0.0

class BaseTool:
    name: str = "base_tool"
    description: str = "Base Threat Intelligence Tool"

    async def execute(self, **kwargs) -> ToolResult:
        raise NotImplementedError("Subclasses must implement execute()")
