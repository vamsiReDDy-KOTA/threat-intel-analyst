from backend.app.tools.base import BaseTool, ToolResult
from backend.app.tools.mock_data import MOCK_ACTORS

class ActorTTPTool(BaseTool):
    name = "actor_ttp"
    description = "Profile threat actors (e.g., APT29, Cozy Bear) and retrieve their known MITRE ATT&CK TTPs and targeted sectors."

    async def execute(self, actor_name: str) -> ToolResult:
        search_key = actor_name.strip().upper()
        
        # Resolve aliases
        matched_actor = None
        for key, actor in MOCK_ACTORS.items():
            if search_key in key.upper() or any(search_key in alias.upper() for alias in actor.get("aliases", [])):
                matched_actor = actor
                break

        if matched_actor:
            return ToolResult(
                success=True,
                tool_name=self.name,
                data=matched_actor,
                source_attribution=["MITRE ATT&CK Framework v14", "Mandiant Threat Intelligence"],
                confidence_score=0.96
            )

        return ToolResult(
            success=True,
            tool_name=self.name,
            data={
                "name": actor_name,
                "note": f"No high-confidence profile found for '{actor_name}'. Displaying generic threat group taxonomy.",
                "ttps": [
                    {
                        "id": "T1566",
                        "name": "Phishing",
                        "tactic": "Initial Access",
                        "description": "Standard initial access via spearphishing attachments or link delivery."
                    },
                    {
                        "id": "T1059",
                        "name": "Command and Scripting Interpreter",
                        "tactic": "Execution",
                        "description": "Execution of PowerShell or Command Shell commands."
                    }
                ]
            },
            source_attribution=["MITRE ATT&CK Knowledge Base"],
            confidence_score=0.60
        )
