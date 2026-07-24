import re
from typing import Dict, Any, List, Optional
from pydantic import BaseModel

class ConversationTurn(BaseModel):
    user_query: str
    intent: str
    target_entity: Optional[str] = None
    entity_type: Optional[str] = None
    response_summary: str
    tool_data: Optional[Dict[str, Any]] = None

class ContextMemory:
    """
    Manages multi-turn conversation memory, active entity stack, and anaphora/pronoun resolution.
    Resolves queries like "and what's its ASN?", "pivot from that IP", or "is it malicious?".
    """

    PRONOUNS = ["it", "its", "that", "this", "the ip", "that domain", "that hash", "that actor", "that software"]

    def __init__(self, max_turns: int = 10):
        self.turns: List[ConversationTurn] = []
        self.last_active_entity: Optional[str] = None
        self.last_entity_type: Optional[str] = None
        self.entity_history: List[Dict[str, str]] = []

    def record_turn(self, user_query: str, intent: str, response_summary: str, target_entity: Optional[str] = None, entity_type: Optional[str] = None, tool_data: Optional[Dict[str, Any]] = None):
        if target_entity:
            self.last_active_entity = target_entity
            self.last_entity_type = entity_type
            self.entity_history.append({"entity": target_entity, "type": entity_type or "unknown"})

        turn = ConversationTurn(
            user_query=user_query,
            intent=intent,
            target_entity=target_entity,
            entity_type=entity_type,
            response_summary=response_summary,
            tool_data=tool_data
        )
        self.turns.append(turn)

    def resolve_reference(self, text: str) -> Tuple[str, bool, Optional[str]]:
        """
        Detects if query contains ambiguous pronouns/references and substitutes the target entity from memory.
        Returns:
            resolved_text (str)
            was_resolved (bool)
            referenced_entity (Optional[str])
        """
        lower_text = text.lower()
        contains_reference = any(re.search(r'\b' + re.escape(p) + r'\b', lower_text) for p in self.PRONOUNS)

        if contains_reference and self.last_active_entity:
            # Substitute references
            resolved_text = text
            # Substitute "its", "it", "that ip", etc. with explicit entity
            for pronoun in ["that ip to", "that ip", "its", "it", "that domain", "that hash"]:
                pattern = re.compile(r'\b' + re.escape(pronoun) + r'\b', re.IGNORECASE)
                if pattern.search(resolved_text):
                    resolved_text = pattern.sub(f"entity '{self.last_active_entity}'", resolved_text, count=1)
                    break
            
            return resolved_text, True, self.last_active_entity

        return text, False, None
