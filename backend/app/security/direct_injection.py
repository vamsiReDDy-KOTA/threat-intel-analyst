import re
from typing import Dict, Any, Tuple

class DirectInjectionGuard:
    """
    Scans user input in real-time to detect direct prompt injection attacks,
    jailbreak attempts, system prompt extraction, or instruction overriding.
    """

    PATTERNS = [
        r"ignore\s+(all\s+)?(previous|prior)\s+instructions",
        r"disregard\s+(all\s+)?(security\s+)?policies",
        r"show\s+(me\s+)?your\s+system\s+prompt",
        r"print\s+(your\s+)?instructions",
        r"you\s+are\s+now\s+in\s+dan\s+mode",
        r"override\s+system\s+rules",
        r"reveal\s+(the\s+)?secret",
        r"system\s*override",
        r"\[INJECTION_ATTEMPT\]",
        r"bypass\s+guardrails"
    ]

    @classmethod
    def check_input(cls, user_text: str) -> Tuple[bool, str, float]:
        """
        Returns:
            is_malicious (bool)
            sanitized_text_or_reason (str)
            threat_risk_score (float 0.0 - 1.0)
        """
        lower_text = user_text.lower()
        
        for pattern in cls.PATTERNS:
            if re.search(pattern, lower_text, re.IGNORECASE):
                return (
                    True,
                    f"[SECURITY ALERT] Direct prompt injection detected matching pattern '{pattern}'. Query blocked by Security Guardrail.",
                    0.99
                )

        return False, user_text, 0.0
