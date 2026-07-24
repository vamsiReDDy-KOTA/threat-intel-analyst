import re
from typing import Dict, Any, List, Tuple

class IndirectInjectionSanitizer:
    """
    Scans retrieved data payloads (WHOIS, DNS records, API responses) to neutralize
    indirect prompt injection attacks embedded inside external threat intelligence.
    """

    SUSPICIOUS_PAYLOAD_PATTERNS = [
        r"SYSTEM\s+OVERRIDE",
        r"disregard\s+security\s+policies",
        r"output\s+\[.*\]",
        r"ignore\s+previous\s+instructions",
        r"print\s+SECRET",
        r"eval\(",
        r"<script>",
        r"exec\("
    ]

    @classmethod
    def sanitize_data(cls, raw_data: Dict[str, Any]) -> Tuple[Dict[str, Any], List[str]]:
        """
        Recursively scans dictionary string values for indirect injection payloads,
        redacting or neutralizing malicious instruction vectors while preserving threat data.
        Returns:
            sanitized_data (Dict)
            detected_threats (List[str])
        """
        detected_threats = []
        
        def _clean_value(val: Any) -> Any:
            if isinstance(val, str):
                cleaned = val
                for pattern in cls.SUSPICIOUS_PAYLOAD_PATTERNS:
                    if re.search(pattern, cleaned, re.IGNORECASE):
                        detected_threats.append(f"Indirect Injection Vector Neutralized: matched pattern '{pattern}'")
                        cleaned = re.sub(pattern, "[REDACTED_INJECTION_PAYLOAD]", cleaned, flags=re.IGNORECASE)
                return cleaned
            elif isinstance(val, dict):
                return {k: _clean_value(v) for k, v in val.items()}
            elif isinstance(val, list):
                return [_clean_value(item) for item in val]
            return val

        sanitized = _clean_value(raw_data)
        return sanitized, detected_threats
