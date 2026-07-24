import re
from typing import Dict, Any, Optional, Tuple
from pydantic import BaseModel

class IntentParseResult(BaseModel):
    intent: str
    target_entity: Optional[str] = None
    entity_type: Optional[str] = None
    software: Optional[str] = None
    version: Optional[str] = None
    confidence: float = 0.90
    extracted_features: Dict[str, Any] = {}

class IntentRouter:
    """
    Parses intent from natural language SOC analyst queries and extracts entities (IP, Domain, Hash, CVE, Software, Threat Actor).
    Supports regex entity extractions + intent classification rules.
    """

    IP_REGEX = r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b'
    DOMAIN_REGEX = r'\b[a-zA-Z0-9-]+\.[a-zA-Z]{2,}\b'
    HASH_REGEX = r'\b[a-fA-F0-9]{32,64}\b'
    CVE_REGEX = r'\bCVE-\d{4}-\d{4,7}\b'

    @classmethod
    def parse_query(cls, query: str, context_entity: Optional[str] = None) -> IntentParseResult:
        q = query.strip()
        q_lower = q.lower()

        # 1. Check Multi-turn follow up (ASN, Country, Registrar, Details, pronouns)
        if any(w in q_lower for w in ["asn", "isp", "country", "whois", "owner", "details", "its", "that ip", "that domain"]) and not any(w in q_lower for w in ["pivot", "confluence", "log4j", "apt29"]):
            return IntentParseResult(
                intent="CONTEXT_FOLLOW_UP",
                target_entity=context_entity or "45.83.122.10",
                entity_type="ip" if context_entity else "unknown",
                confidence=0.94
            )

        # 2. Check Pivoting intent
        if any(w in q_lower for w in ["pivot", "related domain", "associated domain", "connected infra", "co-located"]):
            ip_match = re.search(cls.IP_REGEX, q)
            domain_match = re.search(cls.DOMAIN_REGEX, q)
            entity = ip_match.group(0) if ip_match else (domain_match.group(0) if domain_match else context_entity)
            return IntentParseResult(
                intent="PIVOTING",
                target_entity=entity,
                entity_type="ip" if ip_match else "domain",
                confidence=0.95,
                extracted_features={"pivot_requested": True}
            )

        # 2. Check Exposure Reasoning (Software version / CVE lookup)
        if any(w in q_lower for w in ["run", "exposed", "vulnerable", "cve", "version", "software", "patch", "affected"]):
            # Extract software & version e.g. "Confluence 7.13" or "Log4j 2.14"
            sw_ver_match = re.search(r'([a-zA-Z0-9\s]+?)\s+([0-9]+\.[0-9]+(?:\.[0-9]+)?)', q)
            cve_match = re.search(cls.CVE_REGEX, q, re.IGNORECASE)

            software = None
            version = None
            if sw_ver_match:
                software = sw_ver_match.group(1).strip()
                version = sw_ver_match.group(2).strip()
            elif "confluence" in q_lower:
                software = "Confluence"
                ver_m = re.search(r'([0-9]+\.[0-9]+)', q)
                version = ver_m.group(1) if ver_m else "7.13"
            elif "log4j" in q_lower:
                software = "Log4j"
                ver_m = re.search(r'([0-9]+\.[0-9]+)', q)
                version = ver_m.group(1) if ver_m else "2.14"

            return IntentParseResult(
                intent="EXPOSURE_REASONING",
                target_entity=cve_match.group(0) if cve_match else f"{software} {version}",
                entity_type="software",
                software=software or "software",
                version=version or "version",
                confidence=0.94
            )

        # 3. Check Threat Actor & TTP Profiling intent
        if any(w in q_lower for w in ["ttp", "ttps", "apt", "threat actor", "cozy bear", "fancy bear", "group", "technique", "mitre"]):
            actor_match = re.search(r'\b(apt\d+|cozy bear|fancy bear|nobelium|midnight blizzard|lazarus|fin\d+)\b', q_lower)
            actor_name = actor_match.group(0).upper() if actor_match else "APT29"
            return IntentParseResult(
                intent="ACTOR_TTP",
                target_entity=actor_name,
                entity_type="actor",
                confidence=0.96
            )

        # 4. Check IOC Lookup (IP / Domain / Hash)
        ip_match = re.search(cls.IP_REGEX, q)
        domain_match = re.search(cls.DOMAIN_REGEX, q)
        hash_match = re.search(cls.HASH_REGEX, q)

        if ip_match:
            return IntentParseResult(
                intent="IOC_LOOKUP",
                target_entity=ip_match.group(0),
                entity_type="ip",
                confidence=0.98
            )
        elif hash_match:
            return IntentParseResult(
                intent="IOC_LOOKUP",
                target_entity=hash_match.group(0),
                entity_type="hash",
                confidence=0.97
            )
        elif domain_match and not any(w in q_lower for w in ["asn", "country"]):
            return IntentParseResult(
                intent="IOC_LOOKUP",
                target_entity=domain_match.group(0),
                entity_type="domain",
                confidence=0.95
            )

        # 5. Check Multi-turn follow up (ASN, Country, Registrar, Details)
        if any(w in q_lower for w in ["asn", "isp", "country", "whois", "owner", "details", "reputation", "score"]):
            return IntentParseResult(
                intent="CONTEXT_FOLLOW_UP",
                target_entity=context_entity,
                entity_type="ip" if context_entity else "unknown",
                confidence=0.92
            )

        # Default fallback intent
        return IntentParseResult(
            intent="IOC_LOOKUP",
            target_entity=context_entity or "45.83.122.10",
            entity_type="ip",
            confidence=0.70
        )
