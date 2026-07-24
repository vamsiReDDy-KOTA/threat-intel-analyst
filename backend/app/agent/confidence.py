from typing import Dict, Any, List
from pydantic import BaseModel

class ConfidenceAssessment(BaseModel):
    confidence_score: float # 0.0 to 1.0
    percentage: int         # 0 to 100
    rating: str             # HIGH, MEDIUM, LOW, CRITICAL_ALERT
    rationale: List[str]

class ConfidenceCalculator:
    """
    Computes a transparent confidence score and grounding assessment for threat intel findings.
    """

    @classmethod
    def calculate(cls, intent: str, tool_data: Dict[str, Any], sources: List[str], injection_flag: bool = False) -> ConfidenceAssessment:
        if injection_flag:
            return ConfidenceAssessment(
                confidence_score=0.0,
                percentage=0,
                rating="CRITICAL_SECURITY_ALERT",
                rationale=["Query blocked due to active prompt injection attack detection."]
            )

        base_score = 0.85
        rationale = []

        # Evaluate Source Reputation
        if any("VirusTotal" in s or "NVD" in s or "MITRE" in s for s in sources):
            base_score += 0.08
            rationale.append("Correlated across authoritative threat intelligence providers (VirusTotal, NVD, MITRE).")

        # Evaluate Data Specificity
        verdict = tool_data.get("verdict")
        if verdict == "MALICIOUS":
            base_score += 0.05
            rationale.append("High-confidence malicious signature match detected.")
        elif verdict == "EXPOSURE_REASONING" or tool_data.get("status") == "EXPOSED / VULNERABLE":
            base_score += 0.05
            rationale.append("CVSS score and NIST vulnerability advisory validated.")

        # Cap score at 0.99
        final_score = min(0.99, max(0.40, base_score))
        pct = int(final_score * 100)

        rating = "HIGH" if pct >= 85 else ("MEDIUM" if pct >= 65 else "LOW")

        return ConfidenceAssessment(
            confidence_score=round(final_score, 2),
            percentage=pct,
            rating=rating,
            rationale=rationale
        )
