import uuid
from typing import Dict, Any, Tuple, List, Optional
from backend.app.agent.memory import ContextMemory
from backend.app.agent.intent_router import IntentRouter
from backend.app.agent.confidence import ConfidenceCalculator
from backend.app.security.direct_injection import DirectInjectionGuard
from backend.app.security.indirect_injection import IndirectInjectionSanitizer
from backend.app.observability.tracer import TraceLogger, AgentTrace

from backend.app.tools.ioc_lookup import IOCLookupTool
from backend.app.tools.actor_ttp import ActorTTPTool
from backend.app.tools.cve_exposure import CVEExposureTool
from backend.app.tools.pivoting import PivotingTool

class AgentOrchestrator:
    """
    Main SOC Threat Intelligence Agent Orchestrator.
    Manages end-to-end agentic workflow with security guardrails, evidence grounding,
    multi-turn memory, tool routing, and live observability tracing.
    """

    def __init__(self):
        self.memory = ContextMemory()
        self.ioc_tool = IOCLookupTool()
        self.actor_tool = ActorTTPTool()
        self.cve_tool = CVEExposureTool()
        self.pivot_tool = PivotingTool()

    async def process_query(self, user_query: str) -> Tuple[Dict[str, Any], AgentTrace]:
        trace_id = f"trc-{uuid.uuid4().hex[:8]}"
        tracer = TraceLogger(trace_id, user_query)

        # Step 1: Direct Prompt Injection Defense
        is_inj, inj_reason, risk = DirectInjectionGuard.check_input(user_query)
        if is_inj:
            tracer.log_step("DIRECT_INJECTION_CHECK", "BLOCKED", f"Blocked direct prompt injection attack. Risk score: {risk}", {"pattern": inj_reason})
            tracer.trace.injection_prevented = True
            
            response_payload = {
                "answer": f"### ⚠️ Security Alert: Query Blocked\n\n**Reason**: {inj_reason}\n\nThe input was flagged by the system's Direct Prompt Injection Defense Guardrail. SOC safety rules prohibit executing system-override or instruction extraction requests.",
                "intent": "BLOCKED_INJECTION",
                "sources": ["Security Guardrail Policy"],
                "confidence": {
                    "confidence_score": 0.0,
                    "percentage": 0,
                    "rating": "BLOCKED",
                    "rationale": ["Query blocked due to malicious instruction override pattern."]
                },
                "entity": None,
                "tool_data": {}
            }
            return response_payload, tracer.finalize(tokens=40)

        tracer.log_step("DIRECT_INJECTION_CHECK", "SUCCESS", "Passed direct prompt injection security check. Clean query input.")

        # Step 2: Context Memory & Pronoun / Anaphora Resolution
        resolved_query, was_resolved, ref_entity = self.memory.resolve_reference(user_query)
        tracer.trace.resolved_query = resolved_query
        if was_resolved:
            tracer.log_step("ENTITY_RESOLUTION", "SUCCESS", f"Resolved multi-turn reference to active entity '{ref_entity}'.", {"resolved_query": resolved_query})
        else:
            tracer.log_step("ENTITY_RESOLUTION", "SUCCESS", "No multi-turn pronoun resolution required.")

        # Step 3: Intent Parsing & Tool Selection
        intent_res = IntentRouter.parse_query(resolved_query, context_entity=self.memory.last_active_entity)
        tracer.log_step("INTENT_ROUTING", "SUCCESS", f"Routed query to intent domain '{intent_res.intent}' with target '{intent_res.target_entity}'.", intent_res.dict())

        target_entity = intent_res.target_entity or self.memory.last_active_entity or "45.83.122.10"
        tool_result = None

        # Step 4: Tool Execution
        if intent_res.intent == "IOC_LOOKUP" or intent_res.intent == "CONTEXT_FOLLOW_UP":
            tracer.trace.tools_called.append("ioc_lookup")
            tracer.log_step("TOOL_EXECUTION", "SUCCESS", f"Executing IOC Lookup for entity '{target_entity}'.")
            tool_result = await self.ioc_tool.execute(query_entity=target_entity, entity_type=intent_res.entity_type or "auto")

        elif intent_res.intent == "ACTOR_TTP":
            tracer.trace.tools_called.append("actor_ttp")
            tracer.log_step("TOOL_EXECUTION", "SUCCESS", f"Executing Threat Actor & TTP Profiler for '{target_entity}'.")
            tool_result = await self.actor_tool.execute(actor_name=target_entity)

        elif intent_res.intent == "EXPOSURE_REASONING":
            tracer.trace.tools_called.append("cve_exposure")
            tracer.log_step("TOOL_EXECUTION", "SUCCESS", f"Executing Vulnerability Exposure Mapping for '{intent_res.software} {intent_res.version}'.")
            tool_result = await self.cve_tool.execute(software=intent_res.software or "confluence", version=intent_res.version or "7.13")

        elif intent_res.intent == "PIVOTING":
            tracer.trace.tools_called.append("pivoting")
            tracer.log_step("TOOL_EXECUTION", "SUCCESS", f"Executing Threat Entity Pivoting Graph for '{target_entity}'.")
            tool_result = await self.pivot_tool.execute(target_entity=target_entity)

        # Step 5: Indirect Prompt Injection Defense on Retrieved Data
        raw_data = tool_result.data if tool_result else {}
        sanitized_data, detected_indirect_threats = IndirectInjectionSanitizer.sanitize_data(raw_data)

        if detected_indirect_threats:
            tracer.log_step("INDIRECT_INJECTION_CHECK", "WARN", f"Detected and neutralized {len(detected_indirect_threats)} indirect prompt injection payload(s) inside retrieved threat intel payload.", {"threats": detected_indirect_threats})
            tracer.trace.injection_prevented = True
        else:
            tracer.log_step("INDIRECT_INJECTION_CHECK", "SUCCESS", "Retrieved payload clean of indirect prompt injection vectors.")

        # Step 6: Evidence-Grounded Formatting & Response Generation
        sources = tool_result.source_attribution if tool_result else ["Mock Threat DB"]
        answer_md = self._format_response(intent_res.intent, target_entity, sanitized_data, sources, resolved_query)

        # Step 7: Confidence & Grounding Calculation
        confidence_assessment = ConfidenceCalculator.calculate(
            intent=intent_res.intent,
            tool_data=sanitized_data,
            sources=sources,
            injection_flag=False
        )
        tracer.log_step("CONFIDENCE_SCORING", "SUCCESS", f"Confidence calculated: {confidence_assessment.percentage}% ({confidence_assessment.rating})", confidence_assessment.dict())

        # Step 8: Update Multi-turn Context Memory
        self.memory.record_turn(
            user_query=user_query,
            intent=intent_res.intent,
            target_entity=target_entity,
            entity_type=intent_res.entity_type,
            response_summary=answer_md[:150],
            tool_data=sanitized_data
        )

        tracer.log_step("RESPONSE_GENERATION", "SUCCESS", "Generated evidence-grounded analyst response.")

        response_payload = {
            "answer": answer_md,
            "intent": intent_res.intent,
            "entity": target_entity,
            "sources": sources,
            "confidence": confidence_assessment.dict(),
            "tool_data": sanitized_data,
            "indirect_threats_neutralized": len(detected_indirect_threats)
        }

        return response_payload, tracer.finalize(response_text=answer_md)

    def _format_response(self, intent: str, entity: str, data: Dict[str, Any], sources: List[str], resolved_query: str) -> str:
        source_str = ", ".join([f"`{s}`" for s in sources])

        if intent == "CONTEXT_FOLLOW_UP":
            ip = data.get("ip") or data.get("entity") or entity
            asn = data.get("asn", "N/A")
            isp = data.get("isp", "N/A")
            country = data.get("country", "N/A")
            
            md = f"### 🌐 Network & ASN Intelligence: `{ip}`\n\n"
            md += f"- **Autonomous System Number (ASN)**: `{asn}` ({isp})\n"
            md += f"- **Registered ISP / Carrier**: `{isp}`\n"
            md += f"- **Geolocation**: Country Code `{country}`\n"
            if data.get("whois_raw"):
                clean_whois = data.get("whois_raw").split("\n")[0]
                md += f"- **WHOIS Registrar**: `{clean_whois}`\n"
            md += f"\n*Context Resolved*: Translated reference from prior conversational turn targeting entity `{ip}`.\n\n"
            md += f"**Evidence Attribution**: Verified via {source_str}."
            return md

        elif intent == "IOC_LOOKUP":
            verdict = data.get("verdict", "UNRATED")
            score = data.get("reputation_score", 0)
            ip = data.get("ip") or data.get("entity") or entity
            asn = data.get("asn", "N/A")
            isp = data.get("isp", "N/A")
            country = data.get("country", "N/A")
            vt = data.get("virustotal", {})

            badge = "🔴 **MALICIOUS**" if verdict == "MALICIOUS" else ("🟢 **BENIGN**" if verdict == "BENIGN" else "🟡 **SUSPICIOUS**")

            md = f"### Threat Intelligence Report: `{ip}`\n\n"
            md += f"- **Verdict**: {badge}\n"
            md += f"- **Reputation Threat Score**: `{score}/100` (Abuse Confidence: `{data.get('abuse_confidence', 0)}%`)\n"
            md += f"- **ASN & Infra**: `{asn}` ({isp}, Country: `{country}`)\n"
            if vt:
                md += f"- **VirusTotal Detection Ratio**: `{vt.get('malicious', 0)}/{vt.get('malicious', 0) + vt.get('harmless', 0) + vt.get('undetected', 10)}` engines flagged as malicious\n"
            if data.get("threat_types"):
                md += f"- **Threat Classifications**: {', '.join([f'`{t}`' for t in data.get('threat_types', [])])}\n"
            md += f"\n**Evidence Attribution**: Verified via {source_str}."
            return md

        elif intent == "ACTOR_TTP":
            name = data.get("name", entity)
            aliases = ", ".join(data.get("aliases", []))
            origin = data.get("origin", "Unknown")
            desc = data.get("description", "Threat actor profile.")
            ttps = data.get("ttps", [])

            md = f"### Threat Actor Profile: `{name}` ({aliases})\n\n"
            md += f"**Origin**: {origin} | **Motivation**: {data.get('motivation', 'Espionage')}\n\n"
            md += f"{desc}\n\n"
            md += "#### Known MITRE ATT&CK Techniques:\n"
            for ttp in ttps:
                md += f"- **`{ttp.get('id')}` - {ttp.get('name')}** (`{ttp.get('tactic')}`)\n  *{ttp.get('description')}*\n"
            md += f"\n**Evidence Attribution**: Verified via {source_str}."
            return md

        elif intent == "EXPOSURE_REASONING":
            sw = data.get("software", entity)
            ver = data.get("version", "")
            status = data.get("status", "ASSESSMENT")
            cves = data.get("cves", [])

            status_badge = "🚨 **EXPOSED / CRITICAL RISK**" if "EXPOSED" in status else "⚠️ **ATTENTION REQUIRED**"

            md = f"### Software Vulnerability Exposure Analysis\n\n"
            md += f"**Asset Target**: `{sw}` (Version `{ver}`)\n"
            md += f"**Exposure Status**: {status_badge}\n\n"
            md += "#### Associated Known Exploited Vulnerabilities (CVEs):\n"
            for cve in cves:
                md += f"- **`{cve.get('cve_id')}`** (CVSS `{cve.get('cvss_score')}` - `{cve.get('severity')}`)\n"
                md += f"  - **Impact**: {cve.get('description')}\n"
                md += f"  - **Remediation**: {cve.get('mitigation')}\n"
            md += f"\n**Evidence Attribution**: Verified via {source_str}."
            return md

        elif intent == "PIVOTING":
            ent = data.get("entity", entity)
            rel_doms = data.get("related_domains", [])
            rel_hashes = data.get("related_hashes", [])
            actors = data.get("associated_threat_actors", [])

            md = f"### Entity Relationship Graph Pivot: `{ent}`\n\n"
            md += "#### Associated Infrastructure & Related Domains:\n"
            for dom in rel_doms:
                md += f"- 🌐 Domain: `{dom}`\n"
            md += "\n#### Linked Malicious File Hashes:\n"
            for h in rel_hashes:
                md += f"- 📦 Hash: `{h}`\n"
            if actors:
                md += f"\n#### Associated Threat Actor Campaigns:\n"
                for a in actors:
                    md += f"- 🏴‍☠️ `{a}`\n"
            md += f"\n**Evidence Attribution**: Verified via {source_str}."
            return md

        return f"Completed analysis for query. Data source: {source_str}"
