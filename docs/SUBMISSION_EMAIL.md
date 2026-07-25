# Dual-Architecture Technical Assessment Submission Email Template

**Subject**: Technical Assessment Submission: Conversational Threat Intelligence Analyst Agent (Dual Architecture: Native ReAct & LangGraph StateGraph) - Vamsi Reddy Kota (REF: ECC-ASMT-2026)

---

Dear Hiring Team,

I am pleased to submit my technical assessment for the **Conversational Threat Intelligence Analyst Agent** role (Ref: `ECC-ASMT-2026`). 

To demonstrate both **first-principles software engineering** and **mastery over industry-standard AI agent frameworks**, I have built and submitted **two complete architectural implementations** of the threat intelligence agent application:

---

### 📦 GitHub Repositories & Submissions

1. **Version 1 — Native Production ReAct Agent Engine**:
   - 🔗 **GitHub Repository**: [https://github.com/vamsiReDDy-KOTA/threat-intel-analyst](https://github.com/vamsiReDDy-KOTA/threat-intel-analyst)
   - 💡 **Engineering Rationale**: A custom native ReAct agent orchestrator built without 3rd-party wrapper dependencies. Highlights sub-millisecond execution latency, transparent step-by-step state stacks, zero dependency bloat, and 100% offline out-of-the-box reliability.

2. **Version 2 — LangGraph StateGraph Framework Engine**:
   - 🔗 **GitHub Repository**: [https://github.com/vamsiReDDy-KOTA/threat-intel-analyst-langgraph](https://github.com/vamsiReDDy-KOTA/threat-intel-analyst-langgraph)
   - 💡 **Engineering Rationale**: Built using the official **LangGraph StateGraph framework** (`langgraph.graph.StateGraph` & `langchain-core`). Features a formal state-machine workflow with typed state schema (`LangGraphAgentState`), functional execution nodes, and conditional routing edges.

3. **Required Deliverables**:
   - 📄 **1-Page Design Note**: Available at [`docs/DESIGN_NOTE.md`](https://github.com/vamsiReDDy-KOTA/threat-intel-analyst/blob/main/docs/DESIGN_NOTE.md)
   - 🎬 **End-to-End Screen Recording Video Demo**: [https://drive.google.com/file/d/17ZBH5X2J80ueH_21nXep7SExBfta7bax/view?usp=drive_link](https://drive.google.com/file/d/17ZBH5X2J80ueH_21nXep7SExBfta7bax/view?usp=drive_link)

---

### 🌟 Core Architectural Features Across Both Implementations

- **5 Core Threat Intel Domains**: Dynamic intent routing across **IOC Reputation Lookup**, **Threat Actor & TTP Profiling (MITRE ATT&CK)**, **Vulnerability Exposure Reasoning (NVD/CVE)**, **Entity Graph Pivoting**, and **Multi-Turn Follow-Ups**.
- **Multi-Turn State Retention**: Anaphora & pronoun resolution engine across conversational turns (*"Is 45.83.122.10 malicious?"* $\rightarrow$ *"and what is its ASN?"*).
- **Dual-Layer Security Guardrails**:
  - **Direct Guardrail**: Blocks instruction overriding, DAN mode, and system prompt leaks typed in chat.
  - **Indirect Guardrail**: Recursively sanitizes untrusted retrieved data (e.g. WHOIS metadata containing hidden LLM prompt exploits) before feeding payload to context.
- **Evidence Grounding & Confidence Scoring**: Multi-factor scoring ($0-100\%$) with rationale and explicit source attribution (`VirusTotal`, `AbuseIPDB`, `NVD`, `MITRE ATT&CK`).
- **Production Observability & Telemetry**: Step-by-step trace logger, latency (ms), estimated token spend, and visual SOC dashboard.
- **Automated Evaluation Benchmark Suite**: Built-in benchmark harness achieving **100% accuracy score (7/7 tests passed)**.

---

### 🚀 Quick Start for Evaluators

Both versions run **100% out of the box** using built-in high-fidelity mock threat datasets:

#### To Run Version 1 (Native ReAct Engine):
```bash
git clone https://github.com/vamsiReDDy-KOTA/threat-intel-analyst.git
cd threat-intel-analyst
pip install -r requirements.txt
python -m uvicorn backend.app.main:app --port 8000
# Open frontend/index.html or http://localhost:3000
```

#### To Run Version 2 (LangGraph StateGraph Engine):
```bash
git clone https://github.com/vamsiReDDy-KOTA/threat-intel-analyst-langgraph.git
cd threat-intel-analyst-langgraph
pip install -r requirements.txt
python -m uvicorn backend.app.main:app --port 8001
# Open frontend/index.html or http://localhost:3001
```

---

Thank you for reviewing my submission. I look forward to discussing the architectural tradeoffs between native custom agent orchestrators and LangGraph state machines during the technical interview!

Best regards,

**Vamsi Reddy Kota**  
Email: [YOUR EMAIL ADDRESS]  
Phone: [YOUR PHONE NUMBER]  
GitHub: [https://github.com/vamsiReDDy-KOTA](https://github.com/vamsiReDDy-KOTA)  
LinkedIn: [YOUR LINKEDIN PROFILE LINK]  
