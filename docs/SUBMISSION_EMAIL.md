# Technical Assessment Submission Email Template

**Subject**: Technical Assessment Submission: Conversational Threat Intelligence Analyst Agent - Vamsi Reddy Kota (REF: ECC-ASMT-2026)

---

Dear Hiring Team,

I am pleased to submit my technical assessment for the **Conversational Threat Intelligence Analyst Agent** role (Ref: `ECC-ASMT-2026`). 

I have designed and engineered **AEGIS-AI**, an enterprise-ready Agentic AI application built with Python 3.9+ and FastAPI that enables SOC analysts to query threat intelligence in natural language.

---

### 📦 Submission Deliverables

- **GitHub Repository**: [https://github.com/vamsiReDDy-KOTA/threat-intel-analyst](https://github.com/vamsiReDDy-KOTA/threat-intel-analyst)
- **1-Page Design Note**: Available in the repository at [`docs/DESIGN_NOTE.md`](https://github.com/vamsiReDDy-KOTA/threat-intel-analyst/blob/main/docs/DESIGN_NOTE.md)
- **End-to-End Screen Recording Video Demo**: [https://drive.google.com/file/d/17ZBH5X2J80ueH_21nXep7SExBfta7bax/view?usp=drive_link](https://drive.google.com/file/d/17ZBH5X2J80ueH_21nXep7SExBfta7bax/view?usp=drive_link)

---

### 🌟 Technical & Architectural Highlights

1. **Native ReAct Agent Orchestrator**:
   - Built a modular ReAct agent framework without heavy 3rd-party wrapper bloat, supporting dynamic tool routing across 5 core threat intel query domains: **IOC Lookup**, **Threat Actor & TTP Profiling (MITRE ATT&CK)**, **Exposure Reasoning (NVD/CVE mapping)**, **Entity Graph Pivoting**, and **Multi-Turn Follow-Ups**.
2. **Multi-Turn Context & State Memory**:
   - Implemented an anaphora resolution engine that maintains an active entity stack to resolve pronouns across turns (*"Is 45.83.122.10 malicious?"* $\rightarrow$ *"and what is its ASN?"*).
3. **Dual-Layer Prompt Injection Security Defenses**:
   - **Direct Guardrail**: Detects and neutralizes instruction overriding, DAN mode, and system prompt leaks typed in chat.
   - **Indirect Guardrail**: Recursively sanitizes untrusted retrieved data (e.g. WHOIS metadata containing hidden LLM prompt exploits) before feeding payload to LLM context.
4. **Evidence Grounding & Confidence Scoring**:
   - Computes dynamic multi-factor confidence scores ($0-100\%$) with rationale and explicit source attribution (`VirusTotal`, `AbuseIPDB`, `NVD`, `MITRE ATT&CK`).
5. **Production Observability Telemetry**:
   - Features real-time step-by-step trace logging, latency tracking, estimated token spend telemetry, and a visual dark glassmorphism SOC dashboard.
6. **Automated Evaluation Benchmark Suite**:
   - Includes a full `pytest` unit test suite and an automated evaluation endpoint achieving a **100% benchmark score** across test scenarios.

---

### 🚀 Quick Start for Evaluators

The application operates **100% out of the box** using built-in high-fidelity mock threat datasets (no external API keys required):

```bash
# 1. Clone & install dependencies
git clone https://github.com/vamsiReDDy-KOTA/threat-intel-analyst.git
cd threat-intel-analyst
pip install -r requirements.txt

# 2. Run backend API server
python -m uvicorn backend.app.main:app --port 8000

# 3. Open Web UI Dashboard
# Open frontend/index.html in any browser, or run:
python -m http.server 3000 --directory frontend
# Navigate to http://localhost:3000
```
*(Optionally, evaluators can run `python cli.py` for the interactive Terminal CLI interface).*

---

Thank you for reviewing my submission. I look forward to discussing the architecture and design decisions with your technical team.

Best regards,

**Vamsi Reddy Kota**  
Email: [YOUR EMAIL ADDRESS]  
Phone: [YOUR PHONE NUMBER]  
GitHub: [https://github.com/vamsiReDDy-KOTA](https://github.com/vamsiReDDy-KOTA)  
LinkedIn: [YOUR LINKEDIN PROFILE LINK]  
