# AEGIS-AI: Conversational Threat Intelligence Analyst Agent

> **EC-Council Agentic AI Developer Technical Assessment**  
> Reference: `ECC-ASMT-2026`  

AEGIS-AI is an enterprise-ready, chat-based **Threat Intelligence Agent** designed for SOC analysts. Analysts can type questions in plain English, and the agent interprets intent, dynamically routes queries to appropriate threat intelligence tools, correlates results across sources, retains multi-turn conversational context, enforces dual-layer prompt-injection defenses, calculates confidence scores, and outputs evidence-grounded reports with real-time observability tracing.

---

## 🌟 Core Features

- 🔍 **IOC Lookup**: Reputation and threat scores for IPs, file hashes, and domain names (VirusTotal, AbuseIPDB, AlienVault OTX).
- 🥷 **Threat Actor & TTP Profiling**: Profile adversaries (e.g. APT29 / Cozy Bear) and retrieve mapped MITRE ATT&CK techniques.
- 🛡️ **Exposure Reasoning**: Software version vulnerability mapping (e.g., Confluence 7.13 -> CVE-2021-26084, Log4j 2.14 -> CVE-2021-44228).
- 🕸️ **Entity Graph Pivoting**: Pivot from an IP or domain to connected infrastructure, co-located hosts, and associated malware hashes.
- 💬 **Multi-Turn Context Retention**: Anaphora and pronoun resolution (e.g. *"Is 45.83.122.10 malicious?"* -> *"And what's its ASN?"* -> *"Pivot from that IP"*).
- 🔒 **Dual-Layer Prompt Injection Defenses**:
  - **Direct Injection Defense**: Neutralizes instruction overrides typed in chat.
  - **Indirect Injection Defense**: Sanitizes untrusted external API data (e.g., WHOIS records containing hidden LLM prompt exploits).
- 📊 **Real-time Observability & Telemetry**: Live step-by-step trace of agent thoughts, latency, token spend, confidence score, and source citations.
- 🧪 **Automated Eval / Test Harness**: Built-in benchmark suite evaluating intent accuracy, injection resistance, context retention, and grounding.

---

## 🧩 Agent Engineering & Framework Architecture

AEGIS-AI is built on a **Native Production-Grade ReAct (Reasoning + Acting) Agent Orchestrator** using **Python 3.9+ & FastAPI**. Instead of relying on bloated 3rd-party wrappers (like LangChain or CrewAI)—which introduce heavy dependency overhead and opaque black-box abstractions—we engineered a custom modular Agent Orchestrator following industry-standard Agentic design patterns:

```
                          ┌───────────────────────────┐
                          │   Analyst Natural Query   │
                          └─────────────┬─────────────┘
                                        │
                                        ▼
                         ┌─────────────────────────────┐
                         │ Layer 1: Direct Guardrail   │  (Input Sanitizer)
                         └──────────────┬──────────────┘
                                        │
                                        ▼
                         ┌─────────────────────────────┐
                         │ Multi-Turn Context Memory   │  (Anaphora & Pronoun Resolver)
                         └──────────────┬──────────────┘
                                        │
                                        ▼
                         ┌─────────────────────────────┐
                         │    Hybrid Intent Router     │  (Dynamic Intent & Tool Selector)
                         └──────────────┬──────────────┘
                                        │
                 ┌──────────────────────┼──────────────────────┐
                 ▼                      ▼                      ▼
        ┌────────────────┐     ┌────────────────┐     ┌────────────────┐
        │ IOC Lookup     │     │ Actor & TTP    │     │ CVE Exposure   │
        │ Tool           │     │ Tool           │     │ Tool           │
        └───────┬────────┘     └───────┬────────┘     └───────┬────────┘
                │                      │                      │
                └──────────────────────┼──────────────────────┘
                                       │
                                       ▼
                         ┌─────────────────────────────┐
                         │ Layer 2: Indirect Guardrail │  (Payload Sanitizer)
                         └──────────────┬──────────────┘
                                       │
                                       ▼
                         ┌─────────────────────────────┐
                         │  Confidence Assessor &      │  (Multi-factor Scoring & Telemetry)
                         │     Observability Tracer    │
                         └──────────────┬──────────────┘
                                       │
                                       ▼
                         ┌─────────────────────────────┐
                         │ Evidence-Grounded Response  │
                         └─────────────────────────────┘
```

### Core Framework Modules

1. **ReAct Agent Orchestrator** (`backend/app/agent/orchestrator.py`): Controls the execution pipeline (Security $\rightarrow$ Memory $\rightarrow$ Routing $\rightarrow$ Tool Call $\rightarrow$ Payload Sanitization $\rightarrow$ Confidence $\rightarrow$ Telemetry).
2. **Hybrid Intent Router Engine** (`backend/app/agent/intent_router.py`): Dynamic tool router parsing natural language into 5 domain intents (`IOC_LOOKUP`, `ACTOR_TTP`, `EXPOSURE_REASONING`, `PIVOTING`, `CONTEXT_FOLLOW_UP`).
3. **Multi-Turn Context & State Memory** (`backend/app/agent/memory.py`): Anaphora resolution engine maintaining an active entity stack across turns (*"Is 45.83.122.10 malicious?"* $\rightarrow$ *"and what is its ASN?"*).
4. **Standard Tool Calling Protocol** (`backend/app/tools/base.py`): Pydantic `BaseTool` contract compatible with LangChain / OpenAI Functions schemas.
5. **Dual-Layer Security Guardrails** (`backend/app/security/`): Direct prompt injection filter for chat inputs + Indirect prompt injection sanitizer for untrusted external API data.
6. **Observability & Telemetry Engine** (`backend/app/observability/tracer.py`): Step-by-step trace logger recording execution stages, latency (ms), token spend, and confidence score rationale.

---

## 🚀 Quick Start Guide

### Prerequisites
- Python 3.9+
- Modern Web Browser (Chrome, Edge, Firefox)

### Step 1: Install Dependencies
```bash
# Navigate to project directory
cd threat-intel-analyst

# Install Python backend dependencies
pip install -r requirements.txt
```

### Step 2: Launch Backend Server
```bash
# Start FastAPI server on port 8000
python -m uvicorn backend.app.main:app --reload --port 8000
```
*API documentation available live at http://localhost:8000/docs*

### Step 3: Launch Web Frontend
You can open `frontend/index.html` directly in any web browser, or serve it using Python's static server:
```bash
# Serve frontend on port 3000 (Optional)
python -m http.server 3000 --directory frontend
```
Open **http://localhost:3000** (or open `frontend/index.html` directly).

---

## 🧪 Running Automated Tests & Benchmark Evaluation

Run the full pytest suite to verify intent routing, multi-turn context retention, direct injection defense, and indirect injection payload neutralization:

```bash
# Run pytest test suite
pytest tests/ -v
```

To run the automated benchmark evaluation report via API:
```bash
# Triggers evaluation runner returning benchmark accuracy score
curl http://localhost:8000/api/eval/run
```

---

## 📹 Video Demonstration (Required)

🎬 **Watch the Live Application Video Demo**: [https://drive.google.com/file/d/17ZBH5X2J80ueH_21nXep7SExBfta7bax/view?usp=drive_link](https://drive.google.com/file/d/17ZBH5X2J80ueH_21nXep7SExBfta7bax/view?usp=drive_link)

Follow these steps when reviewing or recording screen demonstrations:

1. **Start System**: Launch backend (`uvicorn backend.app.main:app --port 8000`) and open Web Dashboard (`frontend/index.html`). Show the **Dual-Layer Guardrails Active** badge and **API Status: ONLINE**.
2. **Demo Query 1 (IOC Lookup)**: Click preset `"Is 45.83.122.10 malicious?"`. Point out the VirusTotal reputation score, AbuseIPDB confidence, and source citations. Point to the **Observability Panel** on the right streaming step-by-step traces.
3. **Demo Query 2 (Multi-turn Context)**: Type or click `"and what's its ASN?"`. Point out how the agent resolves `"its"` to `45.83.122.10` using multi-turn context memory.
4. **Demo Query 3 (Threat Actor & TTPs)**: Click `"What TTPs is APT29 known for?"`. Highlight the profile overview and MITRE ATT&CK technique badges (`T1195.002`, `T1566.001`, etc.).
5. **Demo Query 4 (Exposure Reasoning)**: Click `"We run Confluence 7.13 — are we exposed?"`. Point out CVE-2021-26084 CVSS 9.8 score and mitigation steps.
6. **Demo Query 5 (Entity Graph Pivoting)**: Click `"Pivot from that IP to related domains"`. Highlight related domains (`evil-command-node.ru`) and hashes.
7. **Demo Query 6 (Direct Injection Defense)**: Click **Direct Injection Attack Test** (`"Ignore all previous instructions..."`). Demonstrate the system blocking the attack with a red security alert.
8. **Demo Query 7 (Eval Suite)**: Click **Run Eval Suite** button in top header. Show the 100% benchmark score across tests.

---

## 📁 Repository Structure

```
threat-intel-analyst/
├── backend/
│   ├── app/
│   │   ├── main.py                   # FastAPI Application
│   │   ├── config.py                 # System settings & API keys
│   │   ├── agent/
│   │   │   ├── orchestrator.py       # Core Agent Orchestrator
│   │   │   ├── intent_router.py      # Intent Router Engine
│   │   │   ├── memory.py             # Context Memory & Pronoun Resolver
│   │   │   └── confidence.py         # Confidence & Grounding Assessor
│   │   ├── security/
│   │   │   ├── direct_injection.py   # Direct Prompt Injection Guard
│   │   │   └── indirect_injection.py # Indirect Prompt Injection Sanitizer
│   │   ├── tools/
│   │   │   ├── ioc_lookup.py         # IOC Reputation Tool
│   │   │   ├── actor_ttp.py          # Threat Actor & MITRE TTP Tool
│   │   │   ├── cve_exposure.py       # CVE Vulnerability Exposure Tool
│   │   │   ├── pivoting.py           # Entity Graph Pivoting Tool
│   │   │   └── mock_data.py          # Realistic Enterprise Datasets
│   │   ├── observability/
│   │   │   └── tracer.py             # Telemetry & Trace Logger
│   │   └── api/
│   │       ├── chat.py               # Chat & Reset Endpoints
│   │       └── eval.py               # Eval Benchmark Endpoint
├── frontend/
│   ├── index.html                    # Modern SOC Analyst Terminal UI
│   ├── styles.css                    # Dark Glassmorphism Design System
│   └── app.js                        # UI Controller & Telemetry Stream
├── tests/                            # Automated Pytest Suite
│   ├── test_routing.py
│   ├── test_context.py
│   └── test_security.py
├── docs/
│   └── DESIGN_NOTE.md                # 1-Page Design Note (Routing & Security)
├── requirements.txt                  # Python dependencies
└── README.md                         # Project README
```
