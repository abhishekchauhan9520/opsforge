# OpsForge

**Pure-Python multi-agent AI DevOps control plane powered exclusively by Sarvam AI `/v2` APIs (zero LangGraph, zero CrewAI).**

OpsForge audits, remediates, debugs, and documents cloud/Kubernetes infrastructure with deterministic `OF-*` security scanners, cryptographic nonce prompt-injection fences, secret redaction before every outbound API call, raw Sarvam Prism (`client.decisions.create`) probabilistic release gates, `embeddinggemma-2` incident memory, and a live Streamlit Mission Control UI.

---

## Architecture

```mermaid
flowchart TD
    UI["Streamlit Mission Control (app.py) / CLI (cli.py)"] --> ORC["Orchestrator (core/orchestrator.py)"]
    ORC <--> STATE["OpsState Blackboard (core/state.py)"]
    ORC --> SUP["Supervisor (sarvam-prism + hard guards)"]

    SUP --> ARCH["Architect (glm5.3-flash)"]
    SUP --> AUD["Auditor (OF-* scanners + sarvam-prism gate)"]
    SUP --> REM["Remediator (glm5.3-flash + scan_* tool loop)"]
    SUP --> DBG["Debugger (deepseekv4.1-flash-1214 + incident memory)"]
    SUP --> COM["Comms (sarvam-105b, English/Hinglish)"]

    DBG <--> MEM["IncidentMemory (embeddinggemma-2 + stdlib cosine)"]
    AUD --> GATE["Hybrid Release Gate (BLOCK / HUMAN_REVIEW / AUTO_APPROVE)"]
    SUP -->|"finish"| JDG["Meta-Judge (sarvam-prism)"]
    JDG --> STATE
```

---

## Models & Verified Cost Table (INR / 1M tokens)

| Role | Model | Input (₹) | Cached Input (₹) | Output (₹) |
| --- | --- | ---: | ---: | ---: |
| Architect / Remediator | `glm5.3-flash` | 13.50 | 2.50 | 45.00 |
| Debugger (1017 fallback) | `deepseekv4.1-flash-1214` | 14.00 | 0.25 | 55.00 |
| Supervisor / Auditor / Judge | `sarvam-prism` | 4.00 | 0.00 | 0.00 |
| Comms (English / Hinglish) | `sarvam-105b` | 10.00 | 0.25 | 25.00 |
| Incident Memory | `embeddinggemma-2` | 2.00 | 0.00 | 0.00 |

### Baseline Live Smoke Test Results (`smoke_20261224_130147.json`)

| Mission | Handoff Sequence | Verdict Change | Meta-Judge | Spend (₹) |
| --- | --- | --- | --- | ---: |
| **A** (English — Dockerfile + K8s) | `auditor → remediator → auditor → auditor → comms → judge` | `BLOCK` (CRIT=2, HIGH=4) → `AUTO_APPROVE` (CRIT=0, HIGH=0) | `success=0.95`, `quality=3.44` | **₹0.2087** |
| **B** (Hinglish — OOMKilled log + injection) | `debugger → comms → judge` | Redacted JWT, ignored prompt injection, cited `Exit Code 137` | `success=0.97`, `quality=3.34` | **₹0.3088** |
| **C** (English — Terraform SG + GHA) | `auditor → remediator ×3 → auditor → comms → judge` | `BLOCK` (CRIT=2, HIGH=4) → `HUMAN_REVIEW` (CRIT=0, HIGH=1) | `success=0.67`, `quality=3.10` | **₹0.5653** |
| **Total** | | | **All assertions passed** | **₹1.0828** |

---

## Quickstart

### Next.js + FastAPI (current web console)

```powershell
# 1. API (default session auth; first-run bootstrap is offered at /login)
.\.venv\Scripts\python.exe -m uvicorn api:app --host 127.0.0.1 --port 8000

# 2. Web console (proxies /api to the backend; same-origin cookies)
cd web
npm run dev
```

Open `http://localhost:3000` and create the first organization and owner account.
`OPSFORGE_AUTH_MODE=oidc` is available for SSO deployments. Set
`OPSFORGE_ALLOW_BOOTSTRAP=0` after initial setup or run
`OPSFORGE_COOKIE_SECURE=1` behind HTTPS.

### Legacy Streamlit console

```powershell
# 1. Activate venv and install deps
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt -r requirements-dev.txt

# 2. Configure API key in .env
# SARVAM_API_KEY=your_key_here

# 3. Run offline lint & test suite (zero API spend)
ruff check .
pytest -v -m "not live"

# 4. Run live Sarvam /v2 probe & smoke tests
python cli.py --probe
python smoke_test.py

# 5. Launch Mission Control UI
streamlit run app.py
```

---

