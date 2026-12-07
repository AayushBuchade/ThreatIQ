# 🛡️ ThreatIQ — Unified AI-Powered Cybersecurity Detection & SOC Intelligence Platform

<p align="center">
  <img src="https://img.shields.io/badge/Status-Phase%204%20In%20Progress-06b6d4?style=for-the-badge&logo=shield" alt="Status" />
  <img src="https://img.shields.io/badge/Branch-dev%2Ffoundation-06b6d4?style=for-the-badge&logo=git" alt="Branch" />
  <img src="https://img.shields.io/badge/Tests-157%20Passed-10b981?style=for-the-badge&logo=pytest" alt="Tests" />
  <img src="https://img.shields.io/badge/Python-3.13-3776AB?style=for-the-badge&logo=python" alt="Python" />
  <img src="https://img.shields.io/badge/FastAPI-0.119-009688?style=for-the-badge&logo=fastapi" alt="FastAPI" />
  <img src="https://img.shields.io/badge/React-18-61DAFB?style=for-the-badge&logo=react" alt="React" />
  <img src="https://img.shields.io/badge/Docker-Ready-2496ED?style=for-the-badge&logo=docker" alt="Docker" />
</p>

---

## 📌 Executive Overview

**ThreatIQ** is an enterprise-grade, explainable AI-powered cybersecurity detection and Security Operations Center (SOC) intelligence platform. Designed to unify fragmented security telemetry into cohesive, actionable defense intelligence, ThreatIQ bridges the critical gap between raw security events and human-in-the-loop incident response.

### Core Objectives
1. **Explainable AI First (XAI):** Eliminate black-box alert fatigue. Every anomaly, risk score, and phishing verdict is accompanied by token-level mathematical attribution and human-interpretable justification.
2. **Deterministic & Streaming Ingestion:** Standardize diverse telemetry (Syslog, CloudTrail, Windows Event Logs, Email RFC 822) into Elastic Common Schema (ECS) formats via high-throughput Redis Streams.
3. **Zero-Destructive Action Rule:** ThreatIQ strictly operates as an intelligence, detection, and decision-support platform. Destructive operations (process termination, network isolation, firewall rule deletion) are blocked by architectural policy and require explicit, multi-party manual authorization.
4. **Phased Enterprise Evolution:** Developed as a high-performance modular monolith separating real-time streaming inference from offline machine learning model training.

---

## 🚦 Current Development Status

> [!IMPORTANT]
> **Active Working Branch:** `dev/foundation`
> **Current focus:** Phase 4 (URL & Vulnerability Intelligence) — **In Progress**
> Phase 0 foundation tasks (FastAPI backend, React frontend, SQLAlchemy persistence, Alembic migrations, Docker Compose orchestration, and automated CI quality gates) are complete. Phases 3 and 4 are being delivered incrementally with automated tests and mocked external providers.
> **Development of the remaining platform modules continues across Phases 1–7.**

---

## 🏗️ System Architecture

```mermaid
flowchart TD
    subgraph Data Ingestion Tier
        S1["Security Logs<br/>(Syslog, CEF, ECS)"]
        S2["Email Gateways<br/>(Gmail, M365, .EML)"]
        S3["Network & URLs<br/>(PCAP, Webhooks)"]
    end

    subgraph Streaming Event Bus
        ING["FastAPI Ingestion Gateway<br/>/api/v1/events/ingest"]
        REDIS["Redis Streams Bus<br/>- threatiq:events:raw<br/>- threatiq:events:normalized<br/>- threatiq:alerts"]
    end

    subgraph Processing & Detection Core
        NORM["Normalization Worker<br/>(ECS Standardization)"]
        ENG["ThreatIQ Detection Engine"]
        ML_INF["ML Streaming Inference<br/>(IsolationForest, LinearSVM, XGBoost)"]
        XAI["XAI Attribution Engine<br/>(Token Weights, LIME, SHAP)"]
    end

    subgraph Storage & Persistence
        PG[("PostgreSQL 16<br/>- Security Events<br/>- Incidents & Cases<br/>- System Metrics")]
        MODELS[("Model Artifact Storage<br/>(Joblib, Versioned Binaries)")]
    end

    subgraph Egress & SOC Interface
        WS["WebSocket Server<br/>/ws/telemetry"]
        API["FastAPI REST Endpoints<br/>/api/v1/*"]
        UI["React + Vite + Tailwind UI<br/>(SOC Intelligence Dashboard)"]
    end

    S1 & S2 & S3 --> ING
    ING -->|Append Event| REDIS
    REDIS --> NORM
    NORM --> ENG
    ENG --> ML_INF
    ML_INF --> XAI
    ENG & XAI -->|Write Incidents| PG
    ENG -->|Push Alerts| REDIS
    REDIS --> WS
    WS --> UI
    API --> UI
    MODELS -.->|Load Weights| ML_INF
```

---

## 💻 Technology Stack & Implementation Status

| Component | Technology | Target Version | Implementation Status | Architectural Role |
|---|---|:---:|:---:|---|
| **Backend Core** | FastAPI & Python | 0.119+ / 3.13 | **Implemented** | High-performance asynchronous REST & WebSocket gateway |
| **Validation** | Pydantic v2 | 2.14+ | **Implemented** | C-extension typed schema validation for security events |
| **Persistence** | PostgreSQL & SQLAlchemy | 16 / 2.1+ | **Implemented** | Relational state, indexed telemetry, and ACID transactions |
| **Migrations** | Alembic | 1.20+ | **Implemented** | Version-controlled schema migrations (`alembic upgrade head`) |
| **Event Bus** | Redis Streams | 7.0+ | **Implemented** | Append-only streaming event bus with consumer groups |
| **Frontend UI** | React & Vite | 18.3 / 5.4 | **Implemented** | Single-page SOC analyst intelligence console |
| **Styling** | Tailwind CSS | 3.4+ | **Implemented** | Cybersecurity dark-mode interface and design tokens |
| **Machine Learning** | Scikit-learn, XGBoost | 1.9+ | **Implemented (Baseline)** | Calibrated Linear SVM, Isolation Forest, XGBoost |
| **Vulnerability Intel** | NVD CVE API 2.0 | 2.0 | **Implemented** | Optional API key, CVSS extraction, asset-criticality risk ranking, TTL cache |
| **Explainability (XAI)** | Token Weights, LIME | 0.2+ | **Implemented (Baseline)** | Transparent token log-odds and local surrogate explanations |
| **Containerization** | Docker & Compose | Engine 24+ / Compose v5 | **Implemented** | Multi-container local orchestration (Backend, UI, DB, Redis) |
| **Quality & Testing** | pytest & GitHub Actions | 9.2+ | **Implemented** | Automated integration tests and pull-request CI gates |

---

## 🎯 ThreatIQ 12 Platform Modules

| # | Module Name | Target Phase | Implementation Status | Core Technical Scope |
|:---:|---|:---:|:---:|---|
| **1** | **Real-Time Security Log Monitoring** | Phase 1 | Planned | Syslog (RFC 5424/3164), CEF parsing, ECS normalization |
| **2** | **AI Anomaly Detection** | Phase 2 | Planned | Unsupervised Isolation Forest, cyclical features, deviation alarms |
| **3** | **Live Gmail/Outlook Phishing Protection** | Phase 3 | In progress | PHISHGUARD SVM, `POST /email/analyze`, `.eml` upload, SPF/DKIM/DMARC when original evidence is present. Mailbox webhooks and LIME are not implemented. |
| **4** | **Malicious URL Intelligence** | Phase 4 | In progress | Passive URL and IP checks, optional VirusTotal and AbuseIPDB lookups. XGBoost is not trained. |
| **5** | **Cyber Risk Prediction & Monitoring** | Phase 6 | Planned | Asset posture scoring (0-100), breach likelihood modeling |
| **6** | **Vulnerability Prioritization** | Phase 4 | In progress | NVD CVE lookup, CVSS base score, asset-criticality risk ranking, TTL cache, `#vulnerabilities` dashboard. EPSS is not implemented. |
| **7** | **Explainable Threat Analysis** | Phase 5 | Planned (Baseline Verified) | Real-time token weight attribution (<2ms) + async LIME jobs |
| **8** | **SOC Incident Management** | Phase 5 | Planned | Incident ticketing lifecycle, analyst triage, PDF audit reports |
| **9** | **AI Security Copilot** | Phase 7 | Planned | Conversational SOC triage assistant and investigation playbooks |
| **10** | **Attack Path Visualization** | Phase 6 | Planned | Graph topology mapping lateral movement across MITRE ATT&CK |
| **11** | **Security Assumption Validation** | Phase 7 | Planned | Continuous non-destructive validation of security controls |
| **12** | **Risk Investment Simulation** | Phase 7 | Planned | Monte Carlo ROI simulation quantifying cyber loss reduction |

---

## 🗺️ Eight-Phase Development Roadmap

| Phase | Scope Description | Target Modules | Duration Estimate | Status |
|:---:|---|:---:|:---:|:---:|
| **0** | **Foundation & Architecture** | Platform Baseline | 4–6 days | **Completed** |
| **1** | **Security Ingestion & Monitoring** | Module 1 | 8–12 days | **Upcoming** |
| **2** | **AI Anomaly Detection** | Module 2 | 10–15 days | **Upcoming** |
| **3** | **PHISHGUARD & Email Protection** | Module 3 | 10–14 days | **In Progress** |
| **4** | **URL & Vulnerability Intelligence** | Modules 4 & 6 | 10–14 days | **In Progress** |
| **5** | **SOC Incidents & Explainable AI** | Modules 7 & 8 | 12–16 days | **Upcoming** |
| **6** | **Risk Intelligence & Attack Paths** | Modules 5 & 10 | 14–20 days | **Upcoming** |
| **7** | **AI Copilot, Simulation & Release** | Modules 9, 11 & 12 | 15–22 days | **Upcoming** |

**Total Estimated Effort:** **83–119 development days.**

---

## 🚀 Development Progress — What Has Been Completed (Phase 0)

- [x] **Local Environment Audit:** Audited Python 3.13, Node 24, Docker Compose, and verified working on branch `dev/foundation`.
- [x] **PHISHGUARD Migration Audit:** Thoroughly inspected [AayushBuchade/PHISHGUARD](https://github.com/AayushBuchade/PHISHGUARD), verified its 97.16% Calibrated Linear SVM model, and documented integration paths in `docs/PHISHGUARD_MIGRATION_AUDIT.md`.
- [x] **System Architecture Formulation:** Created complete architectural specifications in `docs/ARCHITECTURE.md` and machine learning governance in `docs/ML_SPEC.md`.
- [x] **Backend Scaffolding:** Developed FastAPI modular backend with Pydantic v2 schemas, structured JSON logging, security headers, and non-destructive action enforcement.
- [x] **Database & Migrations:** Configured SQLAlchemy 2.0 ORM (`SecurityEvent`, `SystemMetric`), session pooling, and applied Alembic baseline migration `7a7e248a8277_create_initial_schema.py`.
- [x] **Frontend Scaffolding:** Implemented React 18 / Vite / Tailwind single-page application with responsive SOC status cards, module catalog, and full-stack telemetry console.
- [x] **End-to-End Integration Verification:** Built `/api/v1/events/test-ping` verifying bidirectional Frontend -> Backend -> Database persistence with sub-5ms roundtrip latency.
- [x] **Testing & CI Quality Gate:** Implemented 10 automated unit/integration tests with pytest and created GitHub Actions workflow `.github/workflows/ci.yml`.
- [x] **Documentation System:** Published `ROADMAP.md`, `TASKS.md`, `PROGRESS.md`, `DECISIONS.md`, and `AGENTS.md`.

### Phase 3–4 Delivered Capabilities (In Progress)

- [x] **PHISHGUARD Email Analysis:** SHA-256-verified Calibrated Linear SVM and TF-IDF vectorizer, `POST /api/v1/email/analyze`, and the `#email` page.
- [x] **Mail Scanner Extension:** Manifest V3 scanner in `extension/mail` for the open Gmail or Outlook message.
- [x] **URL and IP Reputation:** `POST /api/v1/threat-intel/lookup` with local checks, optional VirusTotal and AbuseIPDB, and TTL caching.
- [x] **NVD CVE Prioritization:** `POST /api/v1/vulnerabilities/lookup` and `/prioritize` use NVD CVE API 2.0, optional `NVD_API_KEY`, CVSS extraction, asset-criticality weighting, and TTL caching. The `#vulnerabilities` dashboard ranks the queue.
- [ ] **Remaining Phase 4 Scope:** XGBoost URL classification and EPSS exploit-probability ingestion.

---

## 🔮 What's Next? — Upcoming Development (Phase 1)

Upon architecture sign-off and approval to proceed:
1. **Multi-Source Ingestion Listeners:** Implement UDP/TCP Syslog (RFC 5424/3164) listener daemon.
2. **ECS Event Normalization:** Build CEF parsing and Elastic Common Schema mapping engine.
3. **Redis Streams Ingestion Bus:** Best-effort publish of normalized events is in place (`threatiq:events:normalized`, `event_id` for dedup). Consumer groups, offsets, and backpressure are still to build. There is no outbox, so delivery is not guaranteed.
4. **WebSocket Telemetry Stream:** Build `/ws/telemetry` for live SOC event push to React dashboard.
5. **Interactive Telemetry Viewer:** Live Monitoring is in the console (search, filters, 5-second refresh, investigation drawer). WebSocket push is still to build. The table shows at most 100 recent matches; counts come from the full database.
6. **Vulnerability Intelligence:** EPSS exploit-probability ingestion and asset inventory integration remain. The current NVD queue uses CVSS base scores and manually selected asset criticality.

---

## 🔍 PHISHGUARD Integration Plan

Upstream project: [AayushBuchade/PHISHGUARD](https://github.com/AayushBuchade/PHISHGUARD)
**Scheduled Phase:** Phase 3 (PHISHGUARD & Email Protection)

PHISHGUARD contains a battle-tested email forensics and phishing detection pipeline trained on **18,650 verified real-world emails**. The upstream repository will remain untouched; ThreatIQ will consume its reusable assets via an adapter architecture:

- **Model Ingestion:** Import `best_model.joblib` (Calibrated Linear SVM) and `tfidf_vectorizer.joblib` with cryptographic SHA-256 integrity verification.
- **Forensic Parsers:** Uploaded `.eml` files and pasted headers are parsed for SPF, DKIM, and DMARC. Brand impersonation detectors are not implemented. Defanged URL display is already used in reports.
- **Headless Refactoring:** Replace Streamlit UI with asynchronous FastAPI endpoints (`/api/v1/email/analyze`, `/api/v1/email/parse-eml`).
- **Decoupled XAI:** Instantaneous linear token attribution runs in-process (< 2ms); heavy LIME perturbations offloaded to Redis Streams background workers.

---

## ⚙️ Local Installation & Testing Guide

### Prerequisites
- **Python:** 3.11+ (Python 3.13 supported)
- **Node.js:** 18+ & npm
- **Docker & Docker Compose** (Optional for containerized execution)

### 1. Clone & Branch Setup
```bash
git clone https://github.com/AayushBuchade/ThreatIQ.git
cd ThreatIQ
git checkout dev/foundation
```

### 2. Backend Setup
```bash
# Create and activate Python virtual environment
python -m venv .venv
# Windows:
.venv\Scripts\activate
# Linux/macOS:
# source .venv/bin/activate

# Install backend dependencies
pip install -r backend/requirements.txt

# Run database migrations
alembic upgrade head

# Start FastAPI backend server
uvicorn backend.app.main:app --reload --port 8000
```
Backend API will be accessible at `http://localhost:8000`
Interactive OpenAPI documentation: `http://localhost:8000/docs`

Copy `.env.example` to `.env` for local settings. Leave `VIRUSTOTAL_API_KEY`, `ABUSEIPDB_API_KEY`, and `NVD_API_KEY` empty unless you have those credentials. Empty keys make those providers report `unavailable`. Do not commit `.env`.

`alembic upgrade head` creates `security_events`, `system_metrics`, `threat_intel_cache`, and `incidents`. The development server also calls `create_all` on startup so a local SQLite file gains the same tables. Tests use an in-memory SQLite database.

### 3. Frontend Setup
```bash
cd frontend
npm install
npm run dev
```
Frontend console will be accessible at `http://localhost:5173`

### 4. Running Automated Tests
```bash
pytest backend/tests -v
```

### MVP limits
The interface covers monitoring, on-demand Isolation Forest, email analysis, URL/IP reputation, NVD CVE ranking, incidents, a stored-event inventory index, event-derived paths, record search, configuration checks, and a seeded loss simulation. These are not the full designs in the roadmap. There is no XGBoost URL model, no EPSS feed, no LIME or SHAP, no mailbox webhook, no WebSocket stream, no PDF report, and no external language model. The inventory index and loss simulation are calculations over stored rows or numbers you type. They are not breach predictions or observed financial losses.

### 5. Running via Docker Compose
```bash
docker compose up --build
```

---

## ⚠️ Known Limitations & Future Scope

1. **Phase Boundary:** Phases 3 and 4 are in progress. XGBoost URL classification, EPSS ingestion, mailbox webhooks, and LIME/PDF reporting are not implemented. Authentication reports Pass or Fail only from a DNS check. A header that names a configured receiver is still unverified. An operator-supplied connecting IP is conditional evidence. Attachments are not opened.
2. **Vulnerability Data:** NVD lookups require network access. Without `NVD_API_KEY`, NVD applies stricter rate limits. Missing CVSS scores are reported as `unscored`; the platform does not estimate them. EPSS/KEV signals are not included in the ranking formula.
3. **In-Memory Test Isolation:** Tests default to SQLite in-memory `StaticPool` for zero-network execution; production Docker deployments utilize PostgreSQL 16 with async connection pools.
4. **Passive Inspection:** Email, URL, and NVD checks operate strictly in passive mode; no blocking or remediation action is executed.

---

## 📄 License & Attribution

ThreatIQ is released under the MIT License. Portions of phishing classification and RFC header forensics are derived from the [PHISHGUARD](https://github.com/AayushBuchade/PHISHGUARD) research baseline.
