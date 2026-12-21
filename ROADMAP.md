# ThreatIQ — Strategic Development Roadmap

**Document Version:** 1.0.0  
**Active Phase:** Phase 0 (Foundation & Architecture)  
**Total Estimated Effort:** 83–119 development days  
**Target Repository Branch:** `dev/foundation`  

---

## 1. Eight-Phase Platform Roadmap Overview

| Phase | Scope Description | Target Modules | Estimated Duration | Status |
|:---:|---|:---:|:---:|:---:|
| **0** | **Foundation & Architecture** | Platform Baseline | 4–6 days | **Completed** |
| **1** | **Security Ingestion & Monitoring** | Module 1 | 8–12 days | **In Progress** |
| **2** | **AI Anomaly Detection** | Module 2 | 10–15 days | **In Progress** |
| **3** | **PHISHGUARD & Email Protection** | Module 3 | 10–14 days | **In Progress** |
| **4** | **URL & Vulnerability Intelligence** | Modules 4 & 6 | 10–14 days | **In Progress** |
| **5** | **SOC Incidents & Explainable AI** | Modules 7 & 8 | 12–16 days | **In Progress** |
| **6** | **Risk Intelligence & Attack Paths** | Modules 5 & 10 | 14–20 days | **In Progress** |
| **7** | **AI Copilot, Simulation & Release** | Modules 9, 11 & 12 | 15–22 days | **In Progress** |

> The v1 console shows stored KPIs, activity counts, severity distribution, alerts, incidents, and risk. Gemini briefing on the overview still runs with that request when `GEMINI_API_KEY` is set. SOC Copilot, selected-event analysis, and incident summaries call Gemini only when the analyst asks. Citations must be stored event IDs; otherwise the answer falls back to the stored rows. The interface does not include XGBoost, EPSS, LIME, SHAP, mailbox webhooks, WebSockets, or PDF reports. Risk and loss figures are labeled calculations, not predictions.

## 2. Granular Phase Breakdown

```
+---------------------------------------------------------------------------------------------------------+
|                                      THREATIQ RELEASE PHASES                                            |
+---------------------------------------------------------------------------------------------------------+
  Phase 0: Foundation & Core Scaffolding              [COMPLETED - Verified Baseline]
    │
    ▼
  Phase 1: Multi-Source Security Ingestion            [Syslog, CEF, ECS, Redis Streams Bus]
    │
    ▼
  Phase 2: AI Behavioral Anomaly Detection           [Isolation Forest, Robust Scaling, Deviations]
    │
    ▼
  Phase 3: PHISHGUARD & Live Email Protection        [Linear SVM Port, RFC 822 Forensics, Webhooks]
    │
    ▼
  Phase 4: Malicious URL & Vuln Prioritization       [XGBoost Classifier, EPSS / CVSS Scoring]
    │
    ▼
  Phase 5: SOC Incidents & Explainable XAI           [Case Management, Token Attribution, LIME, PDFs]
    │
    ▼
  Phase 6: Risk Intelligence & Attack Paths          [Asset Risk Scoring, MITRE ATT&CK Graph Topology]
    │
    ▼
  Phase 7: AI Copilot, Assumption Testing & Release   [Conversational Copilot, Monte Carlo, Production]
```

### Phase 0: Foundation & Architecture (4–6 days) — [COMPLETED]
- **Deliverables:**
  - Audited local environment, Python 3.13, Node 24, Docker Compose.
  - Comprehensive source code and model audit of PHISHGUARD (`docs/PHISHGUARD_MIGRATION_AUDIT.md`).
  - System architecture and streaming pipeline design (`docs/ARCHITECTURE.md`).
  - Machine learning and governance specification (`docs/ML_SPEC.md`).
  - Scaffolding of FastAPI backend (SQLAlchemy 2.0, Pydantic v2, Alembic migrations).
  - Scaffolding of React frontend (Vite, Tailwind CSS, SOC Dashboard UI).
  - Verified full-stack integration: UI -> API -> Database roundtrip latency (< 5ms).
  - 10 passing unit and integration tests with pytest.
  - Multi-stage Docker Compose orchestration & GitHub Actions CI quality gate.

### Phase 1: Security Ingestion & Monitoring (8–12 days) — [UPCOMING]
- **Target:** Module 1 (Real-Time Security Log Monitoring)
- **Key Deliverables:**
  - Syslog (RFC 5424 / RFC 3164) listener over UDP/TCP.
  - Common Event Format (CEF) and Elastic Common Schema (ECS) standardizers.
  - Redis Streams ingestion bus (`threatiq:events:raw`, `threatiq:events:normalized`). Best-effort normalized producer is in place; consumer groups and an outbox are not.
  - Real-time WebSocket event dispatch to React telemetry viewer. Live Monitoring currently polls `/events/recent` and `/events/summary` every 5 seconds.
  - Ingestion rate limiter and defensive backpressure controls.

### Phase 2: AI Anomaly Detection (10–15 days) — [UPCOMING]
- **Target:** Module 2 (AI Anomaly Detection)
- **Key Deliverables:**
  - Unsupervised `IsolationForest` pipeline for tabular security logs. An on-demand scorer exists for one stored event; offline training and a persisted model do not.
  - Feature extraction: temporal cyclical metrics, login failure velocity, egress ratios.
  - Outlier scoring and automatic anomaly thresholding.
  - Model serialization manifest and drift monitoring.

### Phase 3: PHISHGUARD & Email Protection (10–14 days) — [IN PROGRESS]
- **Target:** Module 3 (Live Gmail/Outlook Phishing Protection)
- **In place:** `POST /api/v1/email/analyze` loads the copied Calibrated Linear SVM and TF-IDF vectorizer after a SHA-256 check. scikit-learn is pinned to 1.7.2. The response returns the class, calibrated phishing probability, model version, TF-IDF linear token weights, and defanged suspicious URLs. `POST /api/v1/email/analyze/eml` and a pasted header block run SPF, DKIM, and DMARC. Pass or fail comes from a DNS check. Naming `AUTH_TRUSTED_RECEIVERS` in a pasted header is not provenance. An operator-supplied connecting IP is conditional. DMARC is not failed while SPF or DKIM evidence is incomplete. Later authentication is stored only on the matching recorded message. Attachments are counted and not opened. Authentication does not change `phishing_probability`. Optional recording goes through `EventPipelineService` and skips a second row for the same message. The Email analysis page is at `#email`. `extension/mail` is a Manifest V3 scanner for the open Gmail or Outlook message. It calls this API, warns from the real prediction, and records only when the user reports the message.
- **Still upcoming:**
  - Feature-engineering risk score and a separate parse-only endpoint.
  - Gmail and Microsoft Graph mailbox webhooks. The extension reads the open web message only.
  - LIME explanations and PDF reports.

### Phase 4: URL & Vulnerability Intelligence (10–14 days) — [IN PROGRESS]
- **Target:** Module 4 (Malicious URL Intelligence) & Module 6 (Vulnerability Prioritization)
- **In place:** `POST /api/v1/threat-intel/lookup` runs passive URL and IP checks locally. VirusTotal is queried only for a URL, and AbuseIPDB only for an address with `is_global` true, when the matching environment key is set. Documentation ranges such as TEST-NET-3 (`203.0.113.0/24`) are not global, so they are not queried. Missing keys return `unavailable`. Results are cached in `threat_intel_cache` until `expires_at`. Timeouts and HTTP 429 return no reputation numbers. Email analysis attaches this evidence and does not change `phishing_probability`. A repeated lookup of the same indicator reuses the cache and does not create a second security event. The Threat intelligence page is `#intel`.
- **NVD vulnerability prioritization:** `POST /api/v1/vulnerabilities/lookup` and `/prioritize` query NVD CVE API 2.0 by CVE identifier. `NVD_API_KEY` is optional and sent only as an `apiKey` header. CVSS v4.0/v3.1/v3.0/v2 values are read from NVD without estimation. `risk_score = CVSS base score × asset weight × 10` with caller-supplied asset criticality (`critical=1.0`, `high=0.8`, `medium=0.6`, `low=0.4`); unscored items rank last. Results reuse `threat_intel_cache` with source `nvd` and TTLs. The Vulnerability prioritization page is `#vulnerabilities`.
- **Still upcoming:**
  - XGBoost URL classification.
  - EPSS exploit-probability ingestion.

### Planned: Behavioral Sandbox — [UPCOMING]
- `GET /api/v1/sandbox/status` looks for `VBoxManage` on PATH or at `C:\Program Files\Oracle\VirtualBox\VBoxManage.exe` and reads `VBoxManage --version` with a timeout. The response reports whether VirtualBox is available and which version was returned. Sandbox readiness stays separate and remains `not_configured`. The `#sandbox` page shows readiness, availability, and version. No sample is executed and no analysis result is produced.
- `GET /api/v1/sandbox/vms` runs `VBoxManage list vms` and `VBoxManage list runningvms` and returns each VM name, UUID, and running status. A missing install or a failed list returns no VMs. The `#sandbox` page shows the discovered VMs or an empty state. No VM is started.
- `GET /api/v1/sandbox/vms/{uuid}/isolation` runs `VBoxManage showvminfo --machinereadable` and reports Pass, Fail, or Unknown for network adapters, shared folders, clipboard, drag-and-drop, and USB. A missing field or a failed command is Unknown, not Pass. The `#sandbox` page shows those checks. No VM setting is changed.
- Planned VirtualBox integration: a later release can run a submitted sample inside a local VirtualBox VM and return only results observed from that run. VM execution is not implemented.

### Phase 5: SOC Incidents & Explainable AI (12–16 days) — [UPCOMING]
- **Target:** Module 7 (Explainable Threat Analysis) & Module 8 (SOC Incident Management)
- **Key Deliverables:**
  - Full SOC incident management: Case ticketing, triage states (New, Investigating, Remediated, Closed).
  - Dual-mode explainability: Direct linear token weights + Async background LIME worker.
  - SOC investigation PDF forensic report generator (FPDF/ReportLab).
  - Real-time incident alert notifications over WebSockets.

### Phase 6: Risk Intelligence & Attack Paths (14–20 days) — [UPCOMING]
- **Target:** Module 5 (Cyber Risk Prediction) & Module 10 (Attack Path Visualization)
- **Key Deliverables:**
  - Asset risk scoring model (0–100 scale across subnets, identities, and endpoints).
  - Graph-based attack path modeling using MITRE ATT&CK framework.
  - Interactive React topology canvas highlighting lateral movement paths.

### Phase 7: AI Copilot, Investment Simulation & Release (15–22 days) — [UPCOMING]
- **Target:** Module 9 (AI Copilot), Module 11 (Security Assumption Testing), Module 12 (Investment Simulation)
- **Key Deliverables:**
  - Conversational AI Copilot assisting analysts with playbook execution.
  - Posture validation testing against security baseline assumptions.
  - Monte Carlo cyber risk investment ROI simulation engine.
  - End-to-end security penetration audit, load testing, and v1.0.0 release.

---

## 3. Phase-Gate Acceptance Criteria

Before transitioning from any phase to the next, the following gate criteria must be satisfied:
1. **100% Automated Test Pass Rate:** All unit, integration, and contract tests pass.
2. **Zero Fabricated Results:** All recorded accuracy metrics and telemetry reflect actual runs.
3. **No Unhandled Migrations:** Alembic schema migrations apply and rollback cleanly.
4. **Documentation Synchronization:** All 5 core tracking files updated to identical states.
5. **Formal Approval:** Explicit stakeholder sign-off prior to opening next branch.

