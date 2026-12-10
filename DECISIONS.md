# ThreatIQ — Architecture Decision Records (ADR)

**Document Version:** 1.0.0  
**Phase:** Phase 0 (Foundation & Architecture)  
**Status:** Approved  

---

## Index of Architecture Decision Records

- [ADR-001: Modular Monolith Architecture Pattern](#adr-001-modular-monolith-architecture-pattern)
- [ADR-002: Core Technology Stack Rationale](#adr-002-core-technology-stack-rationale)
- [ADR-003: PHISHGUARD Migration & Integration Strategy](#adr-003-phishguard-migration--integration-strategy)
- [ADR-004: Decoupling ML Training from Streaming Inference](#adr-004-decoupling-ml-training-from-streaming-inference)
- [ADR-005: Strict Non-Destructive Security Guarantee](#adr-005-strict-non-destructive-security-guarantee)
- [ADR-006: Dual Database Driver Support (PostgreSQL / SQLite)](#adr-006-dual-database-driver-support-postgresql--sqlite)
- [ADR-007: Best-Effort Redis Streams Publish After Commit](#adr-007-best-effort-redis-streams-publish-after-commit)
- [ADR-008: Optional URL and IP Reputation](#adr-008-optional-url-and-ip-reputation)
- [ADR-009: NVD CVEs Ranked by CVSS and Asset Criticality](#adr-009-nvd-cves-ranked-by-cvss-and-asset-criticality)
- [ADR-010: Email Authentication Uses Original Evidence](#adr-010-email-authentication-uses-original-evidence)

---

### ADR-001: Modular Monolith Architecture Pattern

#### Context
ThreatIQ encompasses 12 interconnected cybersecurity and SOC intelligence modules. A common pitfall in modern security platform engineering is decomposing into distributed microservices prematurely, incurring significant network latency, distributed transaction complexity, RPC failure modes, and CI/CD overhead.

#### Decision
We adopt a **Modular Monolith** architecture for ThreatIQ. Domain components communicate via internal typed interfaces and an asynchronous Redis Streams event bus. Services are structured with strict boundaries within a single codebase.

#### Consequences
- **Positive:** Simplified local development, instantaneous in-process function invocation, zero distributed serialization tax, atomic migrations via Alembic.
- **Negative:** Shared process memory requires strict module boundary discipline to prevent leaky abstractions.
- **Future Evolution:** If a specific workload (e.g. heavy LIME XAI or PCAP parsing) requires independent elastic horizontal scaling, it can be extracted cleanly into an independent container service consuming from the Redis Stream.

---

### ADR-002: Core Technology Stack Rationale

#### Context
The platform requires high-speed asynchronous log ingestion, strict data schema validation, relational persistence, real-time SOC analyst dashboards, and integration with scientific Python ML ecosystems.

#### Decision
- **Backend:** Python 3.13, FastAPI (ASGI async core), Pydantic v2 (C-extension typed schema validation).
- **Persistence:** PostgreSQL 16 with SQLAlchemy 2.0 (declarative mapped columns) and Alembic migrations.
- **Streaming & Cache:** Redis 7 Streams (consumer groups with offset tracking).
- **Frontend:** React 18, Vite 5, Tailwind CSS (fast HMR, dark cyber SOC UI tokens).
- **ML & XAI:** Scikit-learn, XGBoost, Isolation Forest, LIME, SHAP.

#### Consequences
- Optimal balance of developer velocity, execution performance, typed safety, and machine learning compatibility.

---

### ADR-003: PHISHGUARD Migration & Integration Strategy

#### Context
The upstream PHISHGUARD project contains a validated, pre-trained ML model (97.16% accuracy Calibrated Linear SVM on 18,650 verified emails), RFC 822/2822 email parsing, IOC extraction, and LIME explainability. The upstream repository must remain unmodified.

#### Decision
We conducted a comprehensive audit (`docs/PHISHGUARD_MIGRATION_AUDIT.md`) and designed an adapter pattern for Phase 3:
1. Preserve upstream PHISHGUARD intact.
2. Ingest pre-trained `best_model.joblib` and `tfidf_vectorizer.joblib` with cryptographic SHA-256 validation.
3. Decouple the monolithic Streamlit UI into headless FastAPI endpoints and React dashboard views.
4. Separate instantaneous linear token attribution (< 5ms) for real-time triage from heavy LIME perturbations offloaded to background workers.

#### Consequences
- Eliminates redundant model training; provides an immediate enterprise-grade phishing detection capability.

---

### ADR-004: Decoupling ML Training from Streaming Inference

#### Context
Applying machine learning directly within API request loops can lead to severe latency spikes, memory bloat, and non-deterministic behavior during log ingestion spikes.

#### Decision
- **Inference Mode:** Runs as lightweight, stateless services consuming pre-compiled, versioned model binaries (`.joblib` / `.onnx`) using frozen schemas.
- **Training Mode:** Runs as offline batch jobs or scheduled Airflow/Prefect pipelines on dedicated compute, storing artifacts with metadata manifests.
- Models are strictly source-specific: no arbitrary model is applied to incompatible telemetry streams.

#### Consequences
- Inference achieves sub-10ms response times without memory pressure or training interference.

---

### ADR-005: Strict Non-Destructive Security Guarantee

#### Context
Automated cybersecurity tools that execute unverified blocking actions (e.g. killing system processes, dropping production firewall rules, or terminating cloud instances) present catastrophic operational risks to organizations.

#### Decision
ThreatIQ enforces an architectural policy: **Zero Automated Destructive Actions**.
- The platform functions strictly as an intelligence, detection, and decision-support engine.
- Remediation actions generate structured playbooks and require explicit, multi-party manual authorization before execution.
- Configured via `ALLOW_DESTRUCTIVE_ACTIONS=false` and enforced at the middleware/service boundary.

#### Consequences
- Eliminates catastrophic self-inflicted denial-of-service events; builds SOC analyst trust.

---

### ADR-006: Dual Database Driver Support (PostgreSQL / SQLite)

#### Context
Production and containerized deployments utilize PostgreSQL 16 with connection pooling. However, local developer onboarding and CI test pipelines benefit from zero-dependency in-memory execution. Furthermore, Windows sandbox environments restrict socket/pipe IPC between threads.

#### Decision
Using SQLAlchemy 2.0 abstractions, ThreatIQ natively supports:
1. **Production:** `postgresql+psycopg://` / `postgresql+asyncpg://` connecting to PostgreSQL 16.
2. **Local Dev & Testing:** `sqlite:///./threatiq.db` and in-memory SQLite (`sqlite:///:memory:`) with `StaticPool`.
3. Deterministic Alembic migrations compatible across dialect layers.

#### Consequences
- Complete developer flexibility, instant CI test execution, and seamless production readiness.

---

### ADR-007: Best-Effort Redis Streams Publish After Commit

#### Context
Normalized REST, UDP, and TCP events are already stored by `EventPipelineService.ingest_event`. Downstream workers need a stream entry, but Redis is optional and must not block or undo a successful database write.

#### Decision
After the database commit, one publisher appends the normalized event to `REDIS_STREAM_NAME` (default `threatiq:events:normalized`) using `REDIS_URL`. The entry includes `event_id` so consumers can deduplicate. Publishing is off unless `REDIS_STREAMS_ENABLED` is true. Socket connect and command timeouts are 0.5 seconds. Failures are logged and swallowed. There is no transactional outbox and no retry loop, so delivery is not guaranteed.

#### Consequences
- **Positive:** One publish path for every ingestion source. Database ingestion still succeeds when Redis is disabled or unreachable. Hybrid in-process normalization and ML boundaries stay unchanged.
- **Negative:** A crash between commit and `XADD`, or a Redis outage, can leave a persisted event off the stream until a later consumer reads the database.

---

### ADR-008: Optional URL and IP Reputation

#### Context
Phishing analysis needs external reputation context, but API keys may be absent and email content must not leave the host. The calibrated phishing probability is a separate model output.

#### Decision
VirusTotal is called only with a URL, and AbuseIPDB only with a public IP, using `VIRUSTOTAL_API_KEY` and `ABUSEIPDB_API_KEY`. A blank key returns `unavailable` and makes no request. Successful responses, timeouts, and HTTP 429 results are stored in `threat_intel_cache` with `expires_at`. The cache row does not store the API key. Email analysis attaches the evidence and does not modify `phishing_probability`. A recorded lookup uses `threat_score` 0.

#### Consequences
- **Positive:** Missing credentials cannot be mistaken for a clean reputation. Provider quotas are limited by the TTL and by sending only the indicator.
- **Negative:** Without keys, only local heuristics are available. The cache table is shared by PostgreSQL and the local SQLite schema; it does not use a database-native TTL job.

---

### ADR-009: NVD CVEs Ranked by CVSS and Asset Criticality

#### Context
The vulnerability queue needs an authoritative CVSS value and a transparent ordering rule. Asset importance varies, so the same CVE cannot have one universal priority. The NVD API 2.0 permits unauthenticated use but rate limits it, and an API key may not be available.

#### Decision
1. Query NVD API 2.0 by exact `cveId`. `NVD_API_KEY` is optional; when present it is sent only in the `apiKey` request header. Missing keys do not make NVD unavailable.
2. Read CVSS from the NVD record in preference order v4.0, v3.1, v3.0, v2. If NVD supplies no base score, report `unscored`; do not estimate or infer one.
3. Rank with the explicit formula `risk_score = CVSS base score × asset weight × 10`, where the caller selects `critical=1.0`, `high=0.8`, `medium=0.6`, or `low=0.4`. Unscored items sort last.
4. Reuse `threat_intel_cache` with source `nvd` and `expires_at`. Successful lookups use `NVD_CACHE_TTL_SECONDS` (24 hours); timeouts, HTTP 403/429, 404, and parse errors use `NVD_ERROR_TTL_SECONDS` (300 seconds).
5. Expose `POST /api/v1/vulnerabilities/lookup` and `/prioritize` (maximum 25 items) and the `#vulnerabilities` queue dashboard. No remediation action is executed.

#### Consequences
- **Positive:** One deterministic, explainable ranking rule. Missing CVSS data is visible instead of fabricated. A cached NVD outage does not stall the queue, and the optional key only affects rate limits.
- **Negative:** The score is still CVSS-base-only; EPSS, CISA KEV, exploit maturity, and environment exposure are not yet part of the formula. Asset criticality is manually selected until an asset inventory exists. NVD without a key can be rate limited, and the shared cache table has no database-native TTL job.

---

### ADR-010: Email Authentication Uses Original Evidence

#### Context
A pasted `Authentication-Results` header can claim `spf=pass` for any domain. Using that claim as a pass would fabricate authentication. A full mailbox webhook is not available, but an analyst can upload the original `.eml` or paste the headers they received.

#### Decision
1. Run SPF only when a Return-Path exists and the operator supplied the connecting IP. That result is conditional. An address in a Received header is not used, even when the `by` host is listed in `AUTH_TRUSTED_RECEIVERS`.
2. Run DKIM only on the original signed bytes, and verify every `DKIM-Signature`. A header-only paste stays unverified. DMARC can pass when any verified signature aligns.
3. Evaluate DMARC from the published TXT record. Relaxed alignment compares registrable domains and gives a public suffix no organizational domain. The suffix set is a subset of the public suffix list. DMARC passes only from aligned DKIM on the original bytes. Conditional SPF alignment stays Unknown. Fail is used only after both SPF and DKIM were evaluated and neither aligned. No message is rejected.
4. Authentication-Results pasted or uploaded with the message stay unverified, including when the authserv-id is configured. A matching name is not verified provenance.
5. Count attachments and do not decode them for execution. Compute the phishing probability before authentication and leave it unchanged. When no headers are supplied, the simple report stays `not_verified`. Authentication added later is stored on the existing event only when the subject, sender, and header From are the same message. A different message is not updated.

#### Consequences
- **Positive:** Pass and Fail are tied to checks ThreatIQ actually ran. A forged receiver name cannot create a pass. Stored authentication is not copied onto a different message.
- **Negative:** Most pasted messages stay Unverified or Unknown. Operator-supplied SMTP information cannot by itself pass DMARC. The organizational-domain list is a subset of the public suffix list, not the full list.

