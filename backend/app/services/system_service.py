"""
ThreatIQ System Service
Maintains platform status, module catalogs, and service health evaluations.
"""

import time
from typing import List, Dict, Any
from backend.app.core.config import settings
from backend.app.schemas.system import ModuleStatus

# Server start timestamp for uptime calculation
START_TIME = time.time()

# 12 Target Platform Modules Definition and Current Lifecycle Status
PLATFORM_MODULES: List[Dict[str, Any]] = [
    {
        "id": 1,
        "name": "Real-Time Security Log Monitoring",
        "target_phase": 1,
        "status": "In Progress",
        "tech_scope": "Syslog UDP/TCP and CEF ingest",
        "description": "Stored security events from syslog and CEF. Live Monitoring polls the database. WebSocket streaming is not implemented."
    },
    {
        "id": 2,
        "name": "AI Anomaly Detection",
        "target_phase": 2,
        "status": "In Progress",
        "tech_scope": "On-demand Isolation Forest",
        "description": "Scores one stored event from earlier rows. No persisted model or offline training pipeline."
    },
    {
        "id": 3,
        "name": "Live Gmail/Outlook Phishing Protection",
        "target_phase": 3,
        "status": "In Progress",
        "tech_scope": "Calibrated Linear SVM",
        "description": "Local email analysis and a browser extension. No mailbox webhook."
    },
    {
        "id": 4,
        "name": "Malicious URL Intelligence",
        "target_phase": 4,
        "status": "In Progress",
        "tech_scope": "Local URL checks / optional VirusTotal",
        "description": "Defanged URL checks and optional provider lookups. No XGBoost model is trained."
    },
    {
        "id": 5,
        "name": "Cyber Risk Prediction & Monitoring",
        "target_phase": 6,
        "status": "In Progress",
        "tech_scope": "Stored-event inventory index",
        "description": "Counts stored severities and open incidents. It is not a breach-likelihood model."
    },
    {
        "id": 6,
        "name": "Vulnerability Prioritization",
        "target_phase": 4,
        "status": "In Progress",
        "tech_scope": "NVD CVE / CVSS / Asset Criticality",
        "description": "NVD CVE records ranked by CVSS base score and caller-supplied asset criticality, with TTL caching."
    },
    {
        "id": 7,
        "name": "Explainable Threat Analysis",
        "target_phase": 5,
        "status": "In Progress",
        "tech_scope": "Stored attributes and Isolation Forest z-scores",
        "description": "Shows stored phishing fields and anomaly deviations. LIME and SHAP are not computed."
    },
    {
        "id": 8,
        "name": "SOC Incident Management",
        "target_phase": 5,
        "status": "In Progress",
        "tech_scope": "Incident records linked to events",
        "description": "Create and update incident status for stored events. PDF reports are not generated."
    },
    {
        "id": 9,
        "name": "AI Security Copilot",
        "target_phase": 7,
        "status": "In Progress",
        "tech_scope": "Database search over stored records",
        "description": "Answers by listing matching stored events and incidents. No external language model is called."
    },
    {
        "id": 10,
        "name": "Attack Path Visualization",
        "target_phase": 6,
        "status": "In Progress",
        "tech_scope": "Counts of stored source and destination IPs",
        "description": "Draws edges only from stored events. No MITRE ATT&CK graph is inferred."
    },
    {
        "id": 11,
        "name": "Security Assumption Validation",
        "target_phase": 7,
        "status": "In Progress",
        "tech_scope": "Local configuration checks",
        "description": "Reports model file, sklearn pin, destructive-action flag, and whether optional API keys are set."
    },
    {
        "id": 12,
        "name": "Risk Investment Simulation",
        "target_phase": 7,
        "status": "In Progress",
        "tech_scope": "Seeded simulation from supplied inputs",
        "description": "Monte Carlo loss from caller-supplied bounds. It is not an observed financial result."
    }
]


def get_uptime_seconds() -> float:
    """Returns uptime of current server process in seconds."""
    return round(time.time() - START_TIME, 2)


def get_platform_modules() -> List[ModuleStatus]:
    """Returns catalog of all 12 platform modules."""
    return [ModuleStatus(**m) for m in PLATFORM_MODULES]

