"""
URL and IP reputation.

VirusTotal receives only a URL. AbuseIPDB receives only a public IP.
Email text is never submitted. A missing API key returns unavailable.
Provider failures do not invent reputation numbers.
"""

from __future__ import annotations

import base64
import hashlib
import ipaddress
from datetime import datetime, timedelta, timezone
from typing import Optional
from urllib.parse import urlparse

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.app.core.config import settings
from backend.app.core.logging import logger
from backend.app.models.security_event import SecurityEvent
from backend.app.models.threat_intel_cache import ThreatIntelCache
from backend.app.schemas.security_event import SecurityEventCreate
from backend.app.services.event_pipeline import EventPipelineService
from backend.app.services.phishguard.url_inspector import (
    IP_REGEX,
    SUSPICIOUS_TLDS,
    URL_REGEX,
    defang_url,
)

EVENT_TYPE = "threat.intel.lookup"
VT_URL = "https://www.virustotal.com/api/v3/urls/{url_id}"
ABUSE_URL = "https://api.abuseipdb.com/api/v2/check"
MAX_INDICATORS = 5


class IndicatorError(ValueError):
    """The lookup input is not a URL or a public IP."""


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _as_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _provider(source: str, status: str, detail: str, cached: bool = False, **fields) -> dict:
    result = {
        "source": source,
        "status": status,
        "detail": detail,
        "cached": cached,
    }
    result.update(fields)
    return result


def normalize_url(value: str) -> str:
    raw = (value or "").strip()
    if not raw or len(raw) > 2048 or any(char.isspace() for char in raw):
        raise IndicatorError("Enter one http or https URL.")
    parsed = urlparse(raw)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise IndicatorError("Enter one http or https URL.")
    if parsed.username or parsed.password:
        raise IndicatorError("URLs with embedded credentials are not queried.")
    return parsed._replace(fragment="").geturl()


def normalize_ip(value: str) -> str:
    raw = (value or "").strip()
    try:
        address = ipaddress.ip_address(raw)
    except ValueError as exc:
        raise IndicatorError("Enter one IP address.") from exc
    return str(address)


def _public_ip(value: str) -> bool:
    address = ipaddress.ip_address(value)
    return bool(address.is_global)


def local_url_findings(url: str) -> list[str]:
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    findings = []
    if host and IP_REGEX.fullmatch(host):
        findings.append("Host is an IP address.")
    if host and any(host.endswith(tld) for tld in SUSPICIOUS_TLDS):
        findings.append(f"Host uses a high-risk top-level domain ({host}).")
    if "@" in url:
        findings.append("URL contains an @ sign.")
    if host.startswith("xn--") or ".xn--" in host:
        findings.append("Host contains punycode.")
    labels = [label for label in host.split(".") if label]
    if len(labels) >= 5:
        findings.append(f"Host has {len(labels)} DNS labels.")
    return findings


def local_ip_findings(ip_value: str) -> list[str]:
    address = ipaddress.ip_address(ip_value)
    if address.is_private or address.is_loopback or address.is_link_local or address.is_reserved or address.is_multicast:
        return ["Address is not a public routable IP. No reputation provider was queried."]
    return []


def _read_cache(db: Session, source: str, indicator: str) -> Optional[dict]:
    stmt = select(ThreatIntelCache).where(
        ThreatIntelCache.source == source,
        ThreatIntelCache.indicator == indicator,
    )
    row = db.execute(stmt).scalar_one_or_none()
    if row is None:
        return None
    if _as_utc(row.expires_at) <= _now():
        return None
    payload = dict(row.payload or {})
    payload["cached"] = True
    payload["status"] = row.status
    payload["source"] = source
    return payload


def _write_cache(db: Session, source: str, indicator: str, result: dict, ttl_seconds: int) -> None:
    stored = {key: value for key, value in result.items() if key not in {"cached", "source"}}
    now = _now()
    expires = now + timedelta(seconds=max(ttl_seconds, 0))
    stmt = select(ThreatIntelCache).where(
        ThreatIntelCache.source == source,
        ThreatIntelCache.indicator == indicator,
    )
    row = db.execute(stmt).scalar_one_or_none()
    if row is None:
        row = ThreatIntelCache(
            source=source,
            indicator=indicator,
            status=result["status"],
            payload=stored,
            fetched_at=now,
            expires_at=expires,
        )
        db.add(row)
    else:
        row.status = result["status"]
        row.payload = stored
        row.fetched_at = now
        row.expires_at = expires
    db.commit()


def _ttl_for(status: str) -> int:
    if status in {"ok"}:
        return int(settings.THREAT_INTEL_CACHE_TTL_SECONDS)
    return int(settings.THREAT_INTEL_ERROR_TTL_SECONDS)


def _get(url: str, headers: dict, params: Optional[dict] = None) -> httpx.Response:
    timeout = httpx.Timeout(float(settings.THREAT_INTEL_TIMEOUT_SECONDS))
    with httpx.Client(timeout=timeout, follow_redirects=False) as client:
        return client.get(url, headers=headers, params=params)


def _safe_stats(payload: dict) -> dict:
    attributes = ((payload.get("data") or {}).get("attributes") or {})
    stats = attributes.get("last_analysis_stats") or {}
    required = ("malicious", "suspicious", "harmless", "undetected")
    if not all(isinstance(stats.get(name), int) for name in required):
        raise ValueError("VirusTotal response did not include last_analysis_stats.")
    return {name: int(stats[name]) for name in required}


def query_virustotal(db: Session, url: str) -> dict:
    cached = _read_cache(db, "virustotal", url)
    if cached is not None:
        return cached
    key = (settings.VIRUSTOTAL_API_KEY or "").strip()
    if not key:
        return _provider(
            "virustotal",
            "unavailable",
            "VirusTotal API key is not configured. No reputation was requested.",
        )
    url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
    try:
        response = _get(
            VT_URL.format(url_id=url_id),
            headers={"x-apikey": key, "accept": "application/json"},
        )
    except httpx.TimeoutException:
        result = _provider("virustotal", "error", "VirusTotal timed out. No reputation was returned.")
        _write_cache(db, "virustotal", url, result, _ttl_for("error"))
        return result
    except httpx.HTTPError:
        logger.error("VirusTotal request failed")
        result = _provider("virustotal", "error", "VirusTotal request failed. No reputation was returned.")
        _write_cache(db, "virustotal", url, result, _ttl_for("error"))
        return result

    if response.status_code == 429:
        result = _provider("virustotal", "rate_limited", "VirusTotal rate limit reached. No reputation was returned.")
        _write_cache(db, "virustotal", url, result, _ttl_for("rate_limited"))
        return result
    if response.status_code == 404:
        result = _provider("virustotal", "unknown", "VirusTotal has no report for this URL.")
        _write_cache(db, "virustotal", url, result, _ttl_for("unknown"))
        return result
    if response.status_code >= 400:
        result = _provider(
            "virustotal",
            "error",
            f"VirusTotal returned HTTP {response.status_code}. No reputation was returned.",
        )
        _write_cache(db, "virustotal", url, result, _ttl_for("error"))
        return result
    try:
        stats = _safe_stats(response.json())
    except Exception:
        logger.error("VirusTotal response could not be read")
        result = _provider("virustotal", "error", "VirusTotal response could not be read. No reputation was returned.")
        _write_cache(db, "virustotal", url, result, _ttl_for("error"))
        return result
    result = _provider("virustotal", "ok", "VirusTotal last_analysis_stats.", **stats)
    _write_cache(db, "virustotal", url, result, _ttl_for("ok"))
    return result


def query_abuseipdb(db: Session, ip_value: str) -> dict:
    if not _public_ip(ip_value):
        return _provider(
            "abuseipdb",
            "not_applicable",
            "Address is not public. AbuseIPDB was not queried.",
        )
    cached = _read_cache(db, "abuseipdb", ip_value)
    if cached is not None:
        return cached
    key = (settings.ABUSEIPDB_API_KEY or "").strip()
    if not key:
        return _provider(
            "abuseipdb",
            "unavailable",
            "AbuseIPDB API key is not configured. No reputation was requested.",
        )
    try:
        response = _get(
            ABUSE_URL,
            headers={"Key": key, "Accept": "application/json"},
            params={"ipAddress": ip_value, "maxAgeInDays": 90},
        )
    except httpx.TimeoutException:
        result = _provider("abuseipdb", "error", "AbuseIPDB timed out. No reputation was returned.")
        _write_cache(db, "abuseipdb", ip_value, result, _ttl_for("error"))
        return result
    except httpx.HTTPError:
        logger.error("AbuseIPDB request failed")
        result = _provider("abuseipdb", "error", "AbuseIPDB request failed. No reputation was returned.")
        _write_cache(db, "abuseipdb", ip_value, result, _ttl_for("error"))
        return result

    if response.status_code == 429:
        result = _provider("abuseipdb", "rate_limited", "AbuseIPDB rate limit reached. No reputation was returned.")
        _write_cache(db, "abuseipdb", ip_value, result, _ttl_for("rate_limited"))
        return result
    if response.status_code >= 400:
        result = _provider(
            "abuseipdb",
            "error",
            f"AbuseIPDB returned HTTP {response.status_code}. No reputation was returned.",
        )
        _write_cache(db, "abuseipdb", ip_value, result, _ttl_for("error"))
        return result
    try:
        data = (response.json().get("data") or {})
        score = data.get("abuseConfidenceScore")
        reports = data.get("totalReports")
        if not isinstance(score, int) or not isinstance(reports, int):
            raise ValueError("missing AbuseIPDB counts")
    except Exception:
        logger.error("AbuseIPDB response could not be read")
        result = _provider("abuseipdb", "error", "AbuseIPDB response could not be read. No reputation was returned.")
        _write_cache(db, "abuseipdb", ip_value, result, _ttl_for("error"))
        return result
    result = _provider(
        "abuseipdb",
        "ok",
        "AbuseIPDB abuseConfidenceScore and totalReports.",
        abuse_confidence_score=score,
        total_reports=reports,
        country_code=data.get("countryCode") if isinstance(data.get("countryCode"), str) else None,
    )
    _write_cache(db, "abuseipdb", ip_value, result, _ttl_for("ok"))
    return result


def lookup_url(db: Session, url: str) -> dict:
    normalized = normalize_url(url)
    findings = local_url_findings(normalized)
    return {
        "kind": "url",
        "indicator": defang_url(normalized),
        "alters_ml_probability": False,
        "providers": [
            _provider(
                "local_heuristics",
                "evaluated",
                "Passive URL checks. No network request was made for these findings.",
                findings=findings,
            ),
            query_virustotal(db, normalized),
            _provider("abuseipdb", "not_applicable", "AbuseIPDB checks IP addresses."),
        ],
    }


def lookup_ip(db: Session, ip_value: str) -> dict:
    normalized = normalize_ip(ip_value)
    return {
        "kind": "ip",
        "indicator": normalized,
        "alters_ml_probability": False,
        "providers": [
            _provider(
                "local_heuristics",
                "evaluated",
                "Passive IP classification. No network request was made for these findings.",
                findings=local_ip_findings(normalized),
            ),
            _provider("virustotal", "not_applicable", "VirusTotal is queried for URLs."),
            query_abuseipdb(db, normalized),
        ],
    }


def _candidate_urls(text: str) -> list[str]:
    found = []
    seen = set()
    for raw in URL_REGEX.findall(text or ""):
        try:
            normalized = normalize_url(raw.rstrip(".,;)>'\""))
        except IndicatorError:
            continue
        if normalized in seen:
            continue
        seen.add(normalized)
        found.append(normalized)
        if len(found) >= MAX_INDICATORS:
            break
    return found


def _candidate_ips(text: str) -> list[str]:
    found = []
    seen = set()
    for raw in IP_REGEX.findall(text or ""):
        try:
            normalized = normalize_ip(raw)
        except IndicatorError:
            continue
        if normalized in seen:
            continue
        seen.add(normalized)
        found.append(normalized)
        if len(found) >= MAX_INDICATORS:
            break
    return found


def evidence_for_text(db: Session, text: str) -> dict:
    """
    Reputation for indicators extracted from text.

    The text itself is not sent to VirusTotal or AbuseIPDB.
    """
    indicators = []
    try:
        for url in _candidate_urls(text):
            indicators.append(lookup_url(db, url))
        for ip_value in _candidate_ips(text):
            indicators.append(lookup_ip(db, ip_value))
    except Exception:
        logger.error("Threat intelligence enrichment failed")
        return {
            "alters_ml_probability": False,
            "indicators": indicators,
            "detail": "Threat intelligence lookup failed. The model probability was not changed.",
        }
    return {
        "alters_ml_probability": False,
        "indicators": indicators,
        "detail": "Reputation evidence is separate from the phishing probability.",
    }


def _fingerprint(kind: str, indicator: str) -> str:
    return hashlib.sha256(f"{kind}:{indicator}".encode()).hexdigest()


def _severity(report: dict) -> str:
    for provider in report["providers"]:
        if provider.get("status") == "ok" and (
            int(provider.get("malicious") or 0) > 0
            or int(provider.get("abuse_confidence_score") or 0) > 0
        ):
            return "high"
    local = next((item for item in report["providers"] if item["source"] == "local_heuristics"), None)
    if local and local.get("findings"):
        return "medium"
    return "low"


def record_lookup(db: Session, report: dict) -> tuple[SecurityEvent, bool]:
    fingerprint = _fingerprint(report["kind"], report["indicator"])
    stmt = select(SecurityEvent).where(SecurityEvent.event_type == EVENT_TYPE).order_by(SecurityEvent.id.asc())
    for event in db.execute(stmt).scalars():
        attributes = event.attributes if isinstance(event.attributes, dict) else {}
        if attributes.get("analysis_fingerprint") == fingerprint:
            return event, True
    event_in = SecurityEventCreate(
        event_type=EVENT_TYPE,
        severity=_severity(report),
        message=f"Threat intelligence lookup for {report['indicator']}",
        attributes={
            "analysis_fingerprint": fingerprint,
            "kind": report["kind"],
            "indicator": report["indicator"],
            "providers": report["providers"],
            "alters_ml_probability": False,
            "score_basis": "threat_score is not a reputation score and is stored as 0.",
        },
    )
    saved, _latency = EventPipelineService.ingest_event(db, event_in, threat_score=0.0)
    return saved, False
