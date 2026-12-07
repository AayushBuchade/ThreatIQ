"""SPF, DKIM, and DMARC checks from original messages.

Header Authentication-Results are claims. They count only when the
authserv-id is configured as a trusted receiver. Independent SPF needs a
connecting IP from the operator or from a trusted Received hop, plus a
Return-Path. Independent DKIM needs the original signed bytes. DMARC
alignment uses only those independent results, or a trusted receiver report
when DNS evidence is not available. Nothing here is invented, and attachment
bytes are never executed.
"""

from __future__ import annotations

import re
from email import message_from_bytes
from email.utils import parseaddr
from typing import Callable

from backend.app.core.config import settings

_MULTI_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk",
    "com.au", "net.au", "org.au",
    "co.nz", "co.jp", "co.in", "com.br", "com.mx", "co.za",
}
_METHOD = re.compile(r"(?i)^(spf|dkim|dmarc)\s*=\s*([a-z]+)\b(.*)$")
_RECEIVED_IP = re.compile(r"\[(\d{1,3}(?:\.\d{1,3}){3})\]")
_RECEIVED_BY = re.compile(r"(?i)\bby\s+([A-Za-z0-9.\-]+)")
_RECEIVED_FROM = re.compile(r"(?i)\bfrom\s+([A-Za-z0-9.\-]+)")
_CHECKS = ("SPF", "DKIM", "DMARC")


def trusted_receivers() -> set[str]:
    return {item.strip().lower() for item in (settings.AUTH_TRUSTED_RECEIVERS or "").split(",") if item.strip()}


def organizational_domain(domain: str) -> str:
    """Relaxed DMARC organizational domain. A short public-suffix list avoids treating co.uk as the org."""
    labels = [part for part in (domain or "").lower().rstrip(".").split(".") if part]
    if len(labels) >= 3 and ".".join(labels[-2:]) in _MULTI_SUFFIXES:
        return ".".join(labels[-3:])
    if len(labels) >= 2:
        return ".".join(labels[-2:])
    return ".".join(labels)


def domains_align(from_domain: str, identifier: str, mode: str = "r") -> bool:
    left = (from_domain or "").lower().rstrip(".")
    right = (identifier or "").lower().rstrip(".")
    if not left or not right:
        return False
    if (mode or "r").lower().startswith("s"):
        return left == right
    return organizational_domain(left) == organizational_domain(right)


def _domain_of(address: str) -> str:
    _, email = parseaddr(address or "")
    if "@" not in email:
        return ""
    return email.split("@", 1)[1].lower().rstrip(".")


def _address(value: str) -> dict:
    name, email = parseaddr(value or "")
    return {
        "display": (value or "").strip()[:200],
        "address": email or None,
        "domain": _domain_of(email),
        "name": name or None,
    }


def _unfold(value: str) -> str:
    return re.sub(r"\s+", " ", value or "").strip()


def _auth_results(value: str) -> dict:
    text = _unfold(value)
    parts = [part.strip() for part in text.split(";") if part.strip()]
    authserv = parts[0].split()[0] if parts else ""
    methods = []
    for part in parts[1:]:
        match = _METHOD.match(part.strip())
        if not match:
            continue
        methods.append({
            "method": match.group(1).lower(),
            "result": match.group(2).lower(),
            "detail": part[:180],
        })
    return {"authserv_id": authserv, "methods": methods}


def _received(value: str) -> dict:
    text = _unfold(value)
    ip_match = _RECEIVED_IP.search(text)
    by_match = _RECEIVED_BY.search(text)
    from_match = _RECEIVED_FROM.search(text)
    return {
        "from_host": from_match.group(1) if from_match else None,
        "by": by_match.group(1) if by_match else None,
        "ip": ip_match.group(1) if ip_match else None,
        "text": text[:240],
    }


def parse_email_bytes(raw: bytes) -> dict:
    """Read headers and text. Attachment payloads are counted and skipped."""
    message = message_from_bytes(raw or b"")
    ignored = 0
    plain = []
    html = []
    if message.is_multipart():
        for part in message.walk():
            if part.get_content_maintype() == "multipart":
                continue
            disposition = (part.get_content_disposition() or "").lower()
            if disposition == "attachment" or part.get_filename():
                ignored += 1
                continue
            content_type = part.get_content_type()
            if content_type not in {"text/plain", "text/html"}:
                ignored += 1
                continue
            payload = part.get_payload(decode=True) or b""
            charset = part.get_content_charset() or "utf-8"
            text = payload.decode(charset, "replace")
            if content_type == "text/plain":
                plain.append(text)
            else:
                html.append(text)
    else:
        payload = message.get_payload(decode=True)
        if payload is None:
            payload = str(message.get_payload() or "").encode("utf-8", "replace")
        charset = message.get_content_charset() or "utf-8"
        plain.append(payload.decode(charset, "replace"))
    body = "\n".join(plain).strip() or "\n".join(html).strip()
    return _parsed_from_message(message, body, ignored, raw)


def parse_header_block(text: str) -> dict:
    """Parse a header block. A pasted full message keeps its bytes for DKIM only."""
    normalized = (text or "").replace("\r\n", "\n").strip()
    if "\n\n" not in normalized:
        raw = (normalized + "\n\n").encode("utf-8", "replace")
        signed = None
    else:
        raw = normalized.encode("utf-8", "replace")
        signed = raw
    message = message_from_bytes(raw)
    return _parsed_from_message(message, "", 0, signed)


def _parsed_from_message(message, body: str, ignored: int, raw: bytes | None) -> dict:
    claims = []
    for key in ("Authentication-Results", "Received-SPF"):
        for value in message.get_all(key, []):
            if key == "Received-SPF":
                claims.append(_received_spf(value))
            else:
                claims.append(_auth_results(value))
    received = [_received(value) for value in message.get_all("Received", [])]
    return {
        "subject": _unfold(str(message.get("Subject") or "")),
        "from": _address(str(message.get("From") or "")),
        "reply_to": _address(str(message.get("Reply-To") or "")),
        "return_path": _address(str(message.get("Return-Path") or "")),
        "received": received,
        "claims": [item for item in claims if item.get("authserv_id") or item.get("methods")],
        "has_dkim_signature": bool(message.get("DKIM-Signature")),
        "dkim_domains": _dkim_domains(message),
        "body": body,
        "attachments_ignored": ignored,
        "raw": raw,
    }


def _dkim_domains(message) -> list[str]:
    domains = []
    for value in message.get_all("DKIM-Signature", []):
        match = re.search(r"(?i)\bd\s*=\s*([A-Za-z0-9.\-]+)", _unfold(value))
        if match:
            domain = match.group(1).lower().rstrip(".")
            if domain not in domains:
                domains.append(domain)
    return domains


def _received_spf(value: str) -> dict:
    text = _unfold(value)
    result = text.split()[0].lower() if text else ""
    receiver = ""
    match = re.search(r"(?i)\breceiver\s*=\s*(\S+)", text)
    if match:
        receiver = match.group(1).strip(";")
    return {
        "authserv_id": receiver,
        "methods": [{"method": "spf", "result": result, "detail": text[:180]}] if result else [],
    }


def _map_spf(result: str) -> str:
    if result == "pass":
        return "pass"
    if result == "fail":
        return "fail"
    return "unknown"


def _check(name: str, result: str, explanation: str, source: str, claim: dict | None = None) -> dict:
    return {
        "check": name,
        "result": result,
        "explanation": explanation,
        "source": source,
        "header_claim": claim,
    }


def _claim_for(parsed: dict, method: str, trusted: set[str]) -> dict | None:
    found = None
    for claim in parsed.get("claims") or []:
        authserv = (claim.get("authserv_id") or "").lower()
        for item in claim.get("methods") or []:
            if item.get("method") != method:
                continue
            found = {
                "result": item.get("result"),
                "authserv_id": claim.get("authserv_id"),
                "trusted": bool(authserv and authserv in trusted),
                "detail": item.get("detail") or "",
            }
            if found["trusted"]:
                return found
    return found


def _connecting_ip(parsed: dict, client_ip: str | None, trusted: set[str]) -> tuple[str | None, str]:
    if client_ip:
        return client_ip, "operator"
    for hop in parsed.get("received") or []:
        host = (hop.get("by") or "").lower()
        if hop.get("ip") and host in trusted:
            return hop["ip"], f"received-by {hop.get('by')}"
    return None, ""


def _dns_txt(name: str) -> list[str]:
    import dns.resolver
    resolver = dns.resolver.Resolver()
    resolver.lifetime = 3.0
    try:
        answers = resolver.resolve(name, "TXT")
    except dns.resolver.NXDOMAIN:
        return []
    except dns.resolver.NoAnswer:
        return []
    texts = []
    for item in answers:
        chunks = getattr(item, "strings", None) or []
        texts.append(b"".join(chunks).decode("utf-8", "replace"))
    return texts


def _spf_check(ip: str, sender: str, helo: str) -> tuple[str, str]:
    import spf
    result, explanation = spf.check2(i=ip, s=sender, h=helo or "unknown", timeout=3, querytime=3)
    return str(result), str(explanation)


def _dkim_verify(raw: bytes) -> tuple[bool | None, str | None, str | None]:
    import dkim
    verifier = dkim.DKIM(raw)
    try:
        ok = bool(verifier.verify())
    except Exception as exc:
        return None, None, exc.__class__.__name__
    domain = getattr(verifier, "domain", None)
    if isinstance(domain, bytes):
        domain = domain.decode("utf-8", "replace")
    return ok, (domain or None), None


def _dmarc_tags(records: list[str]) -> dict | None:
    for record in records:
        if "v=dmarc1" not in record.lower():
            continue
        tags = {}
        for part in record.split(";"):
            if "=" not in part:
                continue
            key, value = part.split("=", 1)
            tags[key.strip().lower()] = value.strip()
        return tags
    return None


def authenticate(
    *,
    raw: bytes | None = None,
    header_text: str | None = None,
    client_ip: str | None = None,
    spf_check: Callable | None = None,
    dkim_verify: Callable | None = None,
    dns_txt: Callable | None = None,
) -> dict:
    """Return SPF, DKIM, and DMARC judgements. Missing evidence stays unverified."""
    trusted = trusted_receivers()
    if raw:
        parsed = parse_email_bytes(raw)
    else:
        parsed = parse_header_block(header_text or "")
    spf_check = spf_check or _spf_check
    dkim_verify = dkim_verify or _dkim_verify
    dns_txt = dns_txt or _dns_txt
    checks = {
        "SPF": _spf_result(parsed, client_ip, trusted, spf_check),
        "DKIM": _dkim_result(parsed, dkim_verify, trusted),
        "DMARC": None,
    }
    checks["DMARC"] = _dmarc_result(parsed, checks["SPF"], checks["DKIM"], trusted, dns_txt)
    ordered = [checks[name] for name in _CHECKS]
    from_domain = parsed["from"]["domain"]
    reply_domain = parsed["reply_to"]["domain"]
    if parsed["from"]["address"] and reply_domain and reply_domain != from_domain:
        sender_summary = (
            f"From is {parsed['from']['address']}. Reply-To uses {parsed['reply_to']['address']}. "
            "A different Reply-To is not an authentication result."
        )
    elif parsed["from"]["address"]:
        sender_summary = f"From is {parsed['from']['address']}."
    else:
        sender_summary = "No From address was present in the supplied headers."
    if parsed["return_path"]["address"]:
        sender_summary += f" Return-Path is {parsed['return_path']['address']}."
    return {
        "checks": ordered,
        "from": parsed["from"],
        "reply_to": parsed["reply_to"],
        "return_path": parsed["return_path"],
        "received": [{key: hop.get(key) for key in ("from_host", "by", "ip")} for hop in parsed["received"][:8]],
        "header_claims": _public_claims(parsed, trusted),
        "attachments_ignored": parsed["attachments_ignored"],
        "sender_summary": sender_summary,
        "basis": (
            "Pass or fail is reported only from a DNS check with sufficient original evidence, "
            "or from Authentication-Results added by a configured trusted receiver. "
            "Other header claims stay unverified."
        ),
        "subject": parsed["subject"],
        "body": parsed["body"],
    }


def _public_claims(parsed: dict, trusted: set[str]) -> list[dict]:
    public = []
    for claim in parsed.get("claims") or []:
        authserv = claim.get("authserv_id") or ""
        for item in claim.get("methods") or []:
            public.append({
                "method": item.get("method"),
                "result": item.get("result"),
                "authserv_id": authserv,
                "trusted": bool(authserv and authserv.lower() in trusted),
            })
            if len(public) >= 8:
                return public
    return public


def _spf_result(parsed, client_ip, trusted, spf_check) -> dict:
    claim = _claim_for(parsed, "spf", trusted)
    ip, ip_source = _connecting_ip(parsed, client_ip, trusted)
    envelope = parsed["return_path"]["address"]
    if ip and envelope:
        try:
            result, explanation = spf_check(ip, envelope, parsed["return_path"]["domain"] or "unknown")
        except Exception:
            return _check(
                "SPF",
                "unknown",
                f"SPF DNS evaluation did not complete for {envelope} at {ip}. No pass or fail was assigned.",
                "independent",
                claim,
            )
        mapped = _map_spf(str(result))
        word = str(result)
        if mapped == "unknown":
            text = f"SPF returned {word} for {envelope} at {ip}. That is not a pass or a fail."
        else:
            text = f"SPF {word} for {envelope} at {ip} ({ip_source}). {explanation}".strip()
        item = _check("SPF", mapped, text, "independent", claim)
        item["domain"] = parsed["return_path"]["domain"]
        item["aligned_pass"] = mapped == "pass"
        return item
    if claim and claim.get("trusted") and claim.get("result") in {"pass", "fail"}:
        return _check(
            "SPF",
            claim["result"],
            f"{claim.get('authserv_id')} reported spf={claim['result']}. This was not rechecked by DNS.",
            "trusted_report",
            claim,
        )
    if claim and not claim.get("trusted"):
        return _check(
            "SPF",
            "unverified",
            f"A header claims spf={claim.get('result')} at {claim.get('authserv_id') or 'an unknown host'}. "
            "That receiver is not trusted, and no connecting IP was available for a DNS check.",
            "none",
            claim,
        )
    return _check(
        "SPF",
        "unverified",
        "SPF was not evaluated. A Return-Path and a connecting IP from the operator or a trusted Received hop are required.",
        "none",
        claim,
    )


def _dkim_result(parsed, dkim_verify, trusted: set[str]) -> dict:
    claim = _claim_for(parsed, "dkim", trusted)
    raw = parsed.get("raw")
    if raw and parsed.get("has_dkim_signature"):
        ok, domain, error = dkim_verify(raw)
        if error or ok is None:
            return _check(
                "DKIM",
                "unknown",
                "DKIM verification did not complete. No pass or fail was assigned.",
                "independent",
                claim,
            )
        if ok:
            signed = domain or (parsed.get("dkim_domains") or [None])[0]
            item = _check("DKIM", "pass", f"The original message verified a DKIM signature for {signed or 'the signed domain'}.", "independent", claim)
            item["domain"] = signed
            item["aligned_pass"] = True
            return item
        item = _check("DKIM", "fail", "The original message has a DKIM signature that did not verify.", "independent", claim)
        item["domain"] = (parsed.get("dkim_domains") or [None])[0]
        item["aligned_pass"] = False
        return item
    if parsed.get("has_dkim_signature"):
        return _check(
            "DKIM",
            "unverified",
            "A DKIM-Signature header is present, but the original body was not supplied, so the signature was not checked.",
            "none",
            claim,
        )
    if claim and claim.get("trusted") and claim.get("result") in {"pass", "fail"}:
        return _check(
            "DKIM",
            claim["result"],
            f"{claim.get('authserv_id')} reported dkim={claim['result']}. The signature was not rechecked here.",
            "trusted_report",
            claim,
        )
    if claim and not claim.get("trusted"):
        return _check(
            "DKIM",
            "unverified",
            f"A header claims dkim={claim.get('result')} at {claim.get('authserv_id') or 'an unknown host'}. That receiver is not trusted.",
            "none",
            claim,
        )
    return _check("DKIM", "unverified", "No DKIM signature or trusted DKIM report was available.", "none", claim)


def _dmarc_result(parsed, spf, dkim, trusted, dns_txt) -> dict:
    claim = _claim_for(parsed, "dmarc", trusted)
    from_domain = parsed["from"]["domain"]
    if not from_domain:
        return _check("DMARC", "unverified", "No From domain was available, so DMARC was not evaluated.", "none", claim)
    try:
        records = list(dns_txt(f"_dmarc.{from_domain}"))
        org = organizational_domain(from_domain)
        if org and org != from_domain:
            records.extend(dns_txt(f"_dmarc.{org}"))
    except Exception:
        return _check(
            "DMARC",
            "unknown",
            f"The DMARC record for {from_domain} could not be retrieved. No pass or fail was assigned.",
            "independent",
            claim,
        )
    tags = _dmarc_tags(records)
    if tags is None:
        if claim and claim.get("trusted") and claim.get("result") in {"pass", "fail"}:
            return _check(
                "DMARC",
                claim["result"],
                f"No DMARC record was retrieved. {claim.get('authserv_id')} reported dmarc={claim['result']}.",
                "trusted_report",
                claim,
            )
        return _check("DMARC", "unknown", f"No DMARC policy was published for {from_domain}.", "independent", claim)
    aspf = tags.get("aspf", "r")
    adkim = tags.get("adkim", "r")
    policy = tags.get("p", "none")
    spf_pass = spf.get("result") == "pass" and spf.get("source") == "independent" and domains_align(from_domain, spf.get("domain") or "", aspf)
    dkim_domain = dkim.get("domain") or ""
    dkim_pass = dkim.get("result") == "pass" and dkim.get("source") == "independent" and domains_align(from_domain, dkim_domain, adkim)
    if spf_pass or dkim_pass:
        aligned = "SPF" if spf_pass else "DKIM"
        mode = aspf if aligned == "SPF" else adkim
        return _check(
            "DMARC",
            "pass",
            f"DMARC passed for {from_domain} because {aligned} aligned ({'strict' if mode.lower().startswith('s') else 'relaxed'}). Policy is p={policy}. No message was rejected.",
            "independent",
            claim,
        )
    independent = [item for item in (spf, dkim) if item.get("source") == "independent"]
    if not independent:
        if claim and claim.get("trusted") and claim.get("result") in {"pass", "fail"}:
            return _check(
                "DMARC",
                claim["result"],
                f"{claim.get('authserv_id')} reported dmarc={claim['result']}. Independent SPF and DKIM were not available to recheck alignment.",
                "trusted_report",
                claim,
            )
        if claim and not claim.get("trusted"):
            return _check(
                "DMARC",
                "unverified",
                f"A header claims dmarc={claim.get('result')} at {claim.get('authserv_id') or 'an unknown host'}. That receiver is not trusted, and SPF and DKIM were not independently checked.",
                "none",
                claim,
            )
        return _check("DMARC", "unverified", f"DMARC was not evaluated for {from_domain} because SPF and DKIM were not independently checked.", "none", claim)
    if any(item.get("result") == "unknown" for item in independent) and not any(item.get("result") in {"pass", "fail"} for item in independent):
        return _check("DMARC", "unknown", f"An identifier check for {from_domain} did not complete, so DMARC was not passed or failed.", "independent", claim)
    return _check(
        "DMARC",
        "fail",
        f"DMARC did not pass for {from_domain}. Neither SPF nor DKIM produced an aligned pass. Policy is p={policy}. No message was rejected.",
        "independent",
        claim,
    )
