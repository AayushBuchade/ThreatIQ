"""SPF, DKIM, and DMARC checks from original messages.

Authentication-Results and Received headers are claims, including when they
name a configured receiver. A matching name is not verified provenance.
Operator-supplied SMTP information can be checked, and that result stays
conditional. DKIM runs on the original signed bytes and can use every
signature. DMARC passes only from an aligned independent identifier. It is
not failed while SPF or DKIM evidence is incomplete. Nothing here is
invented, and attachment bytes are never executed.
"""

from __future__ import annotations

import re
from email import message_from_bytes
from email.utils import parseaddr
from typing import Callable

from backend.app.core.config import settings

# Multi-label public suffixes. This is a subset of the public suffix list, used
# so relaxed alignment compares registrable domains rather than the suffix itself.
_PUBLIC_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk",
    "com.au", "net.au", "org.au",
    "co.nz", "co.jp", "co.in", "com.br", "com.mx", "co.za",
    "github.io", "blogspot.com", "appspot.com", "cloudfront.net",
    "azurewebsites.net", "herokuapp.com", "pages.dev", "netlify.app",
    "vercel.app", "workers.dev", "web.app", "firebaseapp.com",
    "s3.amazonaws.com", "blob.core.windows.net",
}
_METHOD = re.compile(r"(?i)^(spf|dkim|dmarc)\s*=\s*([a-z]+)\b(.*)$")
_RECEIVED_IP = re.compile(r"\[(\d{1,3}(?:\.\d{1,3}){3})\]")
_RECEIVED_BY = re.compile(r"(?i)\bby\s+([A-Za-z0-9.\-]+)")
_RECEIVED_FROM = re.compile(r"(?i)\bfrom\s+([A-Za-z0-9.\-]+)")
_CHECKS = ("SPF", "DKIM", "DMARC")


def trusted_receivers() -> set[str]:
    return {item.strip().lower() for item in (settings.AUTH_TRUSTED_RECEIVERS or "").split(",") if item.strip()}


def _normalize_domain(domain: str) -> str:
    text = (domain or "").strip().lower().rstrip(".")
    if not text:
        return ""
    try:
        return text.encode("idna").decode("ascii")
    except UnicodeError:
        return text


def organizational_domain(domain: str) -> str:
    """Registrable domain under relaxed DMARC. A public suffix itself has none."""
    labels = [part for part in _normalize_domain(domain).split(".") if part]
    if not labels:
        return ""
    suffix_len = 1
    for size in (3, 2):
        if len(labels) >= size and ".".join(labels[-size:]) in _PUBLIC_SUFFIXES:
            suffix_len = size
            break
    if len(labels) <= suffix_len:
        return ""
    return ".".join(labels[-(suffix_len + 1):])


def domains_align(from_domain: str, identifier: str, mode: str = "r") -> bool:
    left = _normalize_domain(from_domain)
    right = _normalize_domain(identifier)
    if not left or not right:
        return False
    if (mode or "r").lower().startswith("s"):
        return left == right
    left_org = organizational_domain(left)
    right_org = organizational_domain(right)
    return bool(left_org) and left_org == right_org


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


def _claim_for(parsed: dict, method: str, allowlisted: set[str]) -> dict | None:
    """A receiver name in the message is never verified provenance."""
    found = None
    for claim in parsed.get("claims") or []:
        authserv = (claim.get("authserv_id") or "").lower()
        for item in claim.get("methods") or []:
            if item.get("method") != method:
                continue
            found = {
                "result": item.get("result"),
                "authserv_id": claim.get("authserv_id"),
                "trusted": False,
                "allowlisted": bool(authserv and authserv in allowlisted),
                "detail": item.get("detail") or "",
            }
    return found


def _connecting_ip(client_ip: str | None) -> str | None:
    """Only an operator-supplied address is usable, and it stays conditional."""
    return client_ip or None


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


def _dkim_verify(raw: bytes) -> list[tuple[bool | None, str | None, str | None]]:
    """Verify every DKIM-Signature. One failure does not skip the others."""
    import dkim
    headers = message_from_bytes(raw or b"").get_all("DKIM-Signature", []) or []
    results = []
    for idx, header in enumerate(headers):
        match = re.search(r"(?i)\bd\s*=\s*([A-Za-z0-9.\-]+)", _unfold(str(header)))
        hinted = match.group(1).lower().rstrip(".") if match else None
        verifier = dkim.DKIM(raw)
        try:
            ok = bool(verifier.verify(idx=idx))
        except Exception as exc:
            results.append((None, hinted, exc.__class__.__name__))
            continue
        domain = getattr(verifier, "domain", None)
        if isinstance(domain, bytes):
            domain = domain.decode("utf-8", "replace")
        results.append((ok, _normalize_domain(domain or hinted or ""), None))
    return results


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
            "Pass or fail comes from a DNS check. DKIM uses the original signed bytes. "
            "An operator-supplied connecting IP is conditional SMTP evidence, not a verified session. "
            "Authentication-Results and Received headers stay unverified claims even when they name a configured receiver."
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
                "trusted": False,
                "allowlisted": bool(authserv and authserv.lower() in trusted),
            })
            if len(public) >= 8:
                return public
    return public


def _spf_result(parsed, client_ip, allowlisted, spf_check) -> dict:
    claim = _claim_for(parsed, "spf", allowlisted)
    ip = _connecting_ip(client_ip)
    envelope = parsed["return_path"]["address"]
    if ip and envelope:
        try:
            result, explanation = spf_check(ip, envelope, parsed["return_path"]["domain"] or "unknown")
        except Exception:
            item = _check(
                "SPF",
                "unknown",
                f"SPF DNS evaluation did not complete for {envelope} at {ip}. No pass or fail was assigned.",
                "conditional",
                claim,
            )
            item["provenance"] = "conditional"
            return item
        mapped = _map_spf(str(result))
        word = str(result)
        if mapped == "unknown":
            text = (
                f"SPF returned {word} for {envelope} at {ip}. That is not a pass or a fail. "
                "The connecting IP was supplied by the operator and is not a verified SMTP session."
            )
        else:
            text = (
                f"SPF {word} for {envelope} at {ip}. The connecting IP and Return-Path were supplied "
                f"with the request, not observed as a verified SMTP session. {explanation}"
            ).strip()
        item = _check("SPF", mapped, text, "conditional", claim)
        item["domain"] = parsed["return_path"]["domain"]
        item["provenance"] = "conditional"
        return item
    if claim:
        named = claim.get("authserv_id") or "an unknown host"
        listed = " The name is configured, but a matching name is not verified provenance." if claim.get("allowlisted") else ""
        return _check(
            "SPF",
            "unverified",
            f"A header claims spf={claim.get('result')} at {named}.{listed} "
            "The header was supplied with the message, so it was not accepted.",
            "none",
            claim,
        )
    return _check(
        "SPF",
        "unverified",
        "SPF was not evaluated. It needs a Return-Path and an operator-supplied connecting IP. "
        "An address in a Received header is not used.",
        "none",
        claim,
    )


def _dkim_rows(produced) -> list[tuple]:
    if isinstance(produced, list):
        return produced
    return [produced]


def _dkim_result(parsed, dkim_verify, allowlisted: set[str]) -> dict:
    claim = _claim_for(parsed, "dkim", allowlisted)
    raw = parsed.get("raw")
    if raw and parsed.get("has_dkim_signature"):
        signatures = []
        for ok, domain, error in _dkim_rows(dkim_verify(raw)):
            signed = _normalize_domain(domain or "") or None
            if error or ok is None:
                signatures.append({"domain": signed, "result": "unknown"})
            elif ok:
                signatures.append({"domain": signed, "result": "pass"})
            else:
                signatures.append({"domain": signed, "result": "fail"})
        if not signatures:
            item = _check("DKIM", "unknown", "DKIM verification did not complete. No pass or fail was assigned.", "independent", claim)
            item["provenance"] = "cryptographic"
            return item
        passing = [item["domain"] for item in signatures if item["result"] == "pass" and item.get("domain")]
        described = ", ".join(
            f"{item.get('domain') or 'an unsigned domain'} {item['result']}" for item in signatures
        )
        if passing:
            item = _check(
                "DKIM",
                "pass",
                f"The original message verified DKIM for {', '.join(passing)}. Signatures: {described}.",
                "independent",
                claim,
            )
            item["domain"] = passing[0]
        elif any(item["result"] == "unknown" for item in signatures):
            item = _check(
                "DKIM",
                "unknown",
                f"At least one DKIM signature did not complete. No pass or fail was assigned. Signatures: {described}.",
                "independent",
                claim,
            )
            item["domain"] = next((item["domain"] for item in signatures if item.get("domain")), None)
        else:
            item = _check(
                "DKIM",
                "fail",
                f"None of the DKIM signatures on the original message verified. Signatures: {described}.",
                "independent",
                claim,
            )
            item["domain"] = next((item["domain"] for item in signatures if item.get("domain")), None)
        item["signatures"] = signatures
        item["provenance"] = "cryptographic"
        return item
    if parsed.get("has_dkim_signature"):
        return _check(
            "DKIM",
            "unverified",
            "A DKIM-Signature header is present, but the original body was not supplied, so the signature was not checked.",
            "none",
            claim,
        )
    if claim:
        named = claim.get("authserv_id") or "an unknown host"
        listed = " The name is configured, but a matching name is not verified provenance." if claim.get("allowlisted") else ""
        return _check(
            "DKIM",
            "unverified",
            f"A header claims dkim={claim.get('result')} at {named}.{listed} The header was supplied with the message, so it was not accepted.",
            "none",
            claim,
        )
    return _check("DKIM", "unverified", "No DKIM signature was available to verify.", "none", claim)


def _passing_domains(check: dict) -> list[str]:
    domains = []
    for item in check.get("signatures") or []:
        if item.get("result") == "pass" and item.get("domain"):
            domains.append(item["domain"])
    if not domains and check.get("result") == "pass" and check.get("domain"):
        domains.append(check["domain"])
    return domains


def _evaluated(check: dict) -> str:
    if check.get("source") not in {"independent", "conditional"}:
        return "absent"
    if check.get("result") == "unknown":
        return "unknown"
    if check.get("result") in {"pass", "fail"}:
        return "done"
    return "absent"


def _dmarc_result(parsed, spf, dkim, allowlisted, dns_txt) -> dict:
    claim = _claim_for(parsed, "dmarc", allowlisted)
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
        return _check("DMARC", "unknown", f"No DMARC policy was published for {from_domain}.", "independent", claim)
    aspf = tags.get("aspf", "r")
    adkim = tags.get("adkim", "r")
    policy = tags.get("p", "none")
    dkim_aligned = dkim.get("source") == "independent" and any(
        domains_align(from_domain, domain, adkim) for domain in _passing_domains(dkim)
    )
    spf_aligned = spf.get("source") == "conditional" and spf.get("result") == "pass" and domains_align(
        from_domain, spf.get("domain") or "", aspf
    )
    if dkim_aligned:
        mode = "strict" if adkim.lower().startswith("s") else "relaxed"
        return _check(
            "DMARC",
            "pass",
            f"DMARC passed for {from_domain} because DKIM aligned ({mode}). Policy is p={policy}. No message was rejected.",
            "independent",
            claim,
        )
    if spf_aligned:
        return _check(
            "DMARC",
            "unknown",
            f"SPF aligned for {from_domain} using operator-supplied SMTP information. "
            "That evidence is conditional, so DMARC was not passed or failed. No message was rejected.",
            "conditional",
            claim,
        )
    spf_state = _evaluated(spf)
    dkim_state = _evaluated(dkim)
    if spf_state == "absent" and dkim_state == "absent":
        if claim:
            named = claim.get("authserv_id") or "an unknown host"
            listed = " The name is configured, but a matching name is not verified provenance." if claim.get("allowlisted") else ""
            return _check(
                "DMARC",
                "unverified",
                f"A header claims dmarc={claim.get('result')} at {named}.{listed} "
                "SPF and DKIM were not independently checked, so the claim was not accepted.",
                "none",
                claim,
            )
        return _check(
            "DMARC",
            "unverified",
            f"DMARC was not evaluated for {from_domain} because SPF and DKIM were not checked.",
            "none",
            claim,
        )
    if "unknown" in {spf_state, dkim_state} or "absent" in {spf_state, dkim_state}:
        return _check(
            "DMARC",
            "unknown",
            f"SPF or DKIM evidence for {from_domain} is incomplete, so DMARC was not passed or failed. No message was rejected.",
            "independent",
            claim,
        )
    return _check(
        "DMARC",
        "fail",
        f"DMARC did not pass for {from_domain}. SPF and DKIM were both evaluated and neither produced an aligned independent pass. "
        f"Policy is p={policy}. No message was rejected.",
        "independent",
        claim,
    )
