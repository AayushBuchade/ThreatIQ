"""CEF header parsing into the existing security-event fields."""

import re

_CEF = re.compile(
    r"CEF:(?P<version>\d+)\|(?P<vendor>[^|]*)\|(?P<product>[^|]*)\|(?P<product_version>[^|]*)\|"
    r"(?P<signature>[^|]*)\|(?P<name>[^|]*)\|(?P<severity>[^|]*)\|(?P<extensions>.*)$"
)
_EXT = re.compile(r"(\w+)=((?:\\.|(?!\s\w+=).)*)")


class CefError(ValueError):
    pass


def _severity(raw: str) -> str:
    try:
        value = int(raw.strip())
    except ValueError as exc:
        raise CefError("CEF severity must be an integer from 0 to 10.") from exc
    if value <= 3:
        return "low"
    if value <= 6:
        return "medium"
    if value <= 8:
        return "high"
    return "critical"


def parse_cef(raw: str) -> dict:
    text = (raw or "").strip()
    if text.lower().startswith("cef:"):
        text = text[4:]
        text = "CEF:" + text
    match = _CEF.match(text)
    if match is None:
        # Allow a syslog prefix before CEF:
        index = text.find("CEF:")
        match = _CEF.match(text[index:]) if index >= 0 else None
    if match is None:
        raise CefError("The message is not a CEF record.")
    extensions = {}
    for key, value in _EXT.findall(match.group("extensions") or ""):
        extensions[key] = value.replace("\\=", "=").replace("\\\\", "\\").strip()
    name = match.group("name").strip() or "CEF event"
    message = extensions.get("msg") or name
    return {
        "event_type": (match.group("signature").strip() or "cef.event").lower()[:64],
        "severity": _severity(match.group("severity")),
        "source_ip": extensions.get("src") or None,
        "destination_ip": extensions.get("dst") or None,
        "message": message[:4000],
        "attributes": {
            "cef_vendor": match.group("vendor"),
            "cef_product": match.group("product"),
            "cef_name": name,
            "cef_signature": match.group("signature"),
        },
    }
