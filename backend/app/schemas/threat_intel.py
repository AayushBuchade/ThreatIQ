"""Reputation lookup models. These numbers are provider results, not the phishing probability."""

from typing import Optional

from pydantic import BaseModel, Field, model_validator


class ThreatIntelLookupRequest(BaseModel):
    url: str = Field(default="", max_length=2048)
    ip: str = Field(default="", max_length=64)
    record: bool = False

    @model_validator(mode="after")
    def exactly_one_indicator(self):
        has_url = bool(self.url.strip())
        has_ip = bool(self.ip.strip())
        if has_url == has_ip:
            raise ValueError("Provide one URL or one IP address.")
        return self


class ThreatIntelProvider(BaseModel):
    source: str
    status: str
    detail: str
    cached: bool = False
    findings: list[str] = Field(default_factory=list)
    malicious: Optional[int] = None
    suspicious: Optional[int] = None
    harmless: Optional[int] = None
    undetected: Optional[int] = None
    abuse_confidence_score: Optional[int] = None
    total_reports: Optional[int] = None
    country_code: Optional[str] = None


class ThreatIntelIndicator(BaseModel):
    kind: str
    indicator: str
    alters_ml_probability: bool = False
    providers: list[ThreatIntelProvider]


class ThreatIntelLookupResponse(ThreatIntelIndicator):
    recorded: bool = False
    duplicate: bool = False
    event_id: Optional[str] = None
    record_error: Optional[str] = None


class ThreatIntelligenceBlock(BaseModel):
    alters_ml_probability: bool = False
    indicators: list[ThreatIntelIndicator] = Field(default_factory=list)
    detail: str = ""
