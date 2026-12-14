"""Validated, versioned diagnostic input and output models."""

from datetime import datetime
from enum import StrEnum
import ipaddress
import re
from typing import Any, Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


class Status(StrEnum):
    PASS = "PASS"
    FAIL = "FAIL"
    WARNING = "WARNING"
    SKIPPED = "SKIPPED"
    UNKNOWN = "UNKNOWN"


class Confidence(StrEnum):
    CONFIRMED = "CONFIRMED"
    LIKELY = "LIKELY"
    POSSIBLE = "POSSIBLE"
    UNKNOWN = "UNKNOWN"


class Request(BaseModel):
    """Provide a hostname/IP and port, or an HTTP(S) URL.

    URL paths and queries are sent to the endpoint but never included in reports.
    """

    model_config = ConfigDict(extra="forbid")
    target: str = Field(min_length=1, max_length=2048)
    port: int | None = Field(default=None, ge=1, le=65535)
    timeout: float = Field(default=5.0, gt=0, le=30, allow_inf_nan=False)
    tls: bool = False
    method: Literal["HEAD", "GET"] = "HEAD"
    max_redirects: int = Field(default=3, ge=0, le=5)

    @field_validator("target")
    @classmethod
    def validate_target(cls, value: str) -> str:
        if value != value.strip() or any(ord(c) < 33 or ord(c) == 127 for c in value):
            raise ValueError("target contains whitespace or control characters")
        if "://" in value:
            try:
                url = urlsplit(value)
                port = url.port
            except ValueError as exc:
                raise ValueError("invalid URL") from exc
            if url.scheme.lower() not in ("http", "https") or not url.hostname or url.username is not None or url.password is not None or url.fragment or (port is not None and not 1 <= port <= 65535):
                raise ValueError("expected an HTTP(S) URL without credentials or fragment")
            host = url.hostname
        elif any(c in value for c in "/?#@"):
            raise ValueError("expected a hostname or IP address")
        else:
            host = value.strip("[]")
        try:
            ipaddress.ip_address(host)
        except ValueError:
            try:
                ascii_host = host.encode("idna").decode("ascii").rstrip(".")
            except UnicodeError as exc:
                raise ValueError("invalid hostname") from exc
            labels = ascii_host.split(".")
            if len(ascii_host) > 253 or any(not label or len(label) > 63 or not re.fullmatch(r"[A-Za-z0-9_](?:[A-Za-z0-9_-]*[A-Za-z0-9_])?", label) for label in labels):
                raise ValueError("invalid hostname; pass the port separately")
        return value

    @model_validator(mode="after")
    def validate_combination(self):
        if "://" in self.target and self.port is not None:
            raise ValueError("specify the port in the URL, not separately")
        if "://" not in self.target and self.port is None:
            raise ValueError("port is required for a hostname or IP target")
        return self


class CheckResult(BaseModel):
    model_config = ConfigDict(extra="forbid")
    check_id: str
    category: str
    target: str
    status: Status
    started_at: datetime
    completed_at: datetime
    duration_ms: float = Field(ge=0)
    observed: dict[str, Any] = Field(default_factory=dict)
    error_category: str | None = None
    evidence: list[str] = Field(default_factory=list)
    explanation: str = ""
    limitations: list[str] = Field(default_factory=list)
    suggested_next_steps: list[str] = Field(default_factory=list)


class Finding(BaseModel):
    classification: Confidence
    summary: str
    evidence_check_ids: list[str] = Field(default_factory=list)
    reasoning: str


class Report(BaseModel):
    schema_version: Literal["1.0"] = "1.0"
    pathdoctor_version: str
    diagnostic_id: str
    timestamp: datetime
    environment: str
    source: str
    destination: str
    overall_status: Status
    checks: list[CheckResult]
    findings: list[Finding]
    missing_permissions: list[str] = Field(default_factory=list)
    unavailable_checks: list[str] = Field(default_factory=list)
    recommended_next_actions: list[str] = Field(default_factory=list)
    duration_ms: float = Field(ge=0)
