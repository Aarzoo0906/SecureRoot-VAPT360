"""Network inventory observations.

An *observation* is a fact a scanner established about a target ("port 443
is open and speaks HTTPS"). It is not a vulnerability: the platform keeps
inventory and findings separate so that a report never lists every open
port as a security issue. Findings are derived from observations only by
explicit rules (see `app.scanners.network.nmap.RISK_RULES`).

Persistence note: the `Finding` model cannot represent inventory (it
requires a severity and is reported as a vulnerability). Storing
observations would need a new table (`network_observations`); until that
milestone the inventory lives in the `AdapterResult` and summary counts go
to the audit log. No migration is introduced for this.
"""
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

PortState = Literal["open", "closed", "filtered", "unfiltered", "open|filtered", "closed|filtered"]
HostState = Literal["up", "down", "unknown", "skipped"]

_MAX_TEXT = 200


def _clean(value: str | None) -> str | None:
    """Scanner strings are data, never executed; still bound and strip them."""
    if value is None:
        return None
    value = " ".join(value.split())
    return value[:_MAX_TEXT] or None


class PortObservation(BaseModel):
    model_config = ConfigDict(extra="forbid")

    protocol: Literal["tcp", "udp", "sctp"]
    port: int = Field(ge=1, le=65535)
    state: PortState
    reason: str | None = None
    service_name: str | None = None
    product: str | None = None
    version: str | None = None
    extra_info: str | None = None
    # Nmap's own confidence in the service identification, 0-10.
    service_confidence: int | None = Field(default=None, ge=0, le=10)

    @field_validator("reason", "service_name", "product", "version", "extra_info")
    @classmethod
    def _bounded(cls, value: str | None) -> str | None:
        return _clean(value)

    @property
    def is_open(self) -> bool:
        return self.state == "open"


class HostObservation(BaseModel):
    model_config = ConfigDict(extra="forbid")

    address: str = Field(min_length=1, max_length=100)
    address_type: Literal["ipv4", "ipv6", "mac"] = "ipv4"
    state: HostState
    state_reason: str | None = None
    hostnames: list[str] = Field(default_factory=list, max_length=20)
    ports: list[PortObservation] = Field(default_factory=list, max_length=65535)

    @field_validator("hostnames")
    @classmethod
    def _hostnames(cls, value: list[str]) -> list[str]:
        cleaned = []
        for name in value:
            name = _clean(name)
            if name and name not in cleaned:
                cleaned.append(name)
        return cleaned

    @field_validator("state_reason")
    @classmethod
    def _reason(cls, value: str | None) -> str | None:
        return _clean(value)

    @property
    def open_ports(self) -> list[PortObservation]:
        return [p for p in self.ports if p.is_open]


class NetworkInventory(BaseModel):
    """Everything one network scan established, as data."""

    model_config = ConfigDict(extra="forbid")

    scanner: str
    scanner_version: str | None = None
    started_at: datetime | None = None
    finished_at: datetime | None = None
    hosts: list[HostObservation] = Field(default_factory=list, max_length=4096)
    hosts_up: int = Field(default=0, ge=0)
    hosts_down: int = Field(default=0, ge=0)
    hosts_total: int = Field(default=0, ge=0)

    @property
    def open_port_count(self) -> int:
        return sum(len(h.open_ports) for h in self.hosts)

    def summary(self) -> dict[str, int]:
        return {
            "hosts_total": self.hosts_total,
            "hosts_up": self.hosts_up,
            "hosts_down": self.hosts_down,
            "open_ports": self.open_port_count,
            "services_identified": sum(
                1 for h in self.hosts for p in h.open_ports if p.service_name
            ),
        }
