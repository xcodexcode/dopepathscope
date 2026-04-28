from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal


Protocol = Literal["tcp", "udp", "icmp"]
Verdict = Literal["reachable", "blocked", "unrouted", "unknown"]
Confidence = Literal["high", "medium", "low"]


@dataclass(frozen=True)
class Flow:
    destination: str
    source: str | None = None
    protocol: Protocol = "tcp"
    port: int | None = None

    def label(self) -> str:
        parts = []
        if self.source:
            parts.append(self.source)
            parts.append("->")
        parts.append(self.destination)
        parts.append(self.protocol)
        if self.port is not None:
            parts.append(str(self.port))
        return " ".join(parts)


@dataclass(frozen=True)
class Evidence:
    title: str
    detail: str
    source: str = "snapshot"
    severity: Literal["info", "warning", "error"] = "info"
    raw: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class FirewallDecision:
    verdict: Literal["accept", "drop", "reject", "return", "unknown"]
    engine: str
    chain: str
    rule: str
    index: int | None = None
    confidence: Confidence = "medium"

    @property
    def blocks(self) -> bool:
        return self.verdict in {"drop", "reject"}


@dataclass(frozen=True)
class RouteDecision:
    destination: str
    dev: str | None = None
    gateway: str | None = None
    preferred_source: str | None = None
    table: str | None = None
    raw: dict[str, Any] = field(default_factory=dict)

    def describe(self) -> str:
        parts = [self.destination]
        if self.gateway:
            parts.extend(["via", self.gateway])
        if self.dev:
            parts.extend(["dev", self.dev])
        if self.preferred_source:
            parts.extend(["src", self.preferred_source])
        if self.table:
            parts.extend(["table", self.table])
        return " ".join(parts)


@dataclass(frozen=True)
class Analysis:
    flow: Flow
    verdict: Verdict
    confidence: Confidence
    root_cause: str
    route: RouteDecision | None = None
    firewall: FirewallDecision | None = None
    evidence: tuple[Evidence, ...] = ()
    next_checks: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "flow": {
                "source": self.flow.source,
                "destination": self.flow.destination,
                "protocol": self.flow.protocol,
                "port": self.flow.port,
            },
            "verdict": self.verdict,
            "confidence": self.confidence,
            "root_cause": self.root_cause,
            "route": None if self.route is None else {
                "destination": self.route.destination,
                "dev": self.route.dev,
                "gateway": self.route.gateway,
                "preferred_source": self.route.preferred_source,
                "table": self.route.table,
            },
            "firewall": None if self.firewall is None else {
                "verdict": self.firewall.verdict,
                "engine": self.firewall.engine,
                "chain": self.firewall.chain,
                "rule": self.firewall.rule,
                "index": self.firewall.index,
                "confidence": self.firewall.confidence,
            },
            "evidence": [
                {
                    "title": item.title,
                    "detail": item.detail,
                    "source": item.source,
                    "severity": item.severity,
                    "raw": item.raw,
                }
                for item in self.evidence
            ],
            "next_checks": list(self.next_checks),
        }
