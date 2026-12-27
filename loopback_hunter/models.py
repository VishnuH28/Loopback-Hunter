from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


@dataclass
class Finding:
    check: str
    title: str
    status: str  # vulnerable | pass | info | skipped | error
    severity: str  # info | low | medium | high | critical
    target: str
    endpoint: str = ""
    evidence: str = ""
    impact: str = ""
    remediation: str = ""
    cwe: str = ""
    confidence: str = "high"

    @property
    def key(self) -> str:
        return f"{self.target}|{self.check}|{self.endpoint}"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Listener:
    address: str
    port: int
    protocol: str = "tcp"
    pid: int | None = None
    process: str = ""
    bind_scope: str = "unknown"  # loopback | all-interfaces | network

    @property
    def url(self) -> str:
        host = "127.0.0.1" if self.bind_scope in {"loopback", "all-interfaces"} else self.address
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
        return f"http://{host}:{self.port}"

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["url"] = self.url
        return data


@dataclass
class ScanResult:
    target: str
    findings: list[Finding] = field(default_factory=list)
    listeners: list[Listener] = field(default_factory=list)
    tool: str = "loopback-hunter"
    version: str = "1.0.0"

    @property
    def vulnerable(self) -> list[Finding]:
        return [f for f in self.findings if f.status == "vulnerable"]

    @property
    def max_severity(self) -> str:
        if not self.vulnerable:
            return "info"
        return max((f.severity for f in self.vulnerable), key=lambda s: SEVERITY_ORDER[s])

    @property
    def risk_score(self) -> int:
        """Simple, explainable 0-100 score. Not a CVSS replacement."""
        weights = {"critical": 40, "high": 30, "medium": 15, "low": 5, "info": 0}
        return min(100, sum(weights[f.severity] for f in self.vulnerable))

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": self.tool,
            "version": self.version,
            "target": self.target,
            "risk_score": self.risk_score,
            "max_severity": self.max_severity,
            "summary": {
                "vulnerable": len(self.vulnerable),
                "passed": sum(1 for f in self.findings if f.status == "pass"),
                "info": sum(1 for f in self.findings if f.status in {"info", "skipped"}),
            },
            "listeners": [item.to_dict() for item in self.listeners],
            "findings": [item.to_dict() for item in self.findings],
        }
