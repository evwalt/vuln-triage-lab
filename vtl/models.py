"""Normalized finding shape shared by every scanner."""

from dataclasses import dataclass, field

SEVERITY_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "UNKNOWN": 0}


@dataclass(frozen=True)
class Finding:
    asset: str
    source: str  # trivy-os, trivy-lang, baseline, ports
    rule_id: str  # CVE / GHSA id, baseline rule id, or "open-port"
    severity: str  # CRITICAL | HIGH | MEDIUM | LOW | UNKNOWN
    title: str
    package: str = ""  # package name, file path, or host:port
    installed: str = ""
    fixed: str = ""  # fixed version, or "" when no fix exists
    detail: str = ""
    refs: tuple[str, ...] = field(default_factory=tuple)

    @property
    def key(self) -> str:
        """Stable identity across scan runs: same asset, same issue, same component."""
        return f"{self.asset}|{self.source}|{self.rule_id}|{self.package}"

    @property
    def fixable(self) -> bool:
        return bool(self.fixed)
