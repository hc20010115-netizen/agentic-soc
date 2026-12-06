"""Data models shared by the triage pipeline."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

VERDICTS = ("malicious", "benign", "needs_review")
ACTIONS = ("none", "block_1h", "block_24h")
ACTION_TTL = {"none": 0, "block_1h": 3600, "block_24h": 86400}
MAX_FIELD_LEN = 200


def sanitize(value: Any, limit: int = MAX_FIELD_LEN) -> str:
    """Make an attacker-controlled string safe to embed in a prompt.

    Newlines and control characters are a prompt-injection surface: they let a
    crafted field look like a new instruction or a new message. Replace them,
    collapse whitespace, then truncate.
    """
    if value is None:
        return ""
    text = str(value)
    chars = []
    for ch in text:
        if ch in "\r\n\t\u2028\u2029" or ord(ch) < 32 or ord(ch) == 127:
            chars.append(" ")
        else:
            chars.append(ch)
    return " ".join("".join(chars).split())[:limit]


@dataclass
class Alert:
    """One normalized detection event."""

    ts: float
    src_ip: str = ""
    dst_ip: str = ""
    src_port: int = 0
    dst_port: int = 0
    proto: str = ""
    rule_id: str = ""
    rule_name: str = ""
    category: str = ""
    severity: int = 3  # Suricata convention: 1 = high, 3 = low
    app_proto: str = ""
    http_ua: str = ""
    dns_query: str = ""
    gt_label: str = ""  # ground truth, evaluation only

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class Case:
    """A group of related alerts treated as one investigation."""

    case_id: str
    src_ip: str
    rule_family: str
    window_start: float
    window_end: float
    alerts: list = field(default_factory=list)
    asset_tags: list = field(default_factory=list)
    verdict: dict = field(default_factory=dict)

    @property
    def n_alerts(self) -> int:
        return len(self.alerts)

    @property
    def min_severity(self) -> int:
        return min((a.severity for a in self.alerts), default=3)

    @property
    def gt(self) -> str:
        """Ground truth rolled up from the alerts, evaluation only."""
        labels = [a.gt_label for a in self.alerts if a.gt_label]
        if not labels:
            return "unknown"
        if any(label.startswith("malicious") for label in labels):
            return "malicious"
        if any(label.startswith("benign") for label in labels):
            return "benign"
        return labels[0]

    @property
    def scenario(self) -> str:
        """Scenario name from the ground-truth label, evaluation only."""
        for alert in self.alerts:
            if alert.gt_label:
                return alert.gt_label.split(":")[-1]
        return "unknown"

    def to_dict(self) -> dict:
        return {
            "case_id": self.case_id,
            "src_ip": self.src_ip,
            "rule_family": self.rule_family,
            "window_start": self.window_start,
            "window_end": self.window_end,
            "n_alerts": self.n_alerts,
            "min_severity": self.min_severity,
            "asset_tags": self.asset_tags,
            "verdict": self.verdict,
            "gt": self.gt,
            "scenario": self.scenario,
        }
