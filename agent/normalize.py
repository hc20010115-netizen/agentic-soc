"""Turn Suricata eve.json events into normalized Alert objects."""

from __future__ import annotations

from datetime import datetime

from .models import Alert, sanitize

_TS_FORMATS = (
    "%Y-%m-%dT%H:%M:%S.%f%z",
    "%Y-%m-%dT%H:%M:%S%z",
    "%Y-%m-%dT%H:%M:%S.%f",
    "%Y-%m-%dT%H:%M:%S",
)


def parse_ts(value) -> float:
    """Parse a Suricata timestamp into epoch seconds. 0.0 when unparseable."""
    if isinstance(value, (int, float)):
        return float(value)
    if not value:
        return 0.0
    text = str(value).strip()
    for fmt in _TS_FORMATS:
        try:
            return datetime.strptime(text, fmt).timestamp()
        except ValueError:
            continue
    try:
        return datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return 0.0


def _int(value, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def normalize_eve(event: dict, gt_label: str = "") -> Alert | None:
    """Normalize one eve.json event. Returns None for non-alert events.

    Only alert events are normalized on purpose: Zeek-style flow metadata is
    attached as enrichment, never as a detection input.
    """
    if not isinstance(event, dict):
        return None
    if event.get("event_type") != "alert":
        return None

    alert_block = event.get("alert") or {}
    http_block = event.get("http") or {}
    dns_block = event.get("dns") or {}

    return Alert(
        ts=parse_ts(event.get("timestamp")),
        src_ip=sanitize(event.get("src_ip"), 64),
        dst_ip=sanitize(event.get("dest_ip"), 64),
        src_port=_int(event.get("src_port")),
        dst_port=_int(event.get("dest_port")),
        proto=sanitize(event.get("proto"), 16),
        rule_id=sanitize(alert_block.get("signature_id"), 32),
        rule_name=sanitize(alert_block.get("signature"), 160),
        category=sanitize(alert_block.get("category"), 80),
        severity=_int(alert_block.get("severity"), 3),
        app_proto=sanitize(event.get("app_proto"), 32),
        http_ua=sanitize(http_block.get("http_user_agent")),
        dns_query=sanitize(dns_block.get("rrname")),
        gt_label=sanitize(gt_label or event.get("_label", ""), 32),
    )
