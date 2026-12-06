"""Collapse raw alerts into investigation cases.

200 alerts from one scanner is one investigation, not 200. Aggregation is what
makes the LLM step affordable and what makes the metrics meaningful.
"""

from __future__ import annotations

import hashlib
from collections import defaultdict

from .models import Alert, Case


def rule_family(alert: Alert) -> str:
    """Group key for related detections."""
    return (alert.category or "unknown").strip().lower()


def case_id_for(src_ip: str, family: str, window_start: int) -> str:
    raw = f"{src_ip}|{family}|{window_start}".encode()
    return hashlib.sha1(raw).hexdigest()[:12]


def aggregate(alerts: list, window_seconds: int = 300) -> list[Case]:
    """Bucket alerts by (src_ip, rule family) inside fixed time windows."""
    if window_seconds <= 0:
        raise ValueError("window_seconds must be positive")

    buckets: dict = defaultdict(list)
    for alert in alerts:
        window_start = int(alert.ts // window_seconds) * window_seconds
        buckets[(alert.src_ip, rule_family(alert), window_start)].append(alert)

    cases = []
    for (src_ip, family, window_start), items in sorted(
        buckets.items(), key=lambda kv: (kv[0][2], kv[0][0])
    ):
        items.sort(key=lambda a: a.ts)
        cases.append(
            Case(
                case_id=case_id_for(src_ip, family, window_start),
                src_ip=src_ip,
                rule_family=family,
                window_start=float(window_start),
                window_end=float(window_start + window_seconds),
                alerts=items,
            )
        )
    return cases
