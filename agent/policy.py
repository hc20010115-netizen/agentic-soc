"""Guardrails around every action the model asks for.

The model proposes; this module decides. Nothing here trusts the model.
"""

from __future__ import annotations

import ipaddress

from .models import ACTION_TTL, ACTIONS

DEFAULT_WHITELIST = (
    "127.0.0.0/8",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
)


class Decision:
    def __init__(self, allowed: bool, reason: str):
        self.allowed = allowed
        self.reason = reason

    def __repr__(self) -> str:
        return f"Decision(allowed={self.allowed}, reason={self.reason!r})"


class Policy:
    """Whitelist + action allowlist + block-rate limit."""

    def __init__(self, whitelist=None, max_blocks_per_hour: int = 10):
        entries = DEFAULT_WHITELIST if whitelist is None else whitelist
        self.networks = []
        for entry in entries:
            try:
                self.networks.append(ipaddress.ip_network(entry, strict=False))
            except ValueError:
                continue
        self.max_blocks_per_hour = max_blocks_per_hour
        self._blocks: list = []

    def is_whitelisted(self, ip: str) -> bool:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(addr in net for net in self.networks)

    def _prune(self, now: float) -> None:
        self._blocks = [ts for ts in self._blocks if now - ts < 3600]

    def evaluate(self, src_ip: str, action: str, now: float) -> Decision:
        if action not in ACTIONS:
            return Decision(False, "unknown_action")
        if action == "none":
            return Decision(False, "no_action_requested")
        if not src_ip:
            return Decision(False, "missing_source")
        try:
            ipaddress.ip_address(src_ip)
        except ValueError:
            return Decision(False, "invalid_source")
        if self.is_whitelisted(src_ip):
            return Decision(False, "whitelisted")
        self._prune(now)
        if len(self._blocks) >= self.max_blocks_per_hour:
            return Decision(False, "rate_limited")
        self._blocks.append(now)
        return Decision(True, "ok")

    def ttl_for(self, action: str) -> int:
        return ACTION_TTL.get(action, 0)
