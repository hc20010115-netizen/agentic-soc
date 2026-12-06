"""Execution layer.

Default is dry-run. The nftables set must be declared with the timeout flag or
the per-element timeout is silently ignored -- a rule meant to expire in an hour
would otherwise be permanent.
"""

from __future__ import annotations

import shlex
import subprocess

SET_DECLARATION = (
    "nft add table inet soc; "
    "nft add set inet soc blackhole { type ipv4_addr; flags timeout; }"
)


def block_command(ip: str, ttl_seconds: int) -> str:
    if ttl_seconds <= 0:
        raise ValueError("ttl must be positive for a block")
    return f"nft add element inet soc blackhole {{ {ip} timeout {ttl_seconds}s }}"


def unblock_all_command() -> str:
    return "nft flush set inet soc blackhole"


def apply(command: str, dry_run: bool = True, runner=subprocess.run) -> dict:
    if dry_run:
        return {"executed": False, "command": command}
    parts = shlex.split(command)
    result = runner(parts, capture_output=True, text=True)
    return {
        "executed": True,
        "command": command,
        "returncode": result.returncode,
        "stderr": (result.stderr or "")[:200],
    }
