"""Append-only, hash-chained decision ledger.

Every agent decision is written with the hash of the previous record, so a
silent edit to line N invalidates every line after it. This is the difference
between "the model said so" and "here is the auditable trace".
"""

from __future__ import annotations

import hashlib
import json
import os

GENESIS = "0" * 64


def _canonical(record: dict) -> str:
    return json.dumps(record, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


class Ledger:
    def __init__(self, path: str):
        self.path = path
        directory = os.path.dirname(os.path.abspath(path))
        if directory:
            os.makedirs(directory, exist_ok=True)
        self.prev_hash = self._last_hash()

    def _last_hash(self) -> str:
        if not os.path.exists(self.path):
            return GENESIS
        last = GENESIS
        with open(self.path, "r", encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                try:
                    last = json.loads(line).get("hash", last)
                except json.JSONDecodeError:
                    continue
        return last

    def append(self, record: dict) -> dict:
        entry = dict(record)
        entry["prev_hash"] = self.prev_hash
        entry["hash"] = hashlib.sha256(_canonical(entry).encode("utf-8")).hexdigest()
        with open(self.path, "a", encoding="utf-8") as handle:
            handle.write(_canonical(entry) + "\n")
        self.prev_hash = entry["hash"]
        return entry


def verify(path: str) -> tuple[bool, str]:
    """Recompute the chain. Returns (ok, message)."""
    if not os.path.exists(path):
        return False, f"ledger not found: {path}"
    expected_prev = GENESIS
    count = 0
    with open(path, "r", encoding="utf-8") as handle:
        for lineno, line in enumerate(handle, start=1):
            line = line.strip()
            if not line:
                continue
            try:
                entry = json.loads(line)
            except json.JSONDecodeError as exc:
                return False, f"line {lineno}: not JSON ({exc})"
            stored = entry.get("hash")
            body = {k: v for k, v in entry.items() if k != "hash"}
            recomputed = hashlib.sha256(_canonical(body).encode("utf-8")).hexdigest()
            if stored != recomputed:
                return False, f"line {lineno}: hash mismatch"
            if body.get("prev_hash") != expected_prev:
                return False, f"line {lineno}: broken chain"
            expected_prev = stored
            count += 1
    return True, f"{count} records verified"
