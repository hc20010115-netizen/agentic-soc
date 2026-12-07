"""Command line entry point.

    python -m agent.cli triage --input data/sample/eve.jsonl --out results --mock
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time

from .aggregate import aggregate
from .enforce import apply, block_command
from .ledger import Ledger, verify
from .llm import MockLLM, OpenAICompatLLM
from .normalize import normalize_eve
from .policy import Policy
from .prompt import build_user_block


def load_alerts(path: str) -> list:
    alerts = []
    with open(path, "r", encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue
            alert = normalize_eve(event)
            if alert is not None:
                alerts.append(alert)
    return alerts


def run(input_path: str, out_dir: str, window: int, use_mock: bool, enforce: bool):
    os.makedirs(out_dir, exist_ok=True)
    cases_path = os.path.join(out_dir, "cases.jsonl")
    ledger_path = os.path.join(out_dir, "ledger.jsonl")
    if os.path.exists(cases_path):
        os.remove(cases_path)
    if os.path.exists(ledger_path):
        os.remove(ledger_path)

    started = time.time()
    alerts = load_alerts(input_path)
    cases = aggregate(alerts, window)

    client = MockLLM() if use_mock else OpenAICompatLLM()
    policy = Policy()
    ledger = Ledger(ledger_path)

    summary = {"alerts": len(alerts), "cases": len(cases), "blocked": 0, "denied": 0}

    with open(cases_path, "a", encoding="utf-8") as out:
        for case in cases:
            block = build_user_block(case)
            t0 = time.time()
            try:
                verdict = client.judge(block)
            except Exception as exc:  # noqa: BLE001 - degrade, never crash a batch
                verdict = {
                    "verdict": "needs_review",
                    "confidence": 0.0,
                    "attack_ids": [],
                    "evidence": [],
                    "suggested_action": "none",
                    "summary": f"model error: {type(exc).__name__}",
                }
            latency = int((time.time() - t0) * 1000)

            decision = policy.evaluate(
                case.src_ip, verdict.get("suggested_action", "none"), now=time.time()
            )
            command = ""
            if decision.allowed:
                command = block_command(case.src_ip, policy.ttl_for(verdict["suggested_action"]))
                result = apply(command, dry_run=not enforce)
                summary["blocked"] += 1
            else:
                summary["denied"] += 1
                result = {"executed": False, "command": "", "reason": decision.reason}

            case.verdict = verdict
            out.write(json.dumps(case.to_dict(), ensure_ascii=False) + "\n")

            ledger.append(
                {
                    "ts": round(time.time(), 3),
                    "case_id": case.case_id,
                    "model": getattr(client, "name", "unknown"),
                    "verdict": verdict["verdict"],
                    "confidence": verdict["confidence"],
                    "alert_count": case.n_alerts,
                    "suggested_action": verdict["suggested_action"],
                    "policy": decision.reason,
                    "dry_run": not enforce,
                    "latency_ms": latency,
                    "tokens": verdict.get("_usage", {"in": 0, "out": 0}),
                    "command": command,
                    "result": result,
                }
            )

    ok, message = verify(ledger_path)
    summary.update(
        {
            "elapsed_s": round(time.time() - started, 2),
            "model": getattr(client, "name", "unknown"),
            "ledger_ok": ok,
            "ledger_msg": message,
            "compression": round(summary["alerts"] / max(summary["cases"], 1), 2),
        }
    )
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return summary


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="agent.cli")
    sub = parser.add_subparsers(dest="cmd", required=True)

    triage = sub.add_parser("triage", help="normalize, aggregate, judge, record")
    triage.add_argument("--input", required=True)
    triage.add_argument("--out", default="results")
    triage.add_argument("--window", type=int, default=300)
    triage.add_argument("--mock", action="store_true", help="use the deterministic stand-in")
    triage.add_argument("--enforce", action="store_true", help="actually call nftables")

    args = parser.parse_args(argv)
    if args.cmd == "triage":
        run(args.input, args.out, args.window, args.mock, args.enforce)
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
