"""Compute metrics from cases.jsonl and verify the decision ledger.

Every number printed here is produced by running the pipeline; nothing is typed
in by hand. `sample=synthetic` is printed alongside so the claim stays honest.
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import statistics
import sys

from agent.ledger import verify


def load_jsonl(path: str) -> list:
    rows = []
    with open(path, "r", encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    return rows


def _verdict(case: dict) -> dict:
    return case.get("verdict") or {}


def compute(cases: list) -> dict:
    malicious = [c for c in cases if c.get("gt") == "malicious"]
    benign = [c for c in cases if c.get("gt") == "benign"]
    flagged = [c for c in cases if _verdict(c).get("verdict") == "malicious"]
    true_pos = [c for c in flagged if c.get("gt") == "malicious"]

    actioned = [
        c for c in cases if _verdict(c).get("suggested_action") not in (None, "none")
    ]
    action_true = [c for c in actioned if c.get("gt") == "malicious"]

    per_scenario = {}
    for case in malicious:
        name = case.get("scenario", "unknown")
        bucket = per_scenario.setdefault(name, {"total": 0, "caught": 0})
        bucket["total"] += 1
        if _verdict(case).get("verdict") == "malicious":
            bucket["caught"] += 1

    confidences = [
        float(_verdict(c).get("confidence", 0)) for c in cases if _verdict(c)
    ]

    alerts = sum(int(c.get("n_alerts", 0)) for c in cases)
    return {
        "alerts": alerts,
        "cases": len(cases),
        "compression": round(alerts / max(len(cases), 1), 2),
        "malicious_cases": len(malicious),
        "benign_cases": len(benign),
        "flagged_cases": len(flagged),
        "precision": round(len(true_pos) / len(flagged), 3) if flagged else 0.0,
        "recall": round(len(true_pos) / len(malicious), 3) if malicious else 0.0,
        "fp_rate": round(
            len([c for c in flagged if c.get("gt") == "benign"]) / len(benign), 3
        )
        if benign
        else 0.0,
        "action_precision": round(len(action_true) / len(actioned), 3) if actioned else 0.0,
        "actioned_cases": len(actioned),
        "mean_confidence": round(statistics.fmean(confidences), 3) if confidences else 0.0,
        "per_scenario": per_scenario,
    }


def write_csv(metrics: dict, path: str) -> None:
    directory = os.path.dirname(os.path.abspath(path))
    if directory:
        os.makedirs(directory, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(["metric", "value", "sample", "note"])
        for key in (
            "alerts",
            "cases",
            "compression",
            "precision",
            "recall",
            "fp_rate",
            "action_precision",
            "actioned_cases",
            "mean_confidence",
            "ledger_ok",
        ):
            note = "alert-to-case ratio" if key == "compression" else ""
            if key == "ledger_ok":
                writer.writerow([key, metrics.get(key), "-", metrics.get("ledger_msg", "")])
            else:
                writer.writerow([key, metrics.get(key), "synthetic", note])
        for name, bucket in sorted(metrics["per_scenario"].items()):
            value = round(bucket["caught"] / max(bucket["total"], 1), 3)
            writer.writerow([f"recall_{name}", value, "synthetic", f"{bucket['caught']}/{bucket['total']} cases"])


def print_markdown(metrics: dict) -> None:
    print("| metric | value | sample |")
    print("|---|---|---|")
    for key in ("alerts", "cases", "compression", "precision", "recall", "fp_rate",
                "action_precision", "actioned_cases", "mean_confidence"):
        print(f"| {key} | {metrics.get(key)} | synthetic |")
    print(f"| ledger_ok | {metrics.get('ledger_ok')} | - |")
    for name, bucket in sorted(metrics["per_scenario"].items()):
        value = round(bucket["caught"] / max(bucket["total"], 1), 3)
        print(f"| recall_{name} | {value} | {bucket['caught']}/{bucket['total']} cases |")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="eval.report")
    parser.add_argument("--cases", default="results/cases.jsonl")
    parser.add_argument("--ledger", default="results/ledger.jsonl")
    parser.add_argument("--out", default="results/metrics.csv")
    args = parser.parse_args(argv)

    cases = load_jsonl(args.cases)
    metrics = compute(cases)

    ok, message = verify(args.ledger)
    metrics["ledger_ok"] = ok
    metrics["ledger_msg"] = message
    if not ok:
        print(f"WARNING: ledger verification failed: {message}", file=sys.stderr)

    write_csv(metrics, args.out)
    print_markdown(metrics)
    print(f"\nwrote {args.out}")
    return 0 if ok else 2


if __name__ == "__main__":
    raise SystemExit(main())
