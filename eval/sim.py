"""Synthetic eve.json generator.

Why synthetic: the pipeline, the tests and CI must run with no captured pcap,
no Docker and no API key. The tradeoff is explicit -- every number derived from
this data is labelled `synthetic` in the README, and the generator is in the
repo so anyone can re-run it and get the same output.

Replace with a real pcap replay and the pipeline above this layer is unchanged.
"""

from __future__ import annotations

import argparse
import json
import os
import random
from datetime import datetime, timedelta, timezone

BASE_TS = 1796054400.0  # 2026-12-01T00:00:00Z, fixed so output is reproducible
TZ = timezone(timedelta(hours=8))
DEST_IP = "198.51.100.10"

SCENARIOS = (
    {
        "name": "port_scan",
        "label": "malicious",
        "category": "Attempted Information Leak",
        "signatures": [
            ("1000001", "ET SCAN Potential SSH Scan"),
            ("1000002", "ET SCAN Nmap Scripting Engine User-Agent Detected"),
        ],
        "ports": [22, 80, 443, 3306, 6379],
        "ua": "",
        "volume": (18, 45),
    },
    {
        "name": "ssh_bruteforce",
        "label": "malicious",
        "category": "Attempted Administrator Privilege Gain",
        "signatures": [
            ("2001219", "ET SCAN Potential SSH Scan Outbound"),
            ("2000003", "ET BRUTE_FORCE SSH authentication failure"),
        ],
        "ports": [22],
        "ua": "",
        "volume": (25, 60),
    },
    {
        "name": "web_dir_bruteforce",
        "label": "malicious",
        "category": "Web Application Attack",
        "signatures": [("2000004", "ET WEB_SPECIFIC_APPS ffuf directory bruteforce")],
        "ports": [80, 443],
        "ua": "ffuf/2.1.0",
        "volume": (30, 80),
    },
    {
        "name": "web_vuln_probe",
        "label": "malicious",
        "category": "Web Application Attack",
        "signatures": [
            ("2000005", "ET WEB_SERVER Nikto Scanner UA"),
            ("2000006", "ET WEB_SERVER SQL Injection Attempt"),
        ],
        "ports": [80, 443],
        "ua": "Mozilla/5.00 (Nikto/2.5.0)",
        "volume": (12, 35),
    },
    {
        "name": "benign_crawler",
        "label": "benign",
        "category": "Not Suspicious Traffic",
        "signatures": [("3000001", "ET POLICY HTTP Request to a *.example.com Domain")],
        "ports": [80, 443],
        "ua": "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
        "volume": (8, 20),
    },
    {
        "name": "benign_monitor",
        "label": "benign",
        "category": "Misc activity",
        "signatures": [("3000002", "ET INFO Health Check Request")],
        "ports": [443],
        "ua": "UptimeRobot/2.0",
        "volume": (10, 25),
    },
)


def _ts_string(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, TZ).strftime("%Y-%m-%dT%H:%M:%S.%f") + "+0800"


def generate(per_scenario: int = 4, seed: int = 7) -> list:
    """Return a list of Suricata-shaped alert events."""
    rng = random.Random(seed)
    events = []
    host_index = 0

    for scenario in SCENARIOS:
        for index in range(per_scenario):
            host_index += 1
            prefix = "192.0.2" if scenario["label"] == "malicious" else "203.0.113"
            src_ip = f"{prefix}.{host_index}"
            count = rng.randint(*scenario["volume"])
            base = BASE_TS + (host_index % 3) * 3600
            signature_id, signature = rng.choice(scenario["signatures"])
            app_proto = "http" if 80 in scenario["ports"] else "tls"

            for _ in range(count):
                ts = base + rng.randint(0, 240)
                event = {
                    "timestamp": _ts_string(ts),
                    "event_type": "alert",
                    "src_ip": src_ip,
                    "src_port": rng.randint(32768, 60999),
                    "dest_ip": DEST_IP,
                    "dest_port": rng.choice(scenario["ports"]),
                    "proto": "TCP",
                    "app_proto": app_proto,
                    "alert": {
                        "action": "allowed",
                        "gid": 1,
                        "signature_id": int(signature_id),
                        "rev": 1,
                        "signature": signature,
                        "category": scenario["category"],
                        "severity": 1 if scenario["label"] == "malicious" else 3,
                    },
                    "_label": f"{scenario['label']}:{scenario['name']}",
                }
                if scenario["ua"]:
                    event["http"] = {"http_user_agent": scenario["ua"]}
                events.append(event)

    events.sort(key=lambda event: event["timestamp"])
    return events


def write(events: list, path: str) -> int:
    directory = os.path.dirname(os.path.abspath(path))
    if directory:
        os.makedirs(directory, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        for event in events:
            handle.write(json.dumps(event, ensure_ascii=False) + "\n")
    return len(events)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="eval.sim")
    parser.add_argument("--out", default="data/sample/eve.jsonl")
    parser.add_argument("--per-scenario", type=int, default=4)
    parser.add_argument("--seed", type=int, default=7)
    args = parser.parse_args(argv)

    events = generate(args.per_scenario, args.seed)
    count = write(events, args.out)
    print(f"wrote {count} synthetic alert events to {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
