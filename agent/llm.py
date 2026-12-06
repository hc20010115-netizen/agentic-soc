"""Model clients.

MockLLM is deterministic and dependency-free: it exists so the pipeline and CI
can run with no API key, and so the *plumbing* metrics are reproducible. It is
not a model and its verdicts are not evidence of model quality -- see README.
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request

from .models import ACTIONS, VERDICTS

HIGH_RISK_CATEGORIES = (
    "attempted administrator privilege gain",
    "attempted user privilege gain",
    "attempted information leak",
    "web application attack",
    "a network trojan was detected",
    "potential corporate privacy violation",
)

BENIGN_HINTS = ("not suspicious traffic", "misc activity")
BENIGN_AGENTS = ("googlebot", "bingbot", "uptimerobot", "monitor", "healthcheck")


def parse_json_loose(text: str) -> dict:
    """Parse a model reply that may be wrapped in markdown fences."""
    cleaned = (text or "").strip()
    if cleaned.startswith("```"):
        cleaned = cleaned.split("\n", 1)[-1]
        if cleaned.rstrip().endswith("```"):
            cleaned = cleaned.rstrip()[:-3]
    start, end = cleaned.find("{"), cleaned.rfind("}")
    if start == -1 or end == -1:
        raise ValueError("no JSON object in reply")
    return json.loads(cleaned[start : end + 1])


def validate_verdict(payload: dict) -> dict:
    """Coerce a parsed reply into the contract. Raises on hard violations."""
    verdict = str(payload.get("verdict", "")).strip()
    if verdict not in VERDICTS:
        raise ValueError(f"invalid verdict: {verdict!r}")

    action = str(payload.get("suggested_action", "none")).strip()
    if action not in ACTIONS:
        action = "none"

    try:
        confidence = float(payload.get("confidence", 0.0))
    except (TypeError, ValueError):
        confidence = 0.0
    confidence = min(max(confidence, 0.0), 1.0)

    attack_ids = [str(x)[:16] for x in (payload.get("attack_ids") or [])][:8]
    evidence = []
    for item in (payload.get("evidence") or [])[:8]:
        if not isinstance(item, dict):
            continue
        evidence.append(
            {
                "rule_id": str(item.get("rule_id", ""))[:32],
                "field": str(item.get("field", ""))[:32],
                "value": str(item.get("value", ""))[:120],
            }
        )

    return {
        "verdict": verdict,
        "confidence": confidence,
        "attack_ids": attack_ids,
        "evidence": evidence,
        "suggested_action": action,
        "summary": str(payload.get("summary", ""))[:400],
    }


class MockLLM:
    """Deterministic stand-in. Marked mock everywhere it is reported."""

    name = "mock"

    def judge(self, user_block: str) -> dict:
        data = json.loads(user_block.split("\n", 1)[1].rsplit("\n</untrusted_telemetry>", 1)[0])
        family = (data.get("rule_family") or "").lower()
        count = int(data.get("alert_count") or 0)
        agents = " ".join(
            str(v.get("http_ua", "")).lower() for v in (data.get("distinct_rules") or {}).values()
        )

        if any(hint in family for hint in BENIGN_HINTS) and count < 40:
            return validate_verdict(
                {
                    "verdict": "benign",
                    "confidence": 0.55,
                    "attack_ids": [],
                    "evidence": [{"rule_id": "-", "field": "rule_family", "value": family}],
                    "suggested_action": "none",
                    "summary": "Low-signal family with modest volume; consistent with routine traffic.",
                }
            )

        if any(agent in agents for agent in BENIGN_AGENTS) and count < 40:
            return validate_verdict(
                {
                    "verdict": "benign",
                    "confidence": 0.6,
                    "attack_ids": [],
                    "evidence": [{"rule_id": "-", "field": "http_ua", "value": agents[:80]}],
                    "suggested_action": "none",
                    "summary": "Known crawler or monitoring agent at low volume.",
                }
            )

        if any(hint in family for hint in HIGH_RISK_CATEGORIES) and count >= 8:
            return validate_verdict(
                {
                    "verdict": "malicious",
                    "confidence": 0.8,
                    "attack_ids": ["T1046"],
                    "evidence": [
                        {"rule_id": "-", "field": "alert_count", "value": str(count)},
                        {"rule_id": "-", "field": "rule_family", "value": family},
                    ],
                    "suggested_action": "block_1h",
                    "summary": f"{count} related high-risk alerts from one source in one window.",
                }
            )

        return validate_verdict(
            {
                "verdict": "needs_review",
                "confidence": 0.35,
                "attack_ids": [],
                "evidence": [{"rule_id": "-", "field": "alert_count", "value": str(count)}],
                "suggested_action": "none",
                "summary": "Signal insufficient for a decision.",
            }
        )


class DeepSeekLLM:
    """Real client. Same interface as MockLLM, so the pipeline is unchanged."""

    def __init__(self, model: str = "deepseek-flash", timeout: int = 60):
        self.model = model
        self.timeout = timeout
        self.name = f"deepseek:{model}"
        self.api_key = os.environ.get("DEEPSEEK_API_KEY", "")

    def judge(self, user_block: str, system_prompt: str = "") -> dict:
        from .prompt import SYSTEM_PROMPT

        if not self.api_key:
            raise RuntimeError("DEEPSEEK_API_KEY is not set")

        body = json.dumps(
            {
                "model": self.model,
                "temperature": 0,
                "response_format": {"type": "json_object"},
                "messages": [
                    {"role": "system", "content": system_prompt or SYSTEM_PROMPT},
                    {"role": "user", "content": user_block},
                ],
            }
        ).encode("utf-8")

        request = urllib.request.Request(
            "https://api.deepseek.com/chat/completions",
            data=body,
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {self.api_key}",
            },
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                data = json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            raise RuntimeError(f"HTTP {exc.code}: {exc.read()[:200]!r}") from exc

        content = data["choices"][0]["message"]["content"]
        usage = data.get("usage", {})
        verdict = validate_verdict(parse_json_loose(content))
        verdict["_usage"] = {
            "in": int(usage.get("prompt_tokens", 0)),
            "out": int(usage.get("completion_tokens", 0)),
        }
        return verdict
