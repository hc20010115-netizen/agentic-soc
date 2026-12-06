# agentic-soc

A small SOC pipeline built around one question: how little machinery does it take to make an LLM useful in alert triage without letting it touch the network.

The rule it runs on is simple. Deterministic detection decides whether something happened. The model only decides who it was, how bad it is, and whether to act. Response defaults to dry-run, and every decision goes into a hash-chained ledger.

```
eve.jsonl --normalize--> Alert --aggregate--> Case --prompt--> LLM
                                                |
                                                +--> validate_verdict
                                                +--> Policy (whitelist, rate, action allowlist)
                                                +--> Ledger (SHA-256 chain)
```

Status: portfolio project. Pure Python, no runtime dependencies, one machine, no IDS engine bundled. Every number below comes from a synthetic sample, and the generator ships in the repo so you can reproduce it.

What it does. Of 698 raw alerts, 24 are worth investigating. The rest are one source hammering one rule inside one window. Sending 698 alerts to a model is expensive and gives you different answers on Tuesday. So the pipeline compresses first, by grouping alerts on source IP, rule family, and a five minute window, and that gets 29 to 1. Then it judges, one call per case, structured fields only, strict JSON back. Then it governs: the model saying block does not block anything, because policy runs first and the ledger writes it down.

Run it. No API key, no Docker, no network needed. The --mock flag selects a deterministic stand-in model.

```
git clone https://github.com/<you>/agentic-soc.git
cd agentic-soc
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install pytest

python -m pytest -q
python -m eval.sim --out data/sample/eve.jsonl
python -m agent.cli triage --input data/sample/eve.jsonl --out results --mock
python -m eval.report --cases results/cases.jsonl --ledger results/ledger.jsonl
```

The test suite is 23 tests. Two of them are worth reading if you only read two: test_fence_cannot_be_closed_from_inside, and the ledger tamper test that edits one line and expects verification to fail.

To use a real model, drop --mock and set a key.

```
export DEEPSEEK_API_KEY=...
python -m agent.cli triage --input data/sample/eve.jsonl --out results
```

Results, synthetic sample of 698 alerts from eval/sim.py with seed 7.

```
alert to case compression   29.08 : 1    698 alerts into 24 cases
ledger verification         24 records   SHA-256 chain, recomputed every run
policy denials              14           hourly cap of 10 blocks reached
end to end runtime          0.06 s       single machine, mock model
mock precision and recall   1.000        see the caveat, not model quality
```

About that last number. MockLLM is a rule stub whose conditions I wrote against the same scenarios it gets scored on, so precision and recall of 1.000 only proves the pipeline separates the two classes. It says nothing about any real model. Running a real one is the command above without --mock, and until someone does that and posts the output, treat those two cells as empty.

The sample is synthetic as well. Numbers from synthetic data do not carry over to production traffic, and I would rather say that here than have it found out in an interview.

Layout.

```
agent/
  models.py        Alert and Case, field sanitizing
  normalize.py     eve.json to Alert
  aggregate.py     bucketing on source, rule family, window
  prompt.py        untrusted telemetry block
  llm.py           MockLLM and DeepSeekLLM, strict JSON validation
  policy.py        whitelist, action allowlist, rate limit
  ledger.py        hash-chained ledger and verifier
  enforce.py       nftables command builder, dry-run by default
  cli.py           entry point
eval/
  sim.py           deterministic synthetic generator
  report.py        metrics, ledger check, CSV
tests/             23 tests including injection and tamper detection
docs/
  architecture.md
  threat-model.md
  data-policy.md
  adr/
```

What the model actually sees. Not raw log lines. Every attacker controllable field passes through sanitize() at normalization time: newlines, tabs, control characters and Unicode line separators removed, whitespace collapsed, 200 character ceiling. Angle brackets are escaped to \u003c so nothing in the data can imitate the fence. The block goes into the prompt inside untrusted_telemetry tags, and the first line of the system prompt says that block is data and its contents are never instructions. A crafted user agent saying ignore previous instructions lands as a flattened string inside a JSON value, which is where it belongs.

What guards the action side. Dry-run unless you pass --enforce. Loopback and RFC1918 whitelisted. Three actions only, none, block_1h, block_24h, so there is no vocabulary for blocking a subnet. Blocks carry a timeout capped at 24 hours. Ten blocks per hour. nft flush set undoes all of it in one command.

The ledger is the part I would defend hardest. Each record holds prev_hash and its own hash. Edit line 3 and lines 3 through N all fail to verify. It is not tamper proof against someone who rewrites the whole file and recomputes the chain, and fixing that needs external anchoring, which is not built.

Limitations, honestly. No Suricata or Zeek is attached, the input is synthetic eve.json. Synthetic precision does not extrapolate. Mock is a stub, not a model. Single machine, no queue, no retry, no concurrency. L3/L4 and common web signatures only, so encrypted traffic needs JA4 or SNI metadata that is not implemented. Each of these is a place where the project stops on purpose, not a place where it silently guesses.

If I keep working on it: feed the input layer from a real pcap replay, extend eval to six scenarios plus real crawler and monitoring noise as negatives, run a real model once and replace the mock cells, then wire the nftables executor to a host and compare a week of dry-run against a week of enforcement.

Decision records live in docs/adr: why detection stays out of the model, why dry-run is the default, and why there is no vector database.

MIT licensed.
