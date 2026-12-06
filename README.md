# agentic-soc

A minimal AI SOC pipeline: **deterministic rules produce signals, the model only triages, response defaults to dry-run, and every decision lands in a hash-chained ledger.**

Status: portfolio project. Pure Python, no third-party runtime dependencies, single machine, no IDS engine bundled.
All metrics come from **synthetic samples**; the generator ships in the repo, so anyone can reproduce them.

```
eve.jsonl --normalize--> Alert --aggregate--> Case --prompt--> LLM
                                                |
                                                +--> validate_verdict (strict contract)
                                                +--> Policy (whitelist / rate / action allowlist)
                                                +--> Ledger (SHA-256 hash chain)
```

## What it solves

Of 698 raw alerts, 24 are actually worth investigating. The rest are one source hammering one rule inside one window.
Feeding 698 alerts to a model is expensive and irreproducible. This project does three things:

1. **Compress first.** Group by `(source IP, rule family, 5-minute window)`. Ratio: **29.08 : 1**.
2. **Then judge.** Send only structured fields (never raw payloads) per case, and require strict JSON back.
3. **Then govern.** The model saying "block" does not block anything. Policy runs first, the ledger records it, and dry-run is the default.

## Three design decisions

**1. Detection is not delegated to the model.**
A model miss cannot be reproduced or fixed; a rule miss can. The model operates on signals that are already known to be suspicious, and decides who, how bad, and whether to act.

**2. One source + one rule family + one window = one case.**
This is cost control and semantic correctness at once. A scanner hitting 60 ports is one incident, not 60.

**3. Model output is untrusted input, exactly like the logs.**
`verdict` must be in the enum; `suggested_action` accepts three values; anything else degrades to `none`.
If the model is talked into emitting `block 0.0.0.0/0`, that becomes a no-op (`tests/test_injection.py`).

## Five-minute start

```bash
git clone https://github.com/<you>/agentic-soc.git
cd agentic-soc
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install pytest              # the only test dependency

python -m pytest -q             # 23 tests
python -m eval.sim --out data/sample/eve.jsonl
python -m agent.cli triage --input data/sample/eve.jsonl --out results --mock
python -m eval.report --cases results/cases.jsonl --ledger results/ledger.jsonl
```

No API key, no Docker, no network required. `--mock` selects the deterministic stand-in model.

To use a real model, drop `--mock` and set the key:

```bash
export DEEPSEEK_API_KEY=...
python -m agent.cli triage --input data/sample/eve.jsonl --out results
```

## Results

Sample: `synthetic`, 698 alerts, generated deterministically by `eval/sim.py` (seed=7).

| metric | value | note |
|---|---|---|
| alert-to-case compression | **29.08 : 1** | 698 alerts into 24 cases |
| ledger verification | **24 records verified** | SHA-256 chain, recomputed every run |
| policy denials | **14** | hourly block cap of 10 reached; guardrail working |
| end-to-end runtime | 0.06 s | single machine, mock model |
| mock precision / recall | 1.000 | **read the caveat below, not as model quality** |

### Caveat on those numbers

`MockLLM` is a deterministic rule stub whose conditions were written against the same scenarios it is scored on.
`precision = recall = 1.000` therefore proves only that the pipeline separates the two signal classes. It is **not evidence about any model's judgement.**

Real-model numbers require a real run:

```bash
python -m agent.cli triage --input data/sample/eve.jsonl --out results   # without --mock
python -m eval.report --cases results/cases.jsonl --ledger results/ledger.jsonl
```

The sample is also synthetic. A high score on synthetic data does not transfer to production traffic, and this README will not pretend otherwise.

## Layout

```
agent/
  models.py        Alert / Case models, field sanitizing
  normalize.py     eve.json -> Alert
  aggregate.py     (src_ip, rule family, window) bucketing
  prompt.py        untrusted-telemetry block construction
  llm.py           MockLLM / DeepSeekLLM, strict JSON validation
  policy.py        whitelist, action allowlist, rate limit
  ledger.py        SHA-256 hash-chained ledger + verifier
  enforce.py       nftables command builder (dry-run by default)
  cli.py           entry point
eval/
  sim.py           deterministic synthetic alert generator
  report.py        metrics, ledger verification, CSV output
tests/             23 tests, including injection and tamper detection
docs/
  architecture.md  layering and extension points
  threat-model.md  what happens when this system itself is attacked
  data-policy.md   data handling and anonymization rules
  adr/             three architecture decision records
```

## Security design

- **Logs are untrusted input.** User agents, URIs, DNS names and SSH usernames are all attacker-controlled. Everything passes `sanitize()` before reaching a prompt: newlines and control characters removed, whitespace collapsed, truncated to 200 characters, then wrapped in a fenced block whose system prompt states that the block is data, not instructions.
- **Model output is untrusted input.** Strict JSON validation; values outside the enums degrade to safe defaults; `confidence` clamped to [0, 1]; evidence fields truncated.
- **Six response gates.** Dry-run by default; loopback and RFC1918 whitelisted; three actions only; TTL capped at 24h; hourly block cap of 10; `nft flush set` for one-command rollback.
- **Decision ledger.** Each record carries `prev_hash` plus its own `hash`. Edit any line and every later line fails verification. `eval/report.py` recomputes the chain on every run and reports the outcome, so tampering turns CI red.

## Limitations (read these)

- **No real IDS attached.** No Suricata or Zeek; input is a synthetic `eve.json`. Wiring a real engine means replacing the input layer only; nothing above it changes.
- **Synthetic data.** Precision on synthetic samples does not extrapolate to real traffic.
- **Mock is not a model.** Its 1.000 proves pipeline correctness, not judgement quality.
- **Single machine, no concurrency, no retry queue.** Production would need a queue and idempotent replay; deliberately out of scope here.
- **L3/L4 and common web signatures only.** Encrypted traffic needs JA4/SNI-class metadata, which is not implemented.

## Roadmap

1. Feed the input layer from `suricata -r sample.pcap` and `zeek -r`, replacing synthetic events with anonymized real data
2. Extend eval to six scenarios plus negative samples (real crawler and monitoring noise) with a recall / FP table
3. Run a real model once and replace the mock metrics with model metrics
4. Wire the nftables executor to a real host and compare one week of dry-run against one week of enforcement

## Decision records

Three ADRs under `docs/adr/`: why detection stays out of the model, why dry-run is the default, and why there is no vector database.

## License

MIT
