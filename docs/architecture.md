# Architecture

## Layers

| layer | responsibility | does not |
|---|---|---|
| ingest | read eve.json (later: pcap, then live) | make any judgement |
| normalize | unify fields, sanitize untrusted text | aggregate |
| aggregate | source + rule family + window into cases | score |
| triage | model produces a structured verdict | execute anything |
| policy | whitelist, action allowlist, rate limit | assess threat |
| enforce | build nftables commands, dry-run by default | decide who to block |
| ledger | hash-chain every step | mutate |

The point of the split is narrow: **every layer is testable in isolation, and a failure in one does not widen the blast radius of another.**
If the model layer fails, the pipeline degrades to `needs_review` and nothing is blocked. If the enforcement layer fails, triage still runs.

## Why aggregation sits before the model

1. **Cost.** One call per case instead of one call per alert. The 29:1 compression ratio is a cost ratio.
2. **Semantics.** Alerts sharing a source, family and window share one conclusion. Judging them separately produces contradictions like "same scanner, 14 malicious and 6 benign".
3. **Injection surface.** What enters the prompt is statistics plus a few representative samples, not hundreds of raw lines. The number of bytes an attacker can place in context is structurally reduced.

## Window size tradeoff

Default is 300 seconds. Too short splits one scan into many cases; too long merges unrelated events.
Tune against real baselines. Slow scans (one port per hour) need sliding windows or per-source accumulation over days; that is a known gap, not an oversight.

## Extension points

- **New data source:** `normalize.py` only has to produce `Alert`; nothing downstream changes.
- **New model:** implement `judge(user_block) -> dict`. `DeepSeekLLM` is about twenty lines.
- **New executor:** `enforce.apply()` is the only side-effecting exit and takes an injectable runner, so tests never shell out.
- **Enrichment:** `Case.asset_tags` exists for asset and reputation lookups; not wired to any source yet.

## One pass through the pipeline

```
one eve.json line
  -> normalize_eve()          sanitize fields, parse timestamp, drop non-alert events
  -> Alert
  -> aggregate(300s)          bucket, sort, derive a deterministic case_id (sha1, first 12 hex)
  -> Case
  -> build_user_block()       only rule name, category, severity, ports, UA, DNS; truncated and fenced
  -> LLM.judge()              single call, JSON out
  -> validate_verdict()       enum check, clamp, truncate
  -> Policy.evaluate()        whitelist -> action allowlist -> rate
  -> enforce.apply()          dry-run prints the command
  -> Ledger.append()          writes prev_hash + hash
```

`case_id` is a hash of `(src_ip, family, window_start)`, so identical input always yields the identical id. That makes runs alignable and deduplicatable.
