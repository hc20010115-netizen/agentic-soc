# ADR 0001: Detection stays out of the model

Status: accepted

## Context

The intuitive approach is to feed raw logs to a model and ask whether they are malicious. Least code, best demo.

## Decision

Detection belongs to deterministic rules (Suricata signatures, Sigma rules). The model only triages signals that are already known to be suspicious: who, how bad, and whether to act.

## Rationale

1. **Reproducibility.** A rule miss is fixed by adding a rule. A model miss cannot be located, regression-tested, or even reproduced reliably across models and temperatures.
2. **Cost.** Full traffic cannot pass through a model per packet. Aggregated, one call per case is orders of magnitude cheaper.
3. **Context and injection.** Raw logs always need truncation or summarization at the prompt boundary, and that truncation rule is itself an attack surface. Sending only structured fields keeps that surface minimal.
4. **Auditability.** A security decision must answer "why". A matched rule field is evidence; free-form model prose is not.

## Consequences

- No detection of unknown (zero-day) behaviour beyond what rules cover.
- Rule maintenance is a permanent cost.
- The engine has to be operationalized, which is why this project deliberately stops at the input boundary for now.

## Conclusion

Accepted. The project's value proposition rests on this split.
