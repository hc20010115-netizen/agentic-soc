# ADR 0003: No vector database, no RAG (v1)

Status: accepted for v1

## Context

Comparable projects embed ATT&CK knowledge and past cases into a vector store and let the model retrieve before judging.

## Decision

Not in v1. ATT&CK technique ids come straight from the model; past cases are found by grepping the ledger.

## Rationale

1. **Sample size.** v1 is single-machine, synthetic, 24 cases. An index over 24 cases retrieves worse than putting every field in context.
2. **Explainability.** A retrieved "similar snippet" is not evidence in a security context. A matched rule field is.
3. **Failure mode.** One bad retrieval poisons the conclusion, and that error is nearly invisible in logs. Not worth adopting before the scale justifies it.
4. **Dependencies.** Sticking to the standard library is deliberate: anyone can clone and run it.

## When to revisit

- Case volume in the thousands where cross-case correlation matters
- Historical questions like "what did this IP do three months ago"
- Even then, prefer structured queries (SQLite, Loki) over vector similarity

## Conclusion

Accepted. Recorded on the roadmap rather than built now.
