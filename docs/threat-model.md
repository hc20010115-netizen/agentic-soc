# Threat model

This assumes the system itself gets attacked. The interesting question is not whether the model can be fooled but what happens when it is.

Six entry points matter. Traffic fields the attacker writes. Event volume. Spoofed source addresses. Model output. The ledger file on disk. The configuration.

Prompt injection is the one I care about most, because the input channel is free and open. User agents, URIs, DNS names and SSH usernames are all attacker controlled. Everything goes through sanitize() at normalization, which removes newlines, tabs, control characters and Unicode line separators, collapses whitespace and truncates at 200 characters. Angle brackets in the serialized payload are escaped to \u003c and \u003e, so no field value can imitate the fence. Without that escape, a user agent containing a closing tag appears verbatim in the prompt and truncates the block for anything that splits on the tag. That was a real bug in the first version, caught by the test suite, fixed in prompt.py.

Residual risk stays. Semantic injection needs no newlines. A sentence like this is a known benign crawler reads perfectly fine as data and can still steer the verdict. Nothing mechanical fixes that. It is bounded by model judgement and by human override, and it is written down rather than waved away.

Model overreach gets a hard gate. validate_verdict raises on an unknown verdict, which the caller turns into needs_review. An unknown action becomes none. Confidence is clamped to the zero to one range. Evidence fields are truncated. The model can still be wrong inside the legal enums, but that is a quality problem, and quality is handled with metrics and overrides rather than validation.

Self inflicted blocking is the failure that actually costs money. The whitelist covers loopback and the three RFC1918 ranges and refuses matches before anything else runs. Dry-run is default. There are three actions and no way to express a subnet or a permanent rule. Blocks are capped at ten per hour, and the sample run hits that cap fourteen times, which is the guardrail doing its job. Every block carries a timeout of at most 24 hours. One command clears the set. Assets outside the whitelist, CDN ranges, egress NAT, monitoring probes, can still be hit, and moving the asset list from code constants into configuration is the obvious next step.

Ledger tampering is detected, not prevented. Editing a line breaks its own hash and every following prev_hash. report.py recomputes the chain on every run and fails CI on a mismatch. Someone with write access to the entire file can recompute the whole chain, and real resistance needs external anchoring, which is on the roadmap and not built.

Cost exhaustion is the one I have not solved. Aggregation compresses 29 to 1 before any call, but there is no per case token budget and no daily ceiling yet. A sustained flood would still burn money, just more slowly.

Out of scope: multi tenancy, secret management beyond environment variables, and auditing the auditor. A local operator can change anything, and a single machine tool cannot pretend otherwise.
