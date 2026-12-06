# ADR 0002: Response defaults to dry-run

Status: accepted

## Context

"AI blocks attackers automatically" is the most attractive demo and the easiest way to cause an outage. One wrongly blocked egress IP or CDN range costs far more than one missed scanner.

## Decision

- Dry-run by default; only an explicit `--enforce` touches nftables.
- The whitelist outranks everything, including the model.
- Three actions only: `none`, `block_1h`, `block_24h`. No custom durations, no CIDR blocks, no permanent rules.
- Hourly block cap of 10.
- Every block carries a timeout; `nft flush set` clears all of them.

## Rationale

1. Blocking has a probabilistic benefit (stop one scanner) and a certain cost (if it is your own host, the service is down immediately).
2. Running dry-run first yields the list of "who the agent wanted to block". Only after human labelling does the action-accuracy number exist, and that number is worth more than any automation demo.
3. The three-value action enum is itself a guardrail: the model has no vocabulary to express "block an entire subnet".

## Consequences

- Slower response in a real defence scenario; a human has to confirm.
- The value only appears after labelling work.

## Conclusion

Accepted. Automation is opt-in and the consequences are explicit.
