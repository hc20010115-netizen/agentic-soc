# ADR 0002: response defaults to dry-run

Accepted.

Automatically blocking attackers is the most attractive demo and the fastest way to cause an outage. One wrongly blocked egress address or CDN range costs more than a hundred missed scanners.

So dry-run is the default and --enforce is required to touch nftables. The whitelist outranks the model and everything else. There are three actions, none, block_1h and block_24h, with no custom durations, no CIDR blocks and no permanent entries. Blocks are capped at ten per hour and every one carries a timeout.

Two reasons. Blocking has a probabilistic benefit and a certain cost, and when the blocked host is yours the cost lands immediately. And running dry first produces the list of addresses the agent wanted to block, which after human labelling becomes the action accuracy number. That number is worth more than any automation demo, because it is the only evidence about whether the automated decision was right.

The cost is slower response in a real defence and the labelling work needed to make the dry-run meaningful. Accepted, with automation opt-in and the consequences stated up front.
