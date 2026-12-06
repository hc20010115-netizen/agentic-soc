# ADR 0001: detection stays out of the model

Accepted.

The intuitive design is to send raw logs to a model and ask whether they are malicious. It is the least code and the best demo. I did not do it.

Detection belongs to deterministic rules. Signature engines and Sigma rules answer whether something happened. The model answers who did it, how bad it is, and whether to act, and it only ever sees signals that are already known to be suspicious.

Four reasons. Reproducibility, because a rule miss is fixed by adding a rule while a model miss cannot be located or regression tested and may not reproduce at a different temperature. Cost, because full traffic cannot pass through a model per packet and aggregation brings it down by two orders of magnitude. Injection surface, because raw logs always need summarization at the prompt boundary and the summarization rule is itself an attack channel. Auditability, because a security decision has to answer why, and a matched rule field is evidence while model prose is not.

The cost side is real. No detection of unknown behaviour beyond what rules cover. Rule maintenance is permanent work. An engine has to be operationalized, which is exactly why this project stops at the input boundary for now instead of half wiring Suricata.

Accepted anyway. The value of the project rests on this split.
