# ADR 0003: no vector database, no RAG in v1

Accepted for v1.

Projects like this one usually embed ATT&CK knowledge and past cases into a vector store so the model can retrieve before judging. I did not.

v1 is single machine, synthetic, twenty four cases. An index over twenty four cases retrieves worse than putting every field in context. A retrieved similar snippet is not evidence in a security context, while a matched rule field is. One bad retrieval poisons the conclusion and the error is nearly invisible in the logs. And refusing third party dependencies is deliberate: the thing clones and runs for anyone.

When to revisit: case volume in the thousands, cross case correlation, or questions like what did this address do three months ago. Even then I would try structured queries over SQLite or Loki before vector similarity, because those return values rather than vibes.

Recorded on the roadmap instead of built.
