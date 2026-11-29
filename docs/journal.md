# Engineering journal

## 2026-11-29

Started the project in an empty repository; no earlier commits, issues or files exist, and no
earlier SentinelAI material has been located. Development history starts on this date.

Reviewed the first draft of the plan before publishing it. Corrections:

- The draft said CIC-IDS2017 has labelling errors "affecting more than 20% of traces". The
  Engelen et al. abstract says their corrections reconstruct or relabel more than 20% of traffic
  traces. That figure mixes flow reconstruction with relabelling, so the plan now says exactly
  that.
- The draft proposed NF-v3 as a "common schema" for cross-dataset work. A common feature list is
  not proof of common semantics, and the SentinelAI extractor cannot reproduce nProbe. The plan
  now lists the properties to audit and a differential comparison on shared fields.
- Published cross-dataset studies already exist (D'hooge et al. 2020; Layeghy and Portmann 2022),
  so "cross-dataset generalisation" alone is not a contribution. C1 now separates the network
  effect from the extractor effect, following Pinto et al. 2025 on exporter influence.
- The draft architecture did not state what an offline design cannot do. The architecture
  document now lists its limits, including the lower bound that flow timeouts place on detection
  latency, and defines entry criteria for streaming and in-process stages.
- Platform quota figures and the environment comparison were removed from the repository; they
  concern one developer's setup, not the project.
