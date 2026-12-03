# Week 8 — Pipeline evaluation and demo packaging

We tested the complete deterministic pipeline on all 1,308 held-out alerts. It produced reports in a median of **0.05 seconds** and recorded **1.7% incorrect proposals**. **1.2% of proposals** were closures for threats missed by triage. We also ran the language-model pipeline on 45 stratified alerts. Its median report time was about **31 seconds**. Both runs recorded 100% citation ID validity. A human rating study and a timed comparison with analysts are still open.

We packaged the API and dashboard with Docker Compose and included finished cases for the test alerts. This gives the demo a populated queue and lets us show evidence, review decisions and audit verification without model keys. We documented how to reproduce the benchmarks and how the system differs from the original brief. The next dataset plan calls for independent event streams, labelled incident chains, more background noise and a more realistic proportion of threats.

[Pipeline results](../results/pipeline_eval_large.json) · [Demo setup](../README.md#quick-start) · [Dataset v2 plan](../docs/dataset-v2-plan.md)
