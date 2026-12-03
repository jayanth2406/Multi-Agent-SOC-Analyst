# Week 7 — Larger alert set and public dataset benchmarks

We expanded the original alert build to **6,537 examples**, including 104 derived from Los Alamos National Laboratory red-team records. On the 1,308-alert test split, the hybrid reached **96.7% threat recall** and **99.0% precision**. The rules-only baseline reached about **72% precision**. The larger set still has a much higher share of threats than we would expect in an operational queue.

We also tested triage on larger public datasets. The UNSW-NB15 test split gave about 90% precision. The model flagged every CICIDS2017 test flow after the validation process disabled dismissals. On the LANL authentication slice, the fitted model reached about 2% precision. These results make it clear how much the score depends on the input data and how the splits are made. We also tried a small model as a second opinion. It recovered none of the original ten missed threats, so we dropped it from the system.

[Large alert set](../docs/poc-alert-set.md) · [Full-data benchmark](../docs/fulldata.md) · [Decision-model experiment](../docs/decision-models.md)
