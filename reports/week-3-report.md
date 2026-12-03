# Week 3 — Hybrid triage and the first held-out test

The rules could recognise a scheduled scan or a few failed logins from an employee’s own machine. Other cases needed more context. We trained a gradient-boosting classifier on fields such as the rule, service, packet counts, sign-in failures and asset role. We kept the inventory rules for approved activity and user errors, then used the classifier for the remaining alerts. A separate confidence check sent uncertain cases for a fuller investigation.

We compared the hybrid with rules alone, a structured model and a model using only the alert description. We used validation data to choose thresholds and then scored 196 held-out alerts. The hybrid reached **95.5% precision** and **91.5% recall**. It cut false alarms relative to the rules baseline but missed the 95% recall target. The ten missed threats resembled ordinary activity when viewed as a single event or network flow. That gave us a concrete reason to look for related events in the next stage.

[Triage design](../docs/triage-agent.md) · [Frozen proof-of-concept results](../docs/PoC_Results_Triage_Agent.md)
