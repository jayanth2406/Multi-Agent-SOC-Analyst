# Week 1 — Problem definition and first triage API

A security alert tells an analyst that a rule fired. The analyst still has to decide whether the activity is suspicious, what to check next and whether a response is necessary. We scoped the project around that workflow and started with the first decision.

We built a small FastAPI service that accepted an alert, checked its fields and returned a category, severity, confidence score and short reason. The initial triage agent used rules for common cases such as failed logins, port scans and approved administrative activity. We also pulled out addresses, hosts, accounts and file hashes so later stages would have something concrete to search for. The first prototype was exercised with 12 readable synthetic alerts. Keeping the examples small made it easy to see why a rule fired and write tests for malformed inputs and ambiguous cases.

The original prototype used `POST /alerts/triage`. The current version exposes single and batch triage under `/api/v1/triage`.

[Project brief](../docs/project-specification.md) · [Current alert schema](../backend/models/schemas.py)
