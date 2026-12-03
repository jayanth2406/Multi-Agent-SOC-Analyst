# Week 6 — Dashboard, human review and audit trail

We built the Next.js console around the analyst’s workflow. The queue puts more severe cases first. Opening a case shows the triage decision, report, evidence and agent trace. The analyst can approve, edit or reject each proposed action and rate the report for clarity, usefulness and accuracy.

Starting an investigation through the API returns a case ID while the work continues in the background. The browser uses that ID to check progress. Opening an exact alert with a finished case can reuse the saved result. The backend stores the case, decisions and ratings in SQLite. Approved actions are simulated, and the service checks for the senior role on high-risk approvals. Each audit record includes the hash of the previous record. The audit page can recompute the chain and point to the first broken link. This makes it possible to show the original proposal, the analyst’s decision and the recorded outcome in one demo.

[Dashboard code](../dashboard/src/app/) · [Case and review service](../backend/services/cases.py) · [API routes](../backend/main.py)
