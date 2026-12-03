# Week 2 — Alert categories, severity and dataset preparation

We defined what triage should return before training a model. A category describes the activity. A disposition says whether the alert points to a threat, legitimate activity or a false alarm. Severity combines how far the activity appears to have progressed with the importance of the host or account. That lets the same type of activity carry different severity on a test machine and a production server.

The first labelled set had 995 alerts. We used public network flows from UNSW-NB15 and CICIDS2017, Linux events from BETH and scripted sign-in activity. We mapped the records into one fictional organisation and kept the answer key separate from the alerts. Benign examples used the same detection rules as threats and were chosen to resemble the activity the rules claimed to detect. We also separated source groups and wording templates across splits so the model would have fewer shortcuts.

[Requirements and severity rubric](../docs/requirements-specification.md) · [Dataset build and leakage checks](../docs/poc-alert-set.md)
