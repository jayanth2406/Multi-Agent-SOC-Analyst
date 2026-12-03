# Week 5 — Threat intelligence and evidence-linked reporting

We added reputation lookups for public indicators through VirusTotal, AbuseIPDB and AlienVault Open Threat Exchange. The service checks saved provider responses and the runtime cache before making a live request. It keeps private and reserved IP addresses out of those requests. The sample alerts use documentation addresses, so their public reputation usually comes back as unavailable. An offline MITRE ATT&CK catalogue gives the investigator a common vocabulary for describing behaviour.

The report stage combines triage, the timeline and threat intelligence into a summary with evidence IDs, severity and proposed actions. The backend checks that cited IDs exist, verifies containment targets against known entities and rejects proposals to block internal IP addresses. It also limits how far a draft can move severity from triage. The same checks apply to stored drafts and live model output. Templates provide a fallback so cases still produce a report when a model is unavailable.

[Threat-intelligence providers](../backend/intel/providers.py) · [Report generator and validator](../backend/agents/report_agent.py)
