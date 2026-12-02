"""Check drafted reports before they enter the cache.

  uv run python scripts/check_drafts.py locals/draft_batches/batch_000.json     (checks the drafts for the alerts in that batch)
Each data/demo/drafts/<alert_id>.json must parse as ReportDraft, cite only evidence ids from the dossier, and only target
entities the dossier lists. The report stage re-checks everything again; this just tells the writer what to fix.
"""

import json
import sys
from pathlib import Path

root = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(root))
from backend.models.investigation import ReportDraft  # noqa: E402

bad = ok = 0
for item in json.loads(Path(sys.argv[1]).read_text(encoding="utf-8")):
    f = root / "data/demo/drafts" / f"{item['alert_id']}.json"
    try:
        if not f.exists():
            raise ValueError("missing draft")
        d = ReportDraft.model_validate_json(f.read_text(encoding="utf-8"))
        ev = set(item["valid_evidence_ids"])
        ents = {x for v in item["known_entities"].values() for x in v}
        problems = []
        for x in d.key_findings:
            problems += [f"finding cites unknown evidence {e}" for e in x.evidence_ids if e not in ev]
            if not x.evidence_ids:
                problems.append("finding without evidence ids")
        for a in d.actions:
            problems += [f"action cites unknown evidence {e}" for e in a.evidence_ids if e not in ev]
            if a.action in ("block_ip", "isolate_host", "reset_credentials", "disable_user") and a.target not in ents:
                problems.append(f"{a.action} target {a.target} is not a listed entity")
        if problems:
            raise ValueError("; ".join(problems[:4]))
        ok += 1
    except Exception as e:
        bad += 1
        print("FIX", item["alert_id"], str(e)[:200])
print(f"{ok} ok, {bad} need fixing")
sys.exit(1 if bad else 0)
