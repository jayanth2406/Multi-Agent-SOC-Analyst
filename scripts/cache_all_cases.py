"""Run every held-out test alert through the full pipeline once and store the finished cases (the dashboard demo cache).

  uv run python scripts/cache_all_cases.py dossiers   # offline pipeline; writes the report-stage input for each full-path alert to locals/dossiers
  (drafts are then written to data/demo/drafts/<alert_id>.json by the drafting step)
  uv run python scripts/cache_all_cases.py cases      # pipeline again; drafted reports go through the same validator as LLM output

No LLM key is used here (it is blanked below). Alerts that already have a finished case are skipped, so earlier LLM-written
cases are kept. The API writes data/demo/cases_seed.json; this script exports it at the end.
"""

import os
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

for k in ("LLM_API_KEY", "LLM_API_URL", "OPENAI_API_KEY", "OPENAI_BASE_URL", "COAREANA_API_KEY", "COAREANA_API_URL",
          "VIRUS_TOTAL_API_KEY", "VIRUSTOTAL_API_KEY", "OTX_API_KEY", "ABUSEIPDB_API_KEY"):
    os.environ[k] = ""
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
mode = sys.argv[1] if len(sys.argv) > 1 else "cases"
if mode == "dossiers":
    os.environ["DOSSIER_DIR"] = "locals/dossiers"
    os.environ["STATE_DIR"] = "locals/state_dossier"       # throwaway store: do not touch the real cases
    os.environ["REPORT_DRAFTS_DIR"] = "locals/no_drafts"

from backend import main  # noqa: E402
main.sync_seed = lambda: None          # one export at the end instead of one per case
from backend.config import get_settings  # noqa: E402

alerts = main.sample_alerts("test")
st = main.store()
todo = [a for a in alerts if not st.find_done(a)]
print(f"{len(alerts)} test alerts, {len(todo)} to run", flush=True)


def one(a):
    cid = st.create(a)
    from backend.telemetry.store import get_store
    get_store().ingest(a)
    main._run_case(cid, a)
    return cid


with ThreadPoolExecutor(max_workers=int(os.environ.get("WORKERS", "4"))) as pool:
    for i, _ in enumerate(pool.map(one, todo), 1):
        if i % 50 == 0:
            print(f"{i}/{len(todo)}", flush=True)
if mode == "cases":
    s = get_settings()
    print("re-timed", st.respread_timestamps(start="2026-09-14", end="2026-12-02"), "cases over Semester 7, 2026-09-14 to 2026-12-02 (simulated, demo only)", flush=True)
    st.export_seed(s.path(s.demo_seed_path))
    print("exported seed", flush=True)
