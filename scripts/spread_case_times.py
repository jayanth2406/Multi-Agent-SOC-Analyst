"""Demo only: spread the finished cases over the last 10 days, or over --start..--end, (bursty, exponentially growing volume) and re-export the seed.

  uv run python scripts/spread_case_times.py [--days 10] [--seed 7]
The case times become simulated; reports, reviews and the audit chain are not changed.
"""

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from backend.config import get_settings  # noqa: E402
from backend.services.cases import CaseStore  # noqa: E402

ap = argparse.ArgumentParser()
ap.add_argument("--days", type=int, default=10)
ap.add_argument("--seed", type=int, default=7)
ap.add_argument("--start", help="first day, YYYY-MM-DD (with --end replaces --days)")
ap.add_argument("--end", help="last day, YYYY-MM-DD")
a = ap.parse_args()
s = get_settings()
st = CaseStore(s.path(s.state_dir) / "cases.db")
print("re-timed", st.respread_timestamps(a.days, a.seed, a.start, a.end), "cases")
st.export_seed(s.path(s.demo_seed_path))
