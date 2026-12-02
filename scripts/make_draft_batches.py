"""Pack the report-stage dossiers (locals/dossiers/*.json) into batch files for drafting.

  uv run python scripts/make_draft_batches.py --size 20      -> locals/draft_batches/batch_NNN.json
Alerts that already have a draft in data/demo/drafts are skipped.
"""

import argparse
import json
from pathlib import Path

ap = argparse.ArgumentParser()
ap.add_argument("--size", type=int, default=20)
a = ap.parse_args()
root = Path(__file__).resolve().parent.parent
src, drafts, out = root / "locals/dossiers", root / "data/demo/drafts", root / "locals/draft_batches"
out.mkdir(parents=True, exist_ok=True)
for f in out.glob("batch_*.json"):
    f.unlink()
items = []
for f in sorted(src.glob("*.json")):
    if (drafts / f.name).exists():
        continue
    d = json.loads(f.read_text(encoding="utf-8"))
    d.pop("system", None)
    items.append(d)
for i in range(0, len(items), a.size):
    (out / f"batch_{i // a.size:03d}.json").write_text(json.dumps(items[i:i + a.size], indent=1), encoding="utf-8")
print(f"{len(items)} dossiers -> {-(-len(items) // a.size)} batches in {out}")
