"""Download the COMPLETE public datasets from Hugging Face (sequential, resumable, size-checked).

    python -m scripts.fulldata.fetch <cicids2017|unsw_nb15|beth|lanl|all> --raw-dir DIR

Files land in DIR/<dataset>/. A file already present with the right size is skipped; a partial download
(<name>.part) is resumed with an HTTP Range request. DIR/<dataset>/_fetch.json records sources and bytes.
No credentials are needed (the repos are public).
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

import httpx

HF = "https://huggingface.co"
SOURCES = {
    "cicids2017": {"repo": "c01dsnap/CIC-IDS2017", "pick": lambda p: p.endswith(".csv"), "rename": lambda p: p},
    # the training-set CSV is a timestamp-less partition of the same flows: not downloaded
    "unsw_nb15": {"repo": "Mouwiya/UNSW-NB15", "pick": lambda p: p.startswith("data/") and p.endswith(".parquet"),
                  "rename": lambda p: p.split("/")[-1]},
    "beth": {"repo": "peytonjoyce/beth-dataset", "pick": lambda p: p.startswith("labelled_") and p.endswith(".csv"),
             "rename": lambda p: p},
}


def listing(repo: str) -> list[dict]:
    r = httpx.get(f"{HF}/api/datasets/{repo}/tree/main", params={"recursive": "true"}, timeout=60,
                  follow_redirects=True)
    r.raise_for_status()
    return [x for x in r.json() if x.get("type") == "file"]


def download(url: str, dest: Path, size: int) -> int:
    """Download url to dest (resumable). Returns bytes transferred in this call."""
    if dest.exists() and dest.stat().st_size == size:
        return 0
    part = dest.with_name(dest.name + ".part")
    moved = 0
    for attempt in range(8):
        have = part.stat().st_size if part.exists() else 0
        if have > size:
            part.unlink()
            have = 0
        if have == size:
            break
        try:
            with httpx.stream("GET", url, headers={"Range": f"bytes={have}-"} if have else {}, timeout=60,
                              follow_redirects=True) as r:
                if r.status_code == 200 and have:  # server ignored Range
                    have = 0
                    part.unlink()
                r.raise_for_status()
                with open(part, "ab" if have else "wb") as f:
                    for chunk in r.iter_bytes(1 << 20):
                        f.write(chunk)
                        moved += len(chunk)
        except (httpx.HTTPError, OSError) as e:
            print(f"  retry {attempt + 1} after {type(e).__name__}", flush=True)
            time.sleep(min(5 * (attempt + 1), 30))
    if part.stat().st_size != size:
        raise SystemExit(f"{dest.name}: got {part.stat().st_size} bytes, expected {size}")
    part.replace(dest)
    return moved


def fetch(name: str, raw_dir: Path) -> dict:
    src = SOURCES[name]
    out = Path(raw_dir) / name
    out.mkdir(parents=True, exist_ok=True)
    files, moved_total = [], 0
    for e in sorted(listing(src["repo"]), key=lambda x: x["path"]):
        if not src["pick"](e["path"]):
            continue
        size = (e.get("lfs") or {}).get("size") or e["size"]
        dest = out / src["rename"](e["path"])
        t0 = time.time()
        moved = download(f"{HF}/datasets/{src['repo']}/resolve/main/{e['path']}", dest, size)
        moved_total += moved
        files.append({"file": dest.name, "bytes": size})
        print(f"{name}/{dest.name}: {size / 1e6:.1f} MB ({'present' if not moved else f'downloaded in {time.time() - t0:.0f}s'})",
              flush=True)
    info = {"dataset": name, "repo": src["repo"], "files": files, "total_bytes": sum(f["bytes"] for f in files),
            "downloaded_this_run": moved_total}
    (out / "_fetch.json").write_text(json.dumps(info, indent=1))
    return info


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("dataset", choices=[*SOURCES, "lanl", "all"])
    ap.add_argument("--raw-dir", type=Path, required=True)
    a = ap.parse_args(argv)
    names = [*SOURCES, "lanl"] if a.dataset == "all" else [a.dataset]
    for n in names:
        if n == "lanl":
            from scripts.fulldata import lanl_fetch  # written by another agent
            lanl_fetch.fetch(a.raw_dir / "lanl")
        else:
            fetch(n, a.raw_dir)


if __name__ == "__main__":
    sys.exit(main())
