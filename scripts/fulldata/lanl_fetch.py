"""Bounded, resumable download of the LANL 2015 Comprehensive Cyber Security Events slice (CC0).

Source: Hugging Face dataset repo Taqui/lanl-cyber-datasets, folder lanl-2015/. Stdlib only.

    python -m scripts.fulldata.lanl_fetch --raw-dir /data/soc/raw/lanl

Files written under raw_dir:
    redteam.txt.gz       whole file (4.8 KB)
    auth_prefix.txt.gz   the first AUTH_BYTES compressed bytes of auth.txt.gz (a truncated gzip prefix is still a valid
                         stream up to the cut; it is never decompressed to disk)
    flows.txt.gz         whole file (1.08 GB)
    dns.txt.gz           whole file (185 MB)
Every download resumes with an HTTP Range request from the current file size.
"""

from __future__ import annotations

import argparse
import gzip
import os
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

BASE = "https://huggingface.co/datasets/Taqui/lanl-cyber-datasets/resolve/main/lanl-2015/"
AUTH_BYTES = 2_300_000_000
FILES = {  # local name -> (remote name, byte limit or None for the whole file)
    "redteam.txt.gz": ("redteam.txt.gz", None),
    "auth_prefix.txt.gz": ("auth.txt.gz", AUTH_BYTES),
    "flows.txt.gz": ("flows.txt.gz", None),
    "dns.txt.gz": ("dns.txt.gz", None),
}
CHUNK = 1 << 20


def _log(msg: str) -> None:
    print(time.strftime("%H:%M:%S"), msg, flush=True)


def remote_size(url: str) -> int:
    req = urllib.request.Request(url, headers={"Range": "bytes=0-0"})
    with urllib.request.urlopen(req, timeout=60) as r:
        cr = r.headers.get("Content-Range", "")  # bytes 0-0/TOTAL
        return int(cr.rsplit("/", 1)[1]) if "/" in cr else int(r.headers.get("Content-Length", 0))


def download(url: str, dest: Path, limit: int | None, retries: int = 40) -> int:
    """Download url (first `limit` bytes if given) into dest, resuming. Returns the final size."""
    total = remote_size(url)
    want = min(total, limit) if limit else total
    fails = 0
    while True:
        have = dest.stat().st_size if dest.exists() else 0
        if have >= want:
            if have > want:  # never keep more than the budget
                os.truncate(dest, want)
            return want
        try:
            req = urllib.request.Request(url, headers={"Range": f"bytes={have}-{want - 1}"})
            last = time.time()
            with urllib.request.urlopen(req, timeout=90) as r, open(dest, "ab") as f:
                if r.status == 200 and have:  # server ignored Range: start over
                    f.truncate(0)
                    have = 0
                while have < want:
                    b = r.read(min(CHUNK, want - have))
                    if not b:
                        break
                    f.write(b)
                    have += len(b)
                    if time.time() - last > 30:
                        _log(f"{dest.name}: {have / 1e6:,.0f} / {want / 1e6:,.0f} MB")
                        last = time.time()
            fails = 0
        except (urllib.error.URLError, OSError, TimeoutError) as e:
            fails += 1
            _log(f"{dest.name}: interrupted ({type(e).__name__}); retry {fails}/{retries}")
            if fails > retries:
                raise
            time.sleep(min(5 * fails, 60))


def verify(path: Path, lines: int = 1_000_000) -> dict:
    """Count readable lines (up to `lines`) of the gz stream; a truncated tail is tolerated."""
    n = 0
    first = None
    try:
        with gzip.open(path, "rt", errors="replace") as f:
            for line in f:
                if first is None:
                    first = line.strip()
                n += 1
                if n >= lines:
                    break
    except (EOFError, OSError):
        pass
    return {"file": path.name, "bytes": path.stat().st_size, "lines_checked": n, "first_line": first}


def fetch(raw_dir) -> dict:
    raw = Path(raw_dir)
    raw.mkdir(parents=True, exist_ok=True)
    # NOTE: never extend a re-compressed prefix (e.g. an old auth_first4days.txt.gz): bytes appended after a complete gzip
    # member are not a valid continuation. The prefix must be bytes 0..N of the original auth.txt.gz.
    out = {}
    for local, (remote, limit) in FILES.items():
        dest = raw / local
        size = download(BASE + remote, dest, limit)
        v = verify(dest)
        _log(f"{local}: {size:,} bytes; first {v['lines_checked']:,} lines readable; first line {v['first_line']}")
        out[local] = v
    out["total_bytes"] = sum(v["bytes"] for v in out.values() if isinstance(v, dict))
    _log(f"total on disk: {out['total_bytes'] / 1e9:.2f} GB")
    return out


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--raw-dir", required=True)
    ap.add_argument("--only", help="comma list of local names to fetch")
    a = ap.parse_args()
    if a.only:
        keep = set(a.only.split(","))
        FILES = {k: v for k, v in FILES.items() if k in keep}
    fetch(a.raw_dir)
    sys.exit(0)
