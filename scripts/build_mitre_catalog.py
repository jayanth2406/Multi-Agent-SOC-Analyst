"""Download the official MITRE ATT&CK Enterprise STIX bundle and write a compact technique catalog.

    uv run python scripts/build_mitre_catalog.py

Output: data/intel/mitre_attack_enterprise.json  (id, name, tactics, short description, url, platforms)
Source: https://github.com/mitre-attack/attack-stix-data (public, no API key). The bundle version is recorded.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import httpx

URL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"
OUT = Path(__file__).resolve().parent.parent / "data" / "intel" / "mitre_attack_enterprise.json"


def main() -> None:
    r = httpx.get(URL, timeout=180, follow_redirects=True)
    r.raise_for_status()
    bundle = r.json()
    techs = []
    for o in bundle["objects"]:
        if o.get("type") != "attack-pattern" or o.get("revoked") or o.get("x_mitre_deprecated"):
            continue
        ext = next((e for e in o.get("external_references", []) if e.get("source_name") == "mitre-attack"), None)
        if not ext:
            continue
        desc = re.sub(r"\(Citation:[^)]*\)", "", o.get("description", ""))
        desc = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", desc).replace("\n", " ").strip()
        techs.append({
            "id": ext["external_id"], "name": o["name"], "url": ext.get("url"),
            "tactics": [p["phase_name"] for p in o.get("kill_chain_phases", [])],
            "platforms": o.get("x_mitre_platforms", []), "sub": bool(o.get("x_mitre_is_subtechnique")),
            "description": desc[:500],
        })
    techs.sort(key=lambda t: t["id"])
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps({"source": URL, "count": len(techs), "techniques": techs}, ensure_ascii=False),
                   encoding="utf-8")
    print(f"{len(techs)} techniques -> {OUT} ({OUT.stat().st_size/1e3:.0f} KB)")


if __name__ == "__main__":
    main()
