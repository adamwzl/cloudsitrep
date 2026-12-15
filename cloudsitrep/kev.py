"""CISA Known Exploited Vulnerabilities (KEV) catalog, bundled as a dated file.

A missing patch whose CVEs include a KEV entry fixes a vulnerability that is being exploited in
the wild, so it goes to the top of the patch list. Refresh the data with tools/update_kev.py, or
point CLOUDSITREP_KEV_FILE at your own copy of kev.csv.
"""
from __future__ import annotations

import csv
import json
import os
import re
from functools import lru_cache
from pathlib import Path

DATA = Path(__file__).parent / "data"
_CVE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)


@lru_cache(maxsize=1)
def catalog() -> dict[str, dict]:
    src = os.environ.get("CLOUDSITREP_KEV_FILE") or str(DATA / "kev.csv")
    try:
        with open(src, newline="", encoding="utf-8") as fh:
            return {r["cveID"].upper(): r for r in csv.DictReader(fh) if r.get("cveID")}
    except OSError:
        return {}


def as_of() -> str:
    if os.environ.get("CLOUDSITREP_KEV_FILE"):
        return "custom file"
    try:
        meta = json.loads((DATA / "kev_meta.json").read_text(encoding="utf-8"))
        return f"catalog {meta.get('catalogVersion', '?')}"
    except (OSError, ValueError):
        return "unknown"


def cves(text) -> list[str]:
    return sorted({c.upper() for c in _CVE.findall(str(text or ""))})


def known_exploited(text) -> list[str]:
    """CVE IDs in `text` that are on the KEV list."""
    kev = catalog()
    return [c for c in cves(text) if c in kev]


def ransomware(cve_ids: list[str]) -> bool:
    kev = catalog()
    return any(kev.get(c, {}).get("knownRansomwareCampaignUse", "").lower() == "known" for c in cve_ids)
