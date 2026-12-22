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


class KevUnavailable(RuntimeError):
    """The KEV file couldn't be read: known-exploited flags would silently be empty."""


@lru_cache(maxsize=1)
def catalog() -> dict[str, dict]:
    src = os.environ.get("CLOUDSITREP_KEV_FILE") or str(DATA / "kev.csv")
    try:
        with open(src, newline="", encoding="utf-8") as fh:
            found = [r for r in csv.DictReader(fh) if any(r.values())]
        bad = next((r.get("cveID") for r in found if not _CVE.fullmatch(r.get("cveID") or "")), None)
        if bad is not None or (found and "cveID" not in found[0]):
            raise ValueError(f"invalid CVE ID {bad!r}")
        rows = {r["cveID"].upper(): r for r in found}
    except (OSError, KeyError, ValueError, csv.Error) as exc:      # ValueError: also bad UTF-8
        raise KevUnavailable(f"CISA KEV catalog {src} could not be read ({exc}); known-exploited "
                             "patches can't be flagged") from exc
    if not rows:
        raise KevUnavailable(f"CISA KEV catalog {src} has no cveID rows; known-exploited patches can't be flagged")
    return rows


def due_date(cve_id: str) -> str:
    """CISA's remediation due date for a KEV entry ('' when not listed)."""
    try:
        return catalog().get(cve_id.upper(), {}).get("dueDate", "")
    except KevUnavailable:
        return ""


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
