"""Refresh cloudsitrep/data/kev.csv from CISA's Known Exploited Vulnerabilities catalog.

    python3 tools/update_kev.py known_exploited_vulnerabilities.json

Download the JSON first from https://www.cisa.gov/known-exploited-vulnerabilities-catalog (or the
cisagov/kev-data GitHub repository). The script only reads that file; it never fetches anything.
Only the fields CloudSitrep uses are kept, so the bundle stays small.
"""
from __future__ import annotations

import csv
import json
import re
import sys
from pathlib import Path

DATA = Path(__file__).resolve().parent.parent / "cloudsitrep" / "data"
FIELDS = ("cveID", "vendorProject", "product", "dateAdded", "dueDate", "knownRansomwareCampaignUse")
CVE = re.compile(r"^CVE-\d{4}-\d{4,}$")


def main(src: str) -> int:
    doc = json.loads(Path(src).read_text(encoding="utf-8"))
    rows = []
    for v in doc.get("vulnerabilities", []):
        cve = str(v.get("cveID", "")).strip()
        if not CVE.match(cve):
            continue
        rows.append({f: str(v.get(f, ""))[:120] for f in FIELDS})
    rows.sort(key=lambda r: r["cveID"])
    with open(DATA / "kev.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=FIELDS)
        w.writeheader()
        w.writerows(rows)
    meta = {"catalogVersion": str(doc.get("catalogVersion", "")), "dateReleased": str(doc.get("dateReleased", ""))[:10],
            "count": len(rows), "source": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"}
    (DATA / "kev_meta.json").write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
    print(f"kev.csv: {len(rows)} CVEs, catalog {meta['catalogVersion']}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
