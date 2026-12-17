"""Maintainer tool: rebuild cloudsitrep/data/commercial_prices.json from AWS's public Price List bulk API.

No AWS credentials are needed. Streams the EC2 price list CSV for every commercial AWS Region (about 5.5 GB
in all, read line by line and never saved), keeps on-demand hourly prices for shared-tenancy instances with no
pre-installed software (linux, windows, rhel, sles), and writes the small table the report uses for its
estimates (zombie instances). Local Zones and Wavelength Zones are left out. Data is parsed as CSV only.

    python -I tools/commercial_prices.py [--as-of YYYY-MM-DD] [--regions r1,r2]
"""
from __future__ import annotations

import argparse
import csv
import io
import json
import re
import sys
import urllib.request
from datetime import date
from pathlib import Path

HOST = "https://pricing.us-east-1.amazonaws.com"
INDEX = HOST + "/offers/v1.0/aws/AmazonEC2/current/region_index.json"
OS_KEYS = {"Linux": "linux", "Windows": "windows", "RHEL": "rhel", "SUSE": "sles"}
OS_ORDER = ("linux", "windows", "rhel", "sles")
OUT = Path(__file__).resolve().parent.parent / "cloudsitrep" / "data" / "commercial_prices.json"
REGION = re.compile(r"[a-z]{2}-[a-z]+-\d")       # a Region code, not a Local Zone or Wavelength Zone


def _open(url: str):
    if not url.startswith(HOST + "/"):
        raise SystemExit(f"refusing non-AWS-pricing URL: {url}")
    req = urllib.request.Request(url, headers={"User-Agent": "price-table-builder"})
    return urllib.request.urlopen(req, timeout=300)  # nosec B310 - https on the fixed AWS pricing host (checked above)


def extract(lines) -> dict:
    """{instance type: [linux, windows, rhel, sles]} (None where not offered) from an EC2 price list CSV."""
    for _ in range(5):                      # FormatVersion, Disclaimer, Publication Date, Version, OfferCode
        next(lines)
    inst: dict[str, dict] = {}
    for row in csv.DictReader(lines):
        if (row["TermType"] != "OnDemand" or row["Product Family"] != "Compute Instance"
                or row["Location Type"] != "AWS Region" or row["Tenancy"] != "Shared"
                or row["Pre Installed S/W"] != "NA" or row["CapacityStatus"] != "Used"
                or row["License Model"] != "No License required" or row.get("MarketOption", "OnDemand") != "OnDemand"
                or row["Unit"] != "Hrs"):
            continue
        key = OS_KEYS.get(row["Operating System"])
        try:
            price = float(row["PricePerUnit"])
        except ValueError:
            continue
        if key and price > 0:
            inst.setdefault(row["Instance Type"], {})[key] = round(price, 6)
    return {t: [p.get(k) for k in OS_ORDER] for t, p in sorted(inst.items())}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--as-of", default=date.today().isoformat())
    ap.add_argument("--regions", default="", help="comma-separated subset (default: every commercial Region)")
    ns = ap.parse_args()
    with _open(INDEX) as r:
        index = json.load(r)
    want = [x for x in ns.regions.split(",") if x] or sorted(
        x for x in index["regions"] if REGION.fullmatch(x) and not x.startswith("us-gov"))
    regions = {}
    for region in want:
        url = HOST + index["regions"][region]["currentVersionUrl"].replace("/index.json", "/index.csv")
        with _open(url) as r:
            regions[region] = extract(io.TextIOWrapper(r, encoding="utf-8", newline=""))
        print(region, len(regions[region]), "instance types", flush=True)
    if not regions or not all(regions.values()):
        print("a region parsed no prices; not writing", file=sys.stderr)
        return 1
    doc = {"_about": ("On-demand hourly list prices (USD per instance-hour) for commercial AWS Regions, used ONLY for "
                      "labelled estimates such as the monthly cost of a zombie instance. Source: AWS Price List bulk "
                      f"API, EC2 price list CSV, retrieved {ns.as_of}. Shared tenancy, no pre-installed software; "
                      "Windows includes its licence. Each instance type maps to [linux, windows, rhel, sles], null "
                      "where not offered. Reserved Instances, Savings Plans, discounts and Spot change the real bill. "
                      "Rebuild with tools/commercial_prices.py."),
           "as_of": ns.as_of, "source": "AWS Price List bulk API (EC2 price list CSV)", "os": list(OS_ORDER),
           "regions": regions}
    OUT.write_text(json.dumps(doc, separators=(",", ":")) + "\n", encoding="utf-8")
    print("wrote", OUT, OUT.stat().st_size, "bytes")
    return 0


if __name__ == "__main__":
    sys.exit(main())
