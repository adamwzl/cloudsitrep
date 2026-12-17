"""Maintainer tool: rebuild cloudsitrep/data/govcloud_prices.json from AWS's public Price List bulk API.

No AWS credentials are needed. Downloads the EC2 offer file for each GovCloud region (large, streamed to
a work directory), keeps on-demand hourly instance prices (linux, windows, rhel, sles) and EBS per-GB-month
prices, and writes the small table the report uses. Downloaded data is parsed as JSON only.

    python -I tools/govcloud_prices.py WORKDIR [--as-of YYYY-MM-DD]
"""
from __future__ import annotations

import argparse
from datetime import date
import json
import shutil
import sys
import urllib.request
from pathlib import Path

HOST = "https://pricing.us-east-1.amazonaws.com"
INDEX = HOST + "/offers/v1.0/aws/AmazonEC2/current/region_index.json"
REGIONS = ("us-gov-west-1", "us-gov-east-1")
OS_KEYS = {"Linux": "linux", "Windows": "windows", "RHEL": "rhel", "SUSE": "sles"}
OUT = Path(__file__).resolve().parent.parent / "cloudsitrep" / "data" / "govcloud_prices.json"


def fetch(url: str, dest: Path | None = None):
    if not url.startswith(HOST + "/"):
        raise SystemExit(f"refusing non-AWS-pricing URL: {url}")
    req = urllib.request.Request(url, headers={"User-Agent": "price-table-builder"})
    # URL is https on the fixed AWS pricing host (checked above)
    with urllib.request.urlopen(req, timeout=120) as r:  # nosec B310
        if dest is None:
            return json.load(r)
        with open(dest, "wb") as f:
            shutil.copyfileobj(r, f)
    return None


def usd(term_block: dict):
    for term in term_block.values():
        for dim in term["priceDimensions"].values():
            return float(dim["pricePerUnit"]["USD"])
    return None


def extract(offer: dict) -> dict:
    prods, ond = offer["products"], offer["terms"]["OnDemand"]
    inst, ebs = {}, {}
    for sku, p in prods.items():
        a, fam = p.get("attributes", {}), p.get("productFamily")
        if sku not in ond:
            continue
        if fam == "Compute Instance":
            key = OS_KEYS.get(a.get("operatingSystem"))
            lic = a.get("licenseModel")
            if (key is None or a.get("tenancy") != "Shared" or a.get("preInstalledSw") != "NA"
                    or a.get("capacitystatus") != "Used" or lic != "No License required"):
                continue
            price = usd(ond[sku])
            if price:
                inst.setdefault(a["instanceType"], {})[key] = round(price, 6)
        elif fam == "Storage" and a.get("volumeApiName") and not a["volumeApiName"].endswith("a"):
            price = usd(ond[sku])
            if price:
                ebs[a["volumeApiName"]] = round(price, 6)
    return {"instances": dict(sorted(inst.items())), "ebs_gb_month": dict(sorted(ebs.items()))}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("workdir", type=Path)
    ap.add_argument("--as-of", default=date.today().isoformat())
    ns = ap.parse_args()
    ns.workdir.mkdir(parents=True, exist_ok=True)
    index = fetch(INDEX)
    regions = {}
    for region in REGIONS:
        url = HOST + index["regions"][region]["currentVersionUrl"]
        path = ns.workdir / f"{region}.json"
        fetch(url, path)
        with open(path, encoding="utf-8") as f:
            regions[region] = extract(json.load(f))
        print(region, len(regions[region]["instances"]), "instance types,", regions[region]["ebs_gb_month"])
    if not all(r["instances"] for r in regions.values()):
        print("no prices parsed; not writing", file=sys.stderr)
        return 1
    doc = {"_about": ("On-demand hourly list prices (USD per instance-hour) and EBS prices (USD per GB-month) for AWS "
                      "GovCloud (US), used ONLY for the labelled monthly run-rate ESTIMATE in GovCloud reports, where "
                      "Cost Explorer is not offered. Source: AWS Price List bulk API, EC2 offer file, retrieved "
                      f"{ns.as_of}. Shared tenancy, no pre-installed software; Windows includes its licence. "
                      "Reserved Instances, Savings Plans, discounts, data transfer and support change the real bill. "
                      "Rebuild with tools/govcloud_prices.py."),
           "as_of": ns.as_of, "source": "AWS Price List bulk API (EC2 offer file)", "regions": regions}
    OUT.write_text(json.dumps(doc, indent=0, separators=(",", ":")) + "\n", encoding="utf-8")
    print("wrote", OUT, OUT.stat().st_size, "bytes")
    return 0


if __name__ == "__main__":
    sys.exit(main())
