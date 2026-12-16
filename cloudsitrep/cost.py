"""Cost section: what the account costs now, what to cut, and next month if every recommendation is done.

Sources, best first, one recommendation per resource (no double counting):
  1. Cost Optimization Hub   - AWS's consolidated recommendations with estimated monthly savings
  2. Compute Optimizer       - right-sizing / idle (EC2, Auto Scaling, EBS, Lambda)
  3. CloudSitrep estimates   - things the scan itself found (unattached volumes, idle Elastic IPs,
                               old snapshots, load balancers with no targets, gp2 -> gp3, stopped
                               instances' storage), priced from a small bundled list-price table.
Savings Plans / Reserved Instance purchases are kept apart: they need a commitment, so the
"next month" projection is shown with and without them.

Nothing here calls AWS.
"""
from __future__ import annotations

import json
from pathlib import Path

from .runner import ScanResult
from .util import days_since

HOURS_PER_MONTH = 730
DATA = Path(__file__).parent / "data" / "prices.json"

ACTION = {  # Cost Optimization Hub action -> plain action
    "Rightsize": "Right-size", "Stop": "Stop", "Delete": "Delete", "ScaleIn": "Scale in",
    "Upgrade": "Upgrade generation", "MigrateToGraviton": "Move to Graviton",
    "PurchaseSavingsPlans": "Buy Savings Plan", "PurchaseReservedInstances": "Buy Reserved Instances"}
COMMITMENT = {"Buy Savings Plan", "Buy Reserved Instances"}
DELETE_LIKE = {"Delete", "Release", "Delete (snapshot first)", "Stop"}


def prices() -> dict:
    return json.loads(DATA.read_text(encoding="utf-8"))


def _n(v) -> float:
    try:
        return float(v)
    except (TypeError, ValueError):
        return 0.0


def _unread(res: ScanResult, key: str) -> bool:
    return key not in res.rows or any(e.get("Collector") == key and e.get("Severity") not in ("info",)
                                      for e in res.errors)


# ---- headline -------------------------------------------------------------------------------------

def cost_summary(res: ScanResult) -> dict:
    svc = res.rows.get("cost_by_service", [])
    fc = {r["Period"]: r for r in res.rows.get("cost_forecast", [])}
    last = round(sum(_n(r["LastMonth"]) for r in svc), 2) if svc else None
    mtd = round(sum(_n(r["MonthToDate"]) for r in svc), 2) if svc else None
    rest = fc.get("Rest of this month", {}).get("Forecast")
    this_month = round(mtd + _n(rest), 2) if mtd is not None and rest is not None else None
    nxt = fc.get("Next month", {}).get("Forecast")
    recs = savings_rows(res)
    no_commit = round(sum(_n(r["MonthlySavings"]) for r in recs if r["Action"] not in COMMITMENT), 2)
    commit = round(sum(_n(r["MonthlySavings"]) for r in recs if r["Action"] in COMMITMENT), 2)
    base, basis = (nxt, "AWS forecast for next month") if nxt is not None else \
        ((last, "last month's actual cost (no forecast available)") if last else (None, ""))
    return {
        "currency": (svc[0]["Currency"] if svc else "USD"),
        "last_month": last, "last_month_period": svc[0]["LastMonthPeriod"] if svc else "",
        "month_to_date": mtd, "forecast_this_month": this_month, "forecast_next_month": nxt,
        "next_low": fc.get("Next month", {}).get("Low"), "next_high": fc.get("Next month", {}).get("High"),
        "savings": no_commit, "savings_commitments": commit,
        "recommendations": len(recs), "delete_candidates": sum(bool(r.get("DeleteCandidate")) for r in recs),
        "baseline": base, "baseline_basis": basis,
        "next_if_done": round(max(0.0, base - no_commit), 2) if base is not None else None,
        "next_if_done_with_commitments": round(max(0.0, base - no_commit - commit), 2) if base is not None else None,
        "billing_available": bool(svc) or "cost_by_service" in res.rows and not _unread(res, "cost_by_service"),
        "partition": res.partition,
    }


# ---- recommendations ------------------------------------------------------------------------------

# Cost Explorer's default metric; says why a figure can differ from the invoice
UNBLENDED_NOTE = ("unblended cost, before credits, discounts and refunds; may not match the invoice "
                  "(for example, when billed through a reseller)")


def _estimates(res: ScanResult) -> list[dict]:
    """Things the scan found that cost money, priced from list prices (us-east-1, see prices.json)."""
    from .opschecks import SNAPSHOT_DAYS, STOPPED_DAYS
    P = prices()
    ebs, out = P["ebs_gb_month"], []
    vols = res.rows.get("ebs_volumes", [])

    base_region = P.get("region", "us-east-1")

    def est(action, rtype, rid, name, acct, region, current, recommended, monthly, why, fix=""):
        # prices.json holds one region's list prices: say so where the resource is somewhere else
        basis = ("CloudSitrep estimate (list price)" if not region or region in (base_region, "global")
                 else f"CloudSitrep estimate ({base_region} list price; {region} prices differ)")
        out.append({"Action": action, "ResourceType": rtype, "ResourceId": rid, "Name": name or "",
                    "Account": acct or res.account, "Region": region or "", "Current": current,
                    "Recommended": recommended, "MonthlySavings": round(monthly, 2), "Basis": basis,
                    "Source": "CloudSitrep scan", "Why": why,
                    "Effort": "Low", "Fix": fix})
    for v in vols:
        size, vt = _n(v.get("SizeGiB")), str(v.get("VolumeType") or "gp3")
        rate = ebs.get(vt, ebs["gp3"])
        if v.get("State") == "available":
            est("Delete (snapshot first)", "EBS Volume", v.get("VolumeId"), v.get("Name"), v.get("Account"),
                v.get("Region"), f"{vt} {size:g} GiB, unattached", "delete", size * rate,
                f"not attached to any instance; {size:g} GiB x ${rate}/GiB-month",
                f"aws ec2 create-snapshot --volume-id {v.get('VolumeId')} --description 'before delete' "
                f"--region {v.get('Region')}\n# after the snapshot completes:\n"
                f"aws ec2 delete-volume --volume-id {v.get('VolumeId')} --region {v.get('Region')}")
        elif vt == "gp2":
            est("Modify (gp2 -> gp3)", "EBS Volume", v.get("VolumeId"), v.get("Name"), v.get("Account"),
                v.get("Region"), f"gp2 {size:g} GiB", "gp3, same size", size * (ebs["gp2"] - ebs["gp3"]),
                "gp3 costs about 20% less per GiB with the same baseline performance; changed online",
                f"aws ec2 modify-volume --volume-id {v.get('VolumeId')} --volume-type gp3 --region {v.get('Region')}")
    for e in res.rows.get("elastic_ips", []):
        if not e.get("Associated"):
            est("Release", "Elastic IP", e.get("PublicIp"), e.get("Name"), e.get("Account"), e.get("Region"),
                "allocated, not associated", "release", P["public_ipv4_hour"] * HOURS_PER_MONTH,
                f"idle public IPv4 is billed ${P['public_ipv4_hour']}/hour",
                f"aws ec2 release-address --allocation-id {e.get('AllocationId')} --region {e.get('Region')}"
                if e.get("AllocationId") else "")
    for s in res.rows.get("ebs_snapshots", []):
        age = days_since(s.get("StartTime")) if s.get("StartTime") else None
        if age is not None and age > SNAPSHOT_DAYS:
            size = _n(s.get("SizeGiB"))
            est("Delete", "EBS Snapshot", s.get("SnapshotId"), s.get("Name"), s.get("Account"), s.get("Region"),
                f"{size:g} GiB, {age} days old", "delete (or archive tier)", size * P["snapshot_gb_month"],
                "upper bound: snapshots are incremental, so the real saving can be lower; check AMIs and backup "
                "plans that use it first",
                f"aws ec2 delete-snapshot --snapshot-id {s.get('SnapshotId')} --region {s.get('Region')}")
    for lb in res.rows.get("load_balancers", []):
        ht = str(lb.get("HealthyTargets", ""))
        if lb.get("TargetGroups") == 0 or ht in ("0/0", "0 registered"):
            kind = str(lb.get("Type") or "application")
            hourly = P["lb_hour"].get(kind, P["lb_hour"]["application"])
            est("Delete", "Load Balancer", lb.get("Name"), lb.get("Name"), lb.get("Account"), lb.get("Region"),
                f"{kind}, no targets", "delete", hourly * HOURS_PER_MONTH,
                f"billed ${hourly}/hour with nothing behind it (capacity units extra)",
                (f"aws elbv2 delete-load-balancer --load-balancer-arn {lb.get('_arn')} --region {lb.get('Region')}"
                 if lb.get("_arn") else f"aws elb delete-load-balancer --load-balancer-name {lb.get('Name')} "
                                        f"--region {lb.get('Region')}"))
    attached: dict[str, list] = {}
    for v in vols:
        for iid in str(v.get("AttachedTo") or "").split(", "):
            if iid:
                attached.setdefault(iid, []).append(v)
    for i in res.rows.get("ec2_instances", []):
        since = i.get("StoppedSince")
        age = days_since(since) if since else None
        if i.get("State") == "stopped" and age is not None and age > STOPPED_DAYS:
            vs = attached.get(i["InstanceId"], [])
            cost = sum(_n(v.get("SizeGiB")) * ebs.get(str(v.get("VolumeType") or "gp3"), ebs["gp3"]) for v in vs)
            if cost:
                est("Delete (snapshot first)", "EC2 Instance", i["InstanceId"], i.get("Name"), i.get("Account"),
                    i.get("Region"), f"stopped {age} days, {len(vs)} volume(s)", "terminate after an AMI/snapshot",
                    cost, "a stopped instance still pays for its EBS volumes",
                    f"aws ec2 create-image --instance-id {i['InstanceId']} --name 'archive-{i['InstanceId']}' "
                    f"--no-reboot --region {i.get('Region')}\n# after the image is available:\n"
                    f"aws ec2 terminate-instances --instance-ids {i['InstanceId']} --region {i.get('Region')}")
    return out


def savings_rows(res: ScanResult) -> list[dict]:
    """Every cost recommendation, one per resource, biggest saving first."""
    rows, seen = [], set()
    for r in res.rows.get("cost_optimization_hub", []):
        action = ACTION.get(r.get("Action"), r.get("Action", ""))
        key = (str(r.get("ResourceId")), action in COMMITMENT)
        if key in seen:
            continue
        seen.add(key)
        rows.append({"Action": action, "ResourceType": r.get("ResourceType", ""), "ResourceId": r.get("ResourceId", ""),
                     "Name": "", "Account": r.get("Account", res.account), "Region": r.get("Region", ""),
                     "Current": r.get("Current", ""), "Recommended": r.get("Recommended", ""),
                     "MonthlySavings": round(_n(r.get("MonthlySavings")), 2), "Basis": "AWS estimate",
                     "Source": "Cost Optimization Hub" + (f" ({r['Source']})" if r.get("Source") else ""),
                     "Why": (f"saves {r['SavingsPct']:.0f}%" if isinstance(r.get("SavingsPct"), (int, float)) else "")
                     + ("; restart needed" if r.get("RestartNeeded") else ""),
                     "Effort": r.get("Effort", ""), "Fix": ""})
    for r in res.rows.get("compute_optimizer", []):
        key = (str(r.get("ResourceId")), False)
        if key in seen:
            continue
        seen.add(key)
        finding = str(r.get("Finding", ""))
        idle = finding.lower() in ("idle", "unattached")
        under = "under" in finding.lower()
        rows.append({"Action": "Delete or stop (idle)" if idle else
                     ("Right-size (performance)" if under else "Right-size"),
                     "ResourceType": r.get("ResourceType", ""), "ResourceId": r.get("ResourceId", ""),
                     "Name": r.get("Name", ""), "Account": r.get("Account", res.account), "Region": r.get("Region", ""),
                     "Current": r.get("Current", ""), "Recommended": r.get("Recommended", ""),
                     "MonthlySavings": round(_n(r.get("MonthlySavings")), 2) if not under else 0.0,
                     "Basis": "AWS estimate" if r.get("MonthlySavings") is not None else "no estimate from AWS",
                     "Source": "Compute Optimizer", "Why": f"{finding}" + (
                         f"; performance risk {r['PerformanceRisk']}" if r.get("PerformanceRisk") not in ("", None) else ""),
                     "Effort": "Medium" if not idle else "Low", "Fix": _co_fix(r)})
    for r in _estimates(res):
        key = (str(r["ResourceId"]), False)
        if key in seen:
            continue
        seen.add(key)
        rows.append(r)
    for r in rows:
        r["DeleteCandidate"] = r["Action"] in DELETE_LIKE or r["Action"].startswith("Delete")
    rows.sort(key=lambda r: (r["Action"] in COMMITMENT, -r["MonthlySavings"], r["ResourceType"], str(r["ResourceId"])))
    return rows


def _co_fix(r: dict) -> str:
    rid, region, rec = r.get("ResourceId", ""), r.get("Region", ""), str(r.get("Recommended", ""))
    if r.get("ResourceType") == "EC2 Instance" and rec and "idle" not in rec:
        return (f"# needs a stop/start (downtime):\naws ec2 stop-instances --instance-ids {rid} --region {region}\n"
                f"aws ec2 modify-instance-attribute --instance-id {rid} --instance-type Value={rec} --region {region}\n"
                f"aws ec2 start-instances --instance-ids {rid} --region {region}")
    if r.get("ResourceType") == "Lambda function" and rec.endswith(" MB"):
        return (f"aws lambda update-function-configuration --function-name {rid} --memory-size "
                f"{rec.split()[0]} --region {region}")
    return ""


def by_service_rows(res: ScanResult) -> list[dict]:
    rows = []
    total_last = sum(_n(r["LastMonth"]) for r in res.rows.get("cost_by_service", [])) or 1
    for r in res.rows.get("cost_by_service", []):
        lm, m = _n(r["LastMonth"]), _n(r["MonthToDate"])
        rows.append({"Service": r["Service"], "LastMonth": round(lm, 2), "ShareOfLastMonth": f"{100 * lm / total_last:.1f}%",
                     "MonthToDate": round(m, 2), "Currency": r.get("Currency", "USD")})
    return rows
