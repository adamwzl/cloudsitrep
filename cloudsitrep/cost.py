"""Cost section: what the account costs now, what to cut, and next month if every recommendation is done.

Sources, best first, one recommendation per resource (no double counting):
  1. Cost Optimization Hub   - AWS's consolidated recommendations with estimated monthly savings
  2. Compute Optimizer       - right-sizing / idle (EC2, Auto Scaling, EBS, Lambda)
  3. Own estimates          - things the scan itself found (unattached volumes, idle Elastic IPs,
                               old snapshots, load balancers with no targets, gp2 -> gp3, stopped
                               instances' storage), priced from a small bundled list-price table;
                               in GovCloud us-gov-west-1, previous-generation (Xen) instances that
                               would be cheaper on the same size in the current Nitro family, priced
                               from a bundled on-demand table (instance_prices.json).
Savings Plans / Reserved Instance purchases are kept apart: they need a commitment, so the
"next month" projection is shown with and without them.

Nothing here calls AWS.
"""
from __future__ import annotations

import json
import shlex
from functools import lru_cache
from pathlib import Path

from .runner import ScanResult
from .tickets import flag_commands
from .util import days_since


def _q(v) -> str:
    """Shell-quote a value that came from AWS (or from a scan data file someone sent) before it goes into a command.
    A value outside the plain set is marked; est() and _co_fix() comment out the command line that holds it."""
    from .tickets import _q as quote
    return quote(v)

HOURS_PER_MONTH = 730
DATA = Path(__file__).parent / "data" / "prices.json"
INSTANCE_DATA = Path(__file__).parent / "data" / "instance_prices.json"
GOV_DATA = Path(__file__).parent / "data" / "govcloud_prices.json"
COMMERCIAL_DATA = Path(__file__).parent / "data" / "commercial_prices.json"

ACTION = {  # Cost Optimization Hub action -> plain action
    "Rightsize": "Right-size", "Stop": "Stop", "Delete": "Delete", "ScaleIn": "Scale in",
    "Upgrade": "Upgrade generation", "MigrateToGraviton": "Move to Graviton",
    "PurchaseSavingsPlans": "Buy Savings Plan", "PurchaseReservedInstances": "Buy Reserved Instances"}
COMMITMENT = {"Buy Savings Plan", "Buy Reserved Instances"}
DELETE_LIKE = {"Delete", "Release", "Delete (snapshot first)", "Stop"}


def prices() -> dict:
    return json.loads(DATA.read_text(encoding="utf-8"))


def instance_prices() -> dict:
    return json.loads(INSTANCE_DATA.read_text(encoding="utf-8"))


def govcloud_prices() -> dict:
    return json.loads(GOV_DATA.read_text(encoding="utf-8"))


@lru_cache(maxsize=1)
def commercial_prices() -> dict:
    """On-demand hourly prices for commercial Regions: {"os": [...], "regions": {region: {type: [per os]}}}.
    About 1 MB, so it is read once per run. Callers must not change it."""
    return json.loads(COMMERCIAL_DATA.read_text(encoding="utf-8"))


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

    def est(action, rtype, rid, name, acct, region, current, recommended, monthly, why, fix="",
            basis=None, effort="Low"):
        # prices.json holds one region's list prices: say so where the resource is somewhere else
        if basis is None:
            basis = ("Estimate (list price)" if not region or region in (base_region, "global")
                     else f"Estimate ({base_region} list price; {region} prices differ)")
        out.append({"Action": action, "ResourceType": rtype, "ResourceId": rid, "Name": name or "",
                    "Account": acct or res.account, "Region": region or "", "Current": current,
                    "Recommended": recommended, "MonthlySavings": round(monthly, 2), "Basis": basis,
                    "Source": "This scan", "Why": why,
                    "Effort": effort, "Fix": flag_commands(fix)})
    for v in vols:
        size, vt = _n(v.get("SizeGiB")), str(v.get("VolumeType") or "gp3")
        rate = ebs.get(vt, ebs["gp3"])
        if v.get("State") == "available":
            est("Delete (snapshot first)", "EBS Volume", v.get("VolumeId"), v.get("Name"), v.get("Account"),
                v.get("Region"), f"{vt} {size:g} GiB, unattached", "delete", size * rate,
                f"not attached to any instance; {size:g} GiB x ${rate}/GiB-month",
                f"aws ec2 create-snapshot --volume-id {_q(v.get('VolumeId'))} --description 'before delete' "
                f"--region {_q(v.get('Region'))}\n# after the snapshot completes:\n"
                f"aws ec2 delete-volume --volume-id {_q(v.get('VolumeId'))} --region {_q(v.get('Region'))}")
        elif vt == "gp2":
            est("Modify (gp2 -> gp3)", "EBS Volume", v.get("VolumeId"), v.get("Name"), v.get("Account"),
                v.get("Region"), f"gp2 {size:g} GiB", "gp3, same size", size * (ebs["gp2"] - ebs["gp3"]),
                "gp3 costs about 20% less per GiB with the same baseline performance; changed online",
                f"aws ec2 modify-volume --volume-id {_q(v.get('VolumeId'))} --volume-type gp3 --region {_q(v.get('Region'))}")
    for e in res.rows.get("elastic_ips", []):
        if not e.get("Associated"):
            est("Release", "Elastic IP", e.get("PublicIp"), e.get("Name"), e.get("Account"), e.get("Region"),
                "allocated, not associated", "release", P["public_ipv4_hour"] * HOURS_PER_MONTH,
                f"idle public IPv4 is billed ${P['public_ipv4_hour']}/hour",
                f"aws ec2 release-address --allocation-id {_q(e.get('AllocationId'))} --region {_q(e.get('Region'))}"
                if e.get("AllocationId") else "")
    for s in res.rows.get("ebs_snapshots", []):
        age = days_since(s.get("StartTime")) if s.get("StartTime") else None
        if age is not None and age > SNAPSHOT_DAYS:
            size = _n(s.get("SizeGiB"))
            est("Delete", "EBS Snapshot", s.get("SnapshotId"), s.get("Name"), s.get("Account"), s.get("Region"),
                f"{size:g} GiB, {age} days old", "delete (or archive tier)", size * P["snapshot_gb_month"],
                "upper bound: snapshots are incremental, so the real saving can be lower; check AMIs and backup "
                "plans that use it first",
                f"aws ec2 delete-snapshot --snapshot-id {_q(s.get('SnapshotId'))} --region {_q(s.get('Region'))}")
    for lb in res.rows.get("load_balancers", []):
        ht = str(lb.get("HealthyTargets", ""))
        if lb.get("TargetGroups") == 0 or ht in ("0/0", "0 registered"):
            kind = str(lb.get("Type") or "application")
            hourly = P["lb_hour"].get(kind, P["lb_hour"]["application"])
            est("Delete", "Load Balancer", lb.get("Name"), lb.get("Name"), lb.get("Account"), lb.get("Region"),
                f"{kind}, no targets", "delete", hourly * HOURS_PER_MONTH,
                f"billed ${hourly}/hour with nothing behind it (capacity units extra)",
                (f"aws elbv2 delete-load-balancer --load-balancer-arn {_q(lb.get('_arn'))} --region {_q(lb.get('Region'))}"
                 if lb.get("_arn") else f"aws elb delete-load-balancer --load-balancer-name {_q(lb.get('Name'))} "
                                        f"--region {_q(lb.get('Region'))}"))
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
                    f"aws ec2 create-image --instance-id {_q(i['InstanceId'])} --name {_q('archive-' + i['InstanceId'])} "
                    f"--no-reboot --region {_q(i.get('Region'))}\n# after the image is available:\n"
                    f"aws ec2 terminate-instances --instance-ids {_q(i['InstanceId'])} --region {_q(i.get('Region'))}")
    _instance_moves(res, est)
    return out


# PlatformDetails -> price column; anything else (SQL Server editions, BYOL...) is not priced here
_OS = {"Linux/UNIX": ("linux", "Linux"), "Windows": ("windows", "Windows"),
       "Red Hat Enterprise Linux": ("rhel", "RHEL"), "SUSE Linux": ("sles", "SLES")}


def govcloud_estimate(res: ScanResult):
    """GovCloud only (no Cost Explorer there): monthly on-demand run rate of the running EC2 instances and EBS
    volumes the scan found, from the bundled GovCloud list-price table. An ESTIMATE, not the bill.
    Returns None for the commercial partition or when nothing priceable was scanned. Nothing here calls AWS."""
    if res.partition == "aws":
        return None
    T = govcloud_prices()
    regions = T["regions"]
    ec2 = ebs = 0.0
    running = priced = 0
    unpriced: dict = {}
    for i in res.rows.get("ec2_instances", []):
        if i.get("State") != "running":
            continue
        running += 1
        itype, os_ = str(i.get("InstanceType") or "?"), _OS.get(i.get("Platform"))
        p = ((regions.get(i.get("Region")) or {}).get("instances", {}).get(itype) or {}).get(os_[0]) if os_ else None
        # on-demand shared tenancy only: spot, dedicated and SQL Server / BYOL are not priced here
        if p is None or (i.get("_tenancy") or "default") != "default" or i.get("_lifecycle"):
            unpriced[itype] = unpriced.get(itype, 0) + 1
            continue
        priced += 1
        ec2 += p * HOURS_PER_MONTH
    vols = 0
    for v in res.rows.get("ebs_volumes", []):
        rate = ((regions.get(v.get("Region")) or {}).get("ebs_gb_month") or {}).get(str(v.get("VolumeType") or ""))
        if rate is None:
            continue
        vols += 1
        ebs += _n(v.get("SizeGiB")) * rate
    if not running and not vols:
        return None
    return {"ec2": round(ec2, 2), "ebs": round(ebs, 2), "total": round(ec2 + ebs, 2), "running": running,
            "priced": priced, "unpriced_types": sorted(unpriced), "volumes": vols, "as_of": T["as_of"]}


def govcloud_estimate_text(e: dict) -> str:
    """One plain-language line for the report; every number is labelled as an estimate."""
    m = lambda v: f"${v:,.0f}"  # noqa: E731 - order of magnitude only
    line = (f"Estimated monthly run rate (on-demand list price, GovCloud, {e['as_of']}): EC2 {m(e['ec2'])}, "
            f"EBS {m(e['ebs'])}, total {m(e['total'])} - an estimate, not your bill. Priced {e['priced']} of "
            f"{e['running']} running instances and {e['volumes']} EBS volumes; RDS and other services are not included.")
    if e["unpriced_types"]:
        u = e["unpriced_types"]
        line += " Not priced: " + ", ".join(u[:10]) + (f" and {len(u) - 10} more types" if len(u) > 10 else "") + "."
    return line + " See the associated commercial billing account for the real cost."


def _instance_moves(res: ScanResult, est) -> None:
    """Previous-generation (Xen) instance -> same size in the current Nitro family, when it costs less."""
    rows = [i for i in res.rows.get("ec2_instances", []) if i.get("State") == "running"]
    if not rows:
        return
    T = instance_prices()
    for i in rows:
        # on-demand shared-tenancy prices only; paravirtual and instance-store-backed instances can't
        # simply change type to Nitro (HVM, EBS-backed only)
        if (i.get("_tenancy") or "default") != "default" or i.get("_lifecycle") or \
                i.get("_virt") == "paravirtual" or i.get("_root") == "instance-store":
            continue
        region, old = i.get("Region"), str(i.get("InstanceType") or "")
        table, os_ = T["regions"].get(region), _OS.get(i.get("Platform"))
        fam, _, size = old.partition(".")
        if table is None or os_ is None or fam not in T["moves"] or not size:
            continue
        new = f"{T['moves'][fam]}.{size}"
        p_old, p_new = (table.get(old) or {}).get(os_[0]), (table.get(new) or {}).get(os_[0])
        if p_old is None or p_new is None:
            continue
        monthly = (p_old - p_new) * HOURS_PER_MONTH
        if monthly <= 0.005:  # some moves cost more (t2 -> t3 Windows/RHEL at small sizes)
            continue
        iid = i["InstanceId"]
        value_arg = '{"Value": "%s"}' % new
        why = (f"previous generation; {new} is the current Nitro equivalent of the same size, "
               f"${p_old - p_new:.4f}/hr cheaper on demand; Reserved Instances or Savings Plans change the real saving")
        if new.startswith("t3."):
            why += ("; t3 runs in unlimited CPU-credit mode by default, so sustained high CPU is billed extra; "
                    "use standard mode if that matters")
        est("Upgrade generation", "EC2 Instance", iid, i.get("Name"), i.get("Account"), region,
            f"{old} ({os_[1]}), ${p_old}/hr", f"{new}, ${p_new}/hr", monthly, why,
            "# Before the move: install the ENA and NVMe drivers and mount file systems by UUID or label (Nitro); "
            "see AWS \"Compatibility for changing the instance type\"\n"
            f"aws ec2 stop-instances --instance-ids {_q(iid)} --region {_q(region)}\n"
            f"aws ec2 wait instance-stopped --instance-ids {_q(iid)} --region {_q(region)}\n"
            + (f"aws ec2 modify-instance-attribute --instance-id {_q(iid)} --ena-support --region {_q(region)}\n"
               if i.get("_ena") is False else "") +
            f"aws ec2 modify-instance-attribute --instance-id {_q(iid)} --instance-type {shlex.quote(value_arg)} "
            f"--region {_q(region)}\n"
            f"aws ec2 start-instances --instance-ids {_q(iid)} --region {_q(region)}",
            basis=f"Estimate ({T['source']}, {T['as_of']}; on-demand)", effort="Medium")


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
    return flag_commands(_co_fix_marked(r))


def _co_fix_marked(r: dict) -> str:
    rid, region, rec = r.get("ResourceId", ""), r.get("Region", ""), str(r.get("Recommended", ""))
    if r.get("ResourceType") == "EC2 Instance" and rec and "idle" not in rec:
        return (f"# needs a stop/start (downtime):\naws ec2 stop-instances --instance-ids {_q(rid)} --region {_q(region)}\n"
                f"aws ec2 modify-instance-attribute --instance-id {_q(rid)} --instance-type {_q('Value=' + rec)} --region {_q(region)}\n"
                f"aws ec2 start-instances --instance-ids {_q(rid)} --region {_q(region)}")
    if r.get("ResourceType") == "Lambda function" and rec.endswith(" MB"):
        return (f"aws lambda update-function-configuration --function-name {_q(rid)} --memory-size "
                f"{_q(rec.split()[0])} --region {_q(region)}")
    return ""


def by_service_rows(res: ScanResult) -> list[dict]:
    rows = []
    total_last = sum(_n(r["LastMonth"]) for r in res.rows.get("cost_by_service", [])) or 1
    for r in res.rows.get("cost_by_service", []):
        lm, m = _n(r["LastMonth"]), _n(r["MonthToDate"])
        rows.append({"Service": r["Service"], "LastMonth": round(lm, 2), "ShareOfLastMonth": f"{100 * lm / total_last:.1f}%",
                     "MonthToDate": round(m, 2), "Currency": r.get("Currency", "USD")})
    return rows
