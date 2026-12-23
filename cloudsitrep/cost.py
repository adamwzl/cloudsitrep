"""Cost section: what the account costs now, what to cut, and next month if every recommendation is done.

Sources, best first, one recommendation per resource (no double counting):
  1. Cost Optimization Hub   - AWS's consolidated recommendations with estimated monthly savings
  2. Compute Optimizer       - right-sizing / idle (EC2, Auto Scaling, EBS, Lambda)
  3. Own estimates          - things the scan itself found (unattached volumes, idle Elastic IPs,
                               old snapshots, gp2 -> gp3, stopped instances' storage that termination
                               deletes; load balancers with no targets are listed to check, not counted), priced from a small bundled list-price table;
                               in GovCloud us-gov-west-1, previous-generation (Xen) instances that
                               would be cheaper on the same size in the current Nitro family, priced
                               from a bundled on-demand table (instance_prices.json).
Savings Plans / Reserved Instance purchases are kept apart: they need a commitment, so the
"next month" projection is shown with and without them.

Nothing here calls AWS.
"""
from __future__ import annotations

import json
import re
import shlex
from datetime import date, datetime
from functools import lru_cache
from pathlib import Path

from .runner import ScanResult
from .morechecks import replaced_by
from .tickets import flag_commands, q_text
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

def _accounts(res: ScanResult) -> list[str]:
    rows = res.rows.get("cost_by_service", []) + res.rows.get("cost_forecast", [])
    return sorted({str(r.get("Account") or res.account) for r in rows})


def _months_after(period: str, n: int) -> str:
    """"Nov 2026" + 2 -> "Jan 2027"; "" when the period can't be read."""
    try:
        d = datetime.strptime(str(period), "%b %Y")
    except ValueError:
        return ""
    y, m = divmod(d.month - 1 + n, 12)
    return date(d.year + y, m + 1, 1).strftime("%b %Y")


def _start_month(row: dict) -> str:
    try:
        return date.fromisoformat(str(row.get("Start"))[:10]).strftime("%b %Y")
    except ValueError:
        return ""


def _differ(per: dict[str, tuple[str, str]]) -> str:
    """"" when every account's figure is for the same (month, currency), else why they can't be added up."""
    months, curs = ({v[i] for v in per.values()} for i in (0, 1))
    if len(months) <= 1 and len(curs) <= 1:
        return ""
    what = ("cover different months" + (" and are billed in different currencies" if len(curs) > 1 else "")
            if len(months) > 1 else "are billed in different currencies")
    return f"accounts {what}: " + ", ".join(
        " ".join([a, *([m or "month unknown"] if len(months) > 1 else []), *([c] if len(curs) > 1 else [])])
        for a, (m, c) in sorted(per.items()))


def _billing(res: ScanResult) -> dict:
    """Per account: its Cost Explorer actuals, and the month and currency they are for."""
    out: dict = {}
    for r in res.rows.get("cost_by_service", []):
        a = out.setdefault(str(r.get("Account") or res.account), {
            "last": 0.0, "mtd": 0.0, "period": str(r.get("LastMonthPeriod") or ""),
            "currency": str(r.get("Currency") or "USD")})
        a["last"] += _n(r["LastMonth"])
        a["mtd"] += _n(r["MonthToDate"])
    return out


def _forecasts(res: ScanResult) -> dict:
    """Forecast figures summed over the accounts; an account without one counts its last month. Nothing is added
    up (or filled in) across different months or currencies."""
    spend = _billing(res)
    fc = {(str(r.get("Account") or res.account), r["Period"]): r for r in res.rows.get("cost_forecast", [])}
    accounts = _accounts(res)

    def total(period, so_far):
        have = [a for a in accounts if (fc.get((a, period)) or {}).get("Forecast") is not None]
        if not have:
            return None, [], {}, "", {}
        missing = [a for a in accounts if a not in have]
        per = {}
        for a in accounts:
            s, r = spend.get(a) or {}, fc[(a, period)] if a in have else {}
            per[a] = (_start_month(r) or _months_after(s.get("period", ""), 1 if so_far else 2),
                      str(r.get("Currency") or s.get("currency") or "USD"))
        own = {a: round(_n(fc[(a, period)]["Forecast"]) + (spend.get(a, {}).get("mtd", 0) if so_far else 0), 2)
               for a in have}
        why = _differ(per)
        if why:
            return None, [], {}, why, own
        value = sum(_n(fc[(a, period)]["Forecast"]) + (spend.get(a, {}).get("mtd", 0) if so_far else 0) for a in have)
        value += sum(spend.get(a, {}).get("last", 0) for a in missing)
        ranges = {}
        for k in ("Low", "High"):
            vals = [(fc.get((a, period)) or {}).get(k) for a in accounts]
            if all(v not in (None, "") for v in vals):
                ranges[k] = round(sum(map(_n, vals)), 2)
        return round(value, 2), missing, ranges, "", own

    this_month, this_missing, _, this_why, this_own = total("Rest of this month", True)
    nxt, missing, ranges, next_why, next_own = total("Next month", False)
    return {"this": this_month, "this_missing": this_missing, "next": nxt, "missing": missing,
            "low": ranges.get("Low"), "high": ranges.get("High"), "accounts": len(accounts),
            "this_why": this_why, "next_why": next_why, "this_own": this_own, "next_own": next_own}


def rec_currency(res: ScanResult):
    """A function giving a recommendation's currency: Cost Optimization Hub answers in the account's own, everything
    else is in US dollars. Not a column of the row: the CSV and JSON writers take the rows as they are."""
    hub = {str(r.get("Account") or res.account): str(r.get("Currency") or "USD")
           for r in res.rows.get("cost_optimization_hub", [])}
    return lambda row: hub.get(str(row["Account"]), "USD") if row["Source"].startswith("Cost Optimization Hub") \
        else "USD"


def cost_summary(res: ScanResult) -> dict:
    """The headline figures. When accounts differ in month or currency a combined total is None, "mixed" says why
    for each such figure and "per_account" holds each account's own values (both keys only then)."""
    svc = res.rows.get("cost_by_service", [])
    spend = _billing(res)
    fc = _forecasts(res)
    mixed = {"last_month": _differ({a: (s["period"], s["currency"]) for a, s in spend.items()}),
             "month_to_date": _differ({a: (_months_after(s["period"], 1) or s["period"], s["currency"])
                                       for a, s in spend.items()}),
             "forecast_this_month": fc["this_why"], "forecast_next_month": fc["next_why"]}
    last = round(sum(_n(r["LastMonth"]) for r in svc), 2) if svc and not mixed["last_month"] else None
    mtd = round(sum(_n(r["MonthToDate"]) for r in svc), 2) if svc and not mixed["month_to_date"] else None
    this_month = fc["this"]
    nxt = fc["next"]
    currencies = {s["currency"] for s in spend.values()}
    currency = next(iter(currencies)) if len(currencies) == 1 else "USD"
    periods = {s["period"] for s in spend.values()}
    recs = savings_rows(res)
    no_commit = round(sum(_n(r["MonthlySavings"]) for r in recs if r["Action"] not in COMMITMENT), 2)
    commit = round(sum(_n(r["MonthlySavings"]) for r in recs if r["Action"] in COMMITMENT), 2)
    # savings are current monthly estimates, not tied to a month: only different currencies stop the total
    billed = currencies | {str(r.get("Currency") or "USD") for k in ("cost_forecast", "cost_optimization_hub")
                           for r in res.rows.get(k, [])}
    savings_currency = currency
    if len(billed) > 1:
        used = sorted(set(map(rec_currency(res), recs)))
        savings_currency = used[0] if len(used) == 1 else "USD"
        if len(used) > 1:
            mixed["savings"] = f"recommendations are in different currencies: {', '.join(used)}"
            no_commit = commit = None
    base, basis = (nxt, "AWS forecast for next month") if nxt is not None else \
        ((last, "last month's actual cost (no forecast available)") if last and not fc["next_why"] else (None, ""))
    if nxt is not None and fc["missing"]:
        basis += f"; last month's actual cost for account(s) {', '.join(fc['missing'])} (no forecast)"
    mixed["baseline"] = fc["next_why"] or (mixed["last_month"] if nxt is None else "")
    mixed["next_if_done"] = mixed["baseline"] or mixed.get("savings", "")
    usable = base is not None and no_commit is not None and (len(billed) <= 1 or savings_currency == currency)
    note = ""
    if this_month is not None:
        note = "so far + AWS forecast for the rest of the month"
        if fc["this_missing"]:
            note += f"; last month's actual cost for account(s) {', '.join(fc['this_missing'])} (no forecast)"
    out = {
        "currency": currency,
        "last_month": last, "last_month_period": next(iter(periods)) if len(periods) == 1 else "",
        "month_to_date": mtd, "forecast_this_month": this_month, "forecast_next_month": nxt,
        "next_low": fc["low"], "next_high": fc["high"], "this_month_note": note,
        "range_label": "sum of per-account 80% ranges" if fc["accounts"] > 1 else "80% range",
        "savings": no_commit, "savings_commitments": commit,
        "recommendations": len(recs), "delete_candidates": sum(bool(r.get("DeleteCandidate")) for r in recs),
        "baseline": base, "baseline_basis": basis,
        "next_if_done": round(max(0.0, base - no_commit), 2) if usable else None,
        "next_if_done_with_commitments": round(max(0.0, base - no_commit - commit), 2) if usable else None,
        "billing_available": bool(svc) or "cost_by_service" in res.rows and not _unread(res, "cost_by_service"),
        "partition": res.partition,
    }
    mixed = {k: v for k, v in mixed.items() if v}
    if mixed:
        out["mixed"] = mixed
        out["savings_currency"] = savings_currency
        out["per_account"] = [
            {"Account": a, "Currency": s.get("currency", "USD"), "LastMonthPeriod": s.get("period", ""),
             "last_month": round(s["last"], 2) if s else None, "month_to_date": round(s["mtd"], 2) if s else None,
             "forecast_this_month": fc["this_own"].get(a), "forecast_next_month": fc["next_own"].get(a)}
            for a in _accounts(res) for s in [spend.get(a, {})]]
    return out


# ---- recommendations ------------------------------------------------------------------------------

# Cost Explorer's default metric; says why a figure can differ from the invoice
UNBLENDED_NOTE = ("unblended cost, before credits, discounts and refunds; may not match the invoice "
                  "(for example, when billed through a reseller)")


def _vol_key(res: ScanResult, v: dict) -> tuple:
    return str(v.get("Account") or res.account), str(v.get("Region") or ""), str(v.get("VolumeId"))


def _inst_key(res: ScanResult, row: dict, iid) -> tuple:
    return str(row.get("Account") or res.account), str(row.get("Region") or ""), iid


def _replaced_note(rid, rb: str) -> str:
    kind, _, name = rb.partition(":")
    owner = "Auto Scaling group" if kind == "asg" else "Elastic Beanstalk environment"
    return (f"# no command: {q_text(rid)} belongs to {owner} {q_text(name)}, which would replace it; "
            "change the instance type in the group's launch template (or the environment's settings) instead")


def _estimates(res: ScanResult, credited: dict | None = None) -> list[dict]:
    """Things the scan found that cost money, priced from list prices (us-east-1, see prices.json)."""
    from .opschecks import SNAPSHOT_DAYS, STOPPED_DAYS
    P = prices()
    ebs, out = P["ebs_gb_month"], []
    credited = dict(credited or {})   # (account, region, volume) -> saving already counted for that volume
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
                f"--region {_q(v.get('Region'))}\n"
                "# step 2, only after the snapshot shows completed and you have checked it:\n"
                f"# aws ec2 delete-volume --volume-id {_q(v.get('VolumeId'))} --region {_q(v.get('Region'))}")
        elif vt == "gp2":
            credited.setdefault(_vol_key(res, v), size * (ebs["gp2"] - ebs["gp3"]))
            why = "gp3 costs about 20% less per GiB with the same baseline performance; changed online"
            if size >= 334:
                why = ("gp3 costs about 20% less per GiB, changed online, but starts at 3,000 IOPS and 125 MiB/s: "
                       "this gp2 volume has 250 MiB/s (and over 1,000 GiB more than 3,000 IOPS), so add --iops / "
                       "--throughput to match; that costs extra and lowers the saving")
            est("Modify (gp2 -> gp3)", "EBS Volume", v.get("VolumeId"), v.get("Name"), v.get("Account"),
                v.get("Region"), f"gp2 {size:g} GiB", "gp3, same size", size * (ebs["gp2"] - ebs["gp3"]),
                why,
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
            # not counted as a saving: the scan can't tell unused from redirect-only or scaled to zero
            est("Check (no targets)", "Load Balancer", lb.get("Name"), lb.get("Name"), lb.get("Account"),
                lb.get("Region"), f"{kind}, no targets", "check listeners and traffic", 0.0,
                "check listeners and traffic first: it may only redirect or return a fixed response, or its targets "
                f"may be scaled to zero. Billed ${hourly}/hour (capacity units extra); not counted as a saving")
    attached: dict[tuple, list] = {}     # by account and Region: instance IDs can repeat across them
    for v in vols:
        for iid in str(v.get("AttachedTo") or "").split(", "):
            if iid:
                attached.setdefault(_inst_key(res, v, iid), []).append(v)
    for i in res.rows.get("ec2_instances", []):
        since = i.get("StoppedSince")
        age = days_since(since) if since else None
        if i.get("State") == "stopped" and age is not None and age > STOPPED_DAYS:
            attached_vs = attached.get(_inst_key(res, i, i["InstanceId"]), [])
            # only volumes that termination deletes, less what is already counted for each one
            gone = set(i.get("_delete_on_termination") or [])
            vs = [v for v in attached_vs if v.get("VolumeId") in gone]
            cost = sum(max(0.0, _n(v.get("SizeGiB")) * ebs.get(str(v.get("VolumeType") or "gp3"), ebs["gp3"])
                           - credited.get(_vol_key(res, v), 0.0)) for v in vs)
            if cost:
                est("Delete (snapshot first)", "EC2 Instance", i["InstanceId"], i.get("Name"), i.get("Account"),
                    i.get("Region"), f"stopped {age} days, {len(attached_vs)} volume(s)",
                    "terminate after an AMI/snapshot", cost,
                    f"a stopped instance still pays for its EBS volumes; counts the {len(vs)} deleted on termination",
                    f"aws ec2 create-image --instance-id {_q(i['InstanceId'])} --name {_q('archive-' + i['InstanceId'])} "
                    f"--no-reboot --region {_q(i.get('Region'))}\n"
                    "# step 2, only after the AMI shows available and you have checked it:\n"
                    f"# aws ec2 terminate-instances --instance-ids {_q(i['InstanceId'])} --region {_q(i.get('Region'))}")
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
        rb = replaced_by(i)
        fix = _replaced_note(iid, rb) if rb else (
            "# Before the move: install the ENA and NVMe drivers and mount file systems by UUID or label (Nitro); "
            "see AWS \"Compatibility for changing the instance type\"\n"
            + _resize(iid, region, old, shlex.quote(value_arg), ena=i.get("_ena") is False))
        est("Upgrade generation", "EC2 Instance", iid, i.get("Name"), i.get("Account"), region,
            f"{old} ({os_[1]}), ${p_old}/hr", f"{new}, ${p_new}/hr", monthly, why, fix,
            basis=f"Estimate ({T['source']}, {T['as_of']}; on-demand)", effort="Medium")


def _resize(iid, region, old, type_arg: str, ena: bool = False) -> str:
    """Stop, wait, change, start on one line: a failed step stops the rest."""
    who, where = _q(iid), _q(region)
    steps = [f"aws ec2 stop-instances --instance-ids {who} --region {where}",
             f"aws ec2 wait instance-stopped --instance-ids {who} --region {where}"]
    if ena:
        steps.append(f"aws ec2 modify-instance-attribute --instance-id {who} --ena-support --region {where}")
    steps += [f"aws ec2 modify-instance-attribute --instance-id {who} --instance-type {type_arg} --region {where}",
              f"aws ec2 start-instances --instance-ids {who} --region {where}"]
    was = f" ({q_text(old)})" if old else ""
    return (" && ".join(steps) + "\n"
            "# if it was already stopped, leave off the final start-instances\n"
            f"# if the type change fails it stays stopped: start it again on the old type{was} with "
            f"aws ec2 start-instances --instance-ids {who} --region {where}")


def _type_key(t) -> str:
    """One name per resource type: Hub says Ec2Instance, the others "EC2 Instance"."""
    k = re.sub(r"[^a-z0-9]", "", str(t).lower())
    return {"ec2autoscalinggroup": "autoscalinggroup"}.get(k, k)


def savings_rows(res: ScanResult) -> list[dict]:
    """Every cost recommendation, one per resource, biggest saving first."""
    rows, seen = [], set()

    def key_of(r, n, commitment=False):
        rid = str(r.get("ResourceId") or "") or f"rec:{r.get('RecommendationId') or n}"
        return (str(r.get("Account") or res.account), str(r.get("Region") or ""),
                _type_key(r.get("ResourceType", "")), rid, commitment)

    owners = {_inst_key(res, z, z.get("InstanceId")): z.get("_replaced_by", "")
              for z in res.rows.get("zombie_instances", [])}
    owners.update({_inst_key(res, i, i.get("InstanceId")): replaced_by(i)
                   for i in res.rows.get("ec2_instances", [])})
    for n, r in enumerate(res.rows.get("cost_optimization_hub", [])):
        action = ACTION.get(r.get("Action"), r.get("Action", ""))
        key = key_of(r, n, action in COMMITMENT)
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
    for n, r in enumerate(res.rows.get("compute_optimizer", [])):
        key = key_of(r, f"co{n}")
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
                     "Effort": "Medium" if not idle else "Low",
                     "Fix": _co_fix(r, r.get("_replaced_by")
                                   or owners.get(_inst_key(res, r, r.get("ResourceId")), ""))})
    credited: dict = {}
    for r in rows:
        if _type_key(r["ResourceType"]) == "ebsvolume":
            k = (str(r["Account"]), str(r["Region"]), str(r["ResourceId"]))
            credited[k] = credited.get(k, 0.0) + r["MonthlySavings"]
    for n, r in enumerate(_estimates(res, credited)):
        key = key_of(r, f"own{n}")
        if key in seen:
            continue
        seen.add(key)
        rows.append(r)
    for r in rows:
        r["DeleteCandidate"] = r["Action"] in DELETE_LIKE or r["Action"].startswith("Delete")
    rows.sort(key=lambda r: (r["Action"] in COMMITMENT, -r["MonthlySavings"], r["ResourceType"], str(r["ResourceId"])))
    return rows


def _co_fix(r: dict, owner: str = "") -> str:
    return flag_commands(_co_fix_marked(r, owner))


def _co_fix_marked(r: dict, owner: str = "") -> str:
    rid, region, rec = r.get("ResourceId", ""), r.get("Region", ""), str(r.get("Recommended", ""))
    if r.get("ResourceType") == "EC2 Instance" and rec and "idle" not in rec:
        if owner:
            return _replaced_note(rid, owner)
        return "# needs a stop/start (downtime):\n" + _resize(rid, region, r.get("Current", ""), _q('Value=' + rec))
    if r.get("ResourceType") == "Lambda function" and rec.endswith(" MB"):
        return (f"aws lambda update-function-configuration --function-name {_q(rid)} --memory-size "
                f"{_q(rec.split()[0])} --region {_q(region)}")
    return ""


def by_service_rows(res: ScanResult) -> list[dict]:
    rows = []

    def group(r):      # a share only means something within one month and currency
        return r.get("LastMonthPeriod", ""), r.get("Currency", "USD")
    totals: dict = {}
    for r in res.rows.get("cost_by_service", []):
        totals[group(r)] = totals.get(group(r), 0) + _n(r["LastMonth"])
    several = len(_accounts(res)) > 1
    for r in res.rows.get("cost_by_service", []):
        lm, m = _n(r["LastMonth"]), _n(r["MonthToDate"])
        row = {"Service": r["Service"], "LastMonth": round(lm, 2), "ShareOfLastMonth": f"{100 * lm / (totals[group(r)] or 1):.1f}%",
               "MonthToDate": round(m, 2), "Currency": r.get("Currency", "USD")}
        if several:
            row["Account"] = str(r.get("Account") or res.account)
        rows.append(row)
    if several:
        rows.sort(key=lambda r: (-max(r["LastMonth"], r["MonthToDate"]), r["Account"], str(r["Service"])))
    return rows
