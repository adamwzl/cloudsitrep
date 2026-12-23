"""CSV and JSON output, and the report's view of the scan (split_inventory)."""
from __future__ import annotations

import csv
import json
from datetime import date, datetime
from pathlib import Path

from .patching import instance_key
from .runner import ScanResult
from .sections import _KEY_ORDER, _has_lifecycle
from .summarysheets import os_summary, software_summary
from .xlsxutil import _columns, _csv_safe, safe_filename


def write_csv(res: ScanResult, directory: Path, ops=None) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    if res.marking:
        # CSV has no header/footer: the marking travels as a file that sorts first in the folder
        from .marking import handling_note
        (directory / f"_{safe_filename(res.marking)} - READ FIRST.txt").write_text(
            f"{res.marking}\n\n{res.designation + chr(10) + chr(10) if res.designation else ''}"
            f"Every file in this folder is {res.marking}. {handling_note(res.marking)}\n", encoding="utf-8")
    if ops is not None:
        from .opschecks import FINDING_COLUMNS, finding_rows
        with open(directory / "Operations Checks.csv", "w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=list(FINDING_COLUMNS))
            w.writeheader()
            w.writerows({k: _csv_safe(v) for k, v in r.items()} for r in finding_rows(ops[0]))
    extra = []
    if "patch_compliance" in res.rows:
        from .patching import missing_patch_rows, status_rows
        extra = [("Missing Patches", missing_patch_rows(res))]
    if "ssm_managed_nodes" in res.rows:
        from .ssm import managed_rows, unmanaged_rows
        extra.append(("SSM Not Managed", unmanaged_rows(res)))
    if "patch_schedules" in res.rows and "ec2_instances" in res.rows:
        from .schedule import coverage_rows
        extra.append(("Patch Coverage", coverage_rows(res)))
    if _has_lifecycle(res):
        from .lifecycle import support_rows
        extra.append(("End of Support", support_rows(res)))
    if "patch_compliance" in res.rows:
        from .fixfirst import fix_first_rows
        extra.insert(0, ("Fix First", fix_first_rows(res)))
    if any(k in res.rows for k in ("cost_by_service", "cost_optimization_hub", "compute_optimizer")):
        from .cost import savings_rows
        recs = savings_rows(res)
        extra += [("Savings Recommendations", recs), ("Delete Candidates", [r for r in recs if r["DeleteCandidate"]])]
    for col in res.collectors:
        rows = res.rows.get(col.key, [])
        if col.key == "patch_compliance":
            rows = status_rows(res)
        elif col.key == "ssm_managed_nodes":
            rows = managed_rows(res)
        if not rows:
            continue
        cols = _columns(rows)
        with open(directory / f"{safe_filename(col.title)}.csv", "w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=cols)
            w.writerow({c: _csv_safe(c) for c in cols})     # the header, neutralised like the values
            for r in rows:
                w.writerow({c: _csv_safe(r.get(c, "")) for c in cols})
    for title, rows in extra:
        if rows:
            with open(directory / f"{title}.csv", "w", newline="", encoding="utf-8") as fh:
                w = csv.DictWriter(fh, fieldnames=list(rows[0]))
                w.writeheader()
                w.writerows({k: _csv_safe(v) for k, v in r.items()} for r in rows)
    summary = os_summary(res)
    if summary:
        with open(directory / "OS Summary.csv", "w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=list(summary[0]))
            w.writeheader()
            w.writerows({k: _csv_safe(v) for k, v in r.items()} for r in summary)
    sw = software_summary(res)
    if sw:
        with open(directory / "Software Summary.csv", "w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=list(sw[0]))
            w.writeheader()
            w.writerows({k: _csv_safe(v) for k, v in r.items()} for r in sw)
    return directory


def write_json(res: ScanResult, path: Path, ops=None) -> Path:
    def default(o):
        if isinstance(o, (datetime, date)):
            return o.isoformat()
        if isinstance(o, set):
            return sorted(o)
        return str(o)

    doc = {
        "marking": res.marking,
        "account": res.account, "partition": res.partition, "caller": res.arn, "regions": res.regions,
        "started": res.started, "finished": res.finished,
        "resources": {k: [{c: v for c, v in r.items() if not c.startswith("_")} for r in rows]
                      for k, rows in res.rows.items()},
        "os_summary": os_summary(res),
    }
    from .cost_mode import by_account, note_lines
    if by_account(res):
        doc["no_cost"] = {"accounts": by_account(res), "note": note_lines(res)}
    if "patch_compliance" in res.rows:
        from .patching import dashboard, missing_patch_rows, status_rows
        d = dashboard(res)
        doc["patching"] = {"status": status_rows(res), "missing_patches": missing_patch_rows(res),
                           "summary": {k: v for k, v in d.items() if k not in ("top_missing", "schedules")}}
        doc["resources"]["patch_compliance"] = doc["patching"]["status"]
    if "ssm_managed_nodes" in res.rows:
        from .ssm import coverage, managed_rows, unmanaged_rows
        doc["ssm"] = {"managed": managed_rows(res), "not_managed": unmanaged_rows(res), "summary": coverage(res)}
        doc["resources"]["ssm_managed_nodes"] = doc["ssm"]["managed"]
    if "patch_compliance" in res.rows:
        from .fixfirst import fix_first_rows
        doc["fix_first"] = fix_first_rows(res)
    if any(k in res.rows for k in ("cost_by_service", "cost_optimization_hub", "compute_optimizer")):
        from .cost import by_service_rows, cost_summary, savings_rows
        doc["cost"] = {"summary": cost_summary(res), "by_service": by_service_rows(res),
                       "recommendations": savings_rows(res)}
    if "patch_schedules" in res.rows and "ec2_instances" in res.rows:
        from .schedule import coverage_rows, coverage_summary
        cov = coverage_rows(res)
        doc["patch_coverage"] = {"instances": cov, "summary": coverage_summary(cov)}
    if ops is not None:
        from .opschecks import check_rows, finding_rows
        doc["operations_checks"] = {"findings": finding_rows(ops[0]), "checks": check_rows(ops[1])}
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(doc, default=default, indent=2), encoding="utf-8")
    return path


def split_inventory(res: ScanResult) -> ScanResult:
    """The report's view of the scan: sheets in reading order and rows grouped per instance."""
    from dataclasses import replace
    # Sheets grouped by section (patching, compute, network, ...), in reading order within each
    cols = sorted(res.collectors, key=lambda c: _KEY_ORDER.index(c.key) if c.key in _KEY_ORDER else 999)
    rows = dict(res.rows)
    if "software_inventory" in rows:
        rows["software_inventory"] = sorted(
            rows["software_inventory"],
            key=lambda r: ((r.get("InstanceName") or "~").lower(), r.get("InstanceId", ""),
                           str(r.get("Account", "")), str(r.get("Region", "")),
                           str(r.get("Software", "")).lower(), str(r.get("Version", ""))))
    if "patch_details" in rows:
        # one contiguous block per instance (stable sort keeps Missing/Failed first within it)
        rows["patch_details"] = sorted(rows["patch_details"],
                                       key=lambda r: ((r.get("InstanceName") or "~").lower(), r.get("InstanceId", ""),
                                                      str(r.get("Account", "")), str(r.get("Region", ""))))
    if "software_inventory" in rows and "ec2_instances" in rows:
        per: dict[tuple, int] = {}
        for r in rows["software_inventory"]:
            key = instance_key(res, r)
            per[key] = per.get(key, 0) + 1
        rows["ec2_instances"] = [
            {**r, "InstalledSoftware": f"{per[instance_key(res, r)]} packages" if per.get(instance_key(res, r))
             else ("Not collected (SSM Inventory)" if r.get("State") == "running" else "")}
            for r in rows["ec2_instances"]]
    return replace(res, collectors=cols, rows=rows)
