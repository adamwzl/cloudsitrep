"""The Briefing sheet: one printed page for managers and auditors.

Top to bottom: scope, verdict, fix first, themed figure panels (each figure with its status and a plain
sentence on what it means), top actions, what changed since the last run, and a pointer to the Summary,
which explains the report and the status rules. The numbers come from sitrep_summary(); the statuses from
statusrules.py.
"""
from __future__ import annotations

import math
from datetime import timezone

from .cost_mode import keys_left_out, note_lines
from . import version_label
from .costsheets import money
from .runner import ScanResult
from .statusrules import STATUS_STYLE, VERDICT_COLOUR, figure_status, figure_text, overall_status
from .xlsxutil import DATA_HEADER_ROW, banner, internal_link

# Briefing cost key -> the cost_summary figure behind it
COST_FIGURE = {"cost_last_month": "last_month", "cost_forecast_next": "forecast_next_month",
               "cost_savings": "savings", "cost_next_if_done": "next_if_done"}

# summary key -> the label the Briefing (and the link table in navigation.py) uses
BRIEFING_ROWS = (
    ("status", "Scan status"), ("accounts", "Accounts"), ("in_scope", "Instances in patch scope"),
    ("compliance_pct", "Patch compliance (% of scanned)"), ("critical", "Critical patches missing"),
    ("kev_instances", "Instances missing known-exploited fixes (CISA KEV)"),
    ("overdue_instances", "Instances with overdue patches"),
    ("unscheduled_gap", "Instances missing patches that no schedule installs"),
    ("not_managed", "Instances not managed by SSM"),
    ("ttp_median", "Median days to patch (last 90 days)"),
    ("eos_past", "Resources past end of support"), ("eos_soon", "Resources whose support ends within 180 days"),
    ("disks_critical", "EC2 disks 90% or more full"), ("disks_warning", "EC2 disks 80% to 90% full"),
    ("cost_last_month", "AWS cost last month"), ("cost_forecast_next", "AWS forecast for next month"),
    ("cost_gov_estimate", "Estimated monthly run rate, EC2 + EBS"),
    ("cost_savings", "Savings found (per month)"), ("zombies", "Zombie instances"), ("cost_next_if_done", "Next month if every recommendation is done"),
    ("high", "High findings"), ("medium", "Medium findings"), ("low", "Low findings"))
LABELS = dict(BRIEFING_ROWS)

# (panel heading, summary keys, sheets the heading links to - the first one that exists)
PANELS = (
    ("Patching", ("in_scope", "compliance_pct", "critical", "kev_instances", "overdue_instances", "unscheduled_gap",
                  "not_managed", "ttp_median"), ("Patch Dashboard", "Patch Compliance", "SSM Not Managed")),
    ("End of support", ("eos_past", "eos_soon"), ("End of Support",)),
    ("Disk space", ("disks_critical", "disks_warning"), ("Disk Space", "EC2 Instances")),
    ("Security and findings", ("high", "medium", "low"), ("Operations Checks",)),
    ("Cost", ("cost_last_month", "cost_forecast_next", "cost_gov_estimate", "cost_savings", "zombies", "cost_next_if_done"),
     ("Cost Dashboard", "Savings Recommendations")),
    ("Scan", ("status", "accounts"), ("Summary",)),
)

COST_KEYS = ("cost_last_month", "cost_forecast_next", "cost_gov_estimate", "cost_savings", "cost_next_if_done")
COLUMNS = (38, 13, 13, 11, 9, 60)       # A..F widths


def partition_words(partition: str) -> str:
    return {"aws": "AWS commercial", "aws-us-gov": "AWS GovCloud (US)"}.get(partition, partition)


def account_text(res: ScanResult, account_name: str = "") -> str:
    accounts = list(res.accounts or [res.account])
    if len(accounts) == 1:
        return account_name.strip() and f"{account_name.strip()} ({accounts[0]})" or accounts[0]
    shown = ", ".join(accounts[:3]) + (f" and {len(accounts) - 3} more" if len(accounts) > 3 else "")
    return f"{len(accounts)} accounts ({shown})"


def regions_text(res: ScanResult) -> str:
    n = len(res.regions)
    return ", ".join(res.regions) if n <= 4 else f"{n} regions"


def _unread_regions(res: ScanResult, key: str) -> list[str]:
    return sorted({e.get("Region", "") for e in res.errors
                   if e.get("Collector") == key and e.get("Severity") != "info" and e.get("Region")})


def compliance_na_clause(res: ScanResult, now: dict) -> tuple[str, bool]:
    """Why patch compliance can't be stated: (clause, True if it is because data couldn't be read), or ('', False)."""
    unread = now.get("cov_compliance_pct") == 0
    if now.get("compliance_pct") is not None or not (now.get("in_scope") or unread):
        return "", False
    regions = _unread_regions(res, "patch_compliance") or _unread_regions(res, "ec2_instances")
    if regions:
        where = ", ".join(regions) if len(regions) <= 3 else f"{len(regions)} regions"
        return f"patch data couldn't be read in {where}", True
    if unread:
        return "the patch or instance data wasn't read", False
    return "no instance has a patch scan result yet (not managed by Systems Manager, or never scanned)", False


def cost_na_reason(res: ScanResult) -> str:
    """Why cost figures are n/a, in a few words."""
    if res.partition == "aws" and keys_left_out(res, "cost_by_service"):
        return "Cost Explorer was left out of the no-cost scan"
    if res.partition != "aws":
        return "GovCloud has no Cost Explorer: spend is billed in the paired commercial account"
    if any(e.get("Code") == "NoFipsEndpoint" and str(e.get("Collector", "")).startswith("cost_") for e in res.errors):
        return "Cost Explorer has no FIPS endpoint, so FIPS mode skips it"
    codes = [str(e.get("Code", "")) for e in res.errors
             if str(e.get("Collector", "")).startswith(("cost_", "compute_optimizer")) and e.get("Severity") != "info"]
    if any("AccessDenied" in c or "Unauthorized" in c for c in codes):
        return "this role has no billing access (it needs ce:GetCostAndUsage)"
    # only the Cost Explorer collectors: other cost_ notes (e.g. OutsideSelectedRegions) say nothing about it
    if any("OptIn" in c for c in codes) or any(e.get("Severity") == "info"
                                               and e.get("Collector") in ("cost_by_service", "cost_forecast")
                                               for e in res.errors):
        return "Cost Explorer is not enabled for this account"
    return "no cost data was returned in this run"


def _disk_coverage(now: dict) -> str:
    """How many running instances the disk figures cover (instances without the CloudWatch agent are not checked)."""
    m, u = now.get("disk_instances_measured", 0), now.get("disk_instances_unread", 0)
    return (f"{m} running instance(s) measured" + (f"; {u} have no disk data (no CloudWatch agent sending disk "
                                                    "metrics), so they are not checked." if u else "."))


def _meaning(key: str, now: dict, res: ScanResult) -> str:
    from .lifecycle import SOON_DAYS
    from .patching import PATCH_SLA_DAYS
    from .collectors.zombie import RED_DAYS, ZOMBIE_DAYS, ZOMBIE_LOW_DAYS
    from .tickets import due_days
    days = due_days()
    fixed = {
        "status": "Complete means every check read its data; Partial or Failed means some data is missing, not zero.",
        "accounts": "Accounts covered by this report.",
        "in_scope": "Running instances (and servers managed outside EC2) that patching is measured on.",
        "compliance_pct": "Share of scanned instances with every approved patch installed.",
        "critical": "Critical-severity patches missing, added up over all in-scope instances.",
        "kev_instances": "Instances missing a patch for a CVE CISA lists as actively exploited: fix these first.",
        "overdue_instances": f"Instances with a patch missing or failed for more than {PATCH_SLA_DAYS} days.",
        "unscheduled_gap": "Instances missing patches while no maintenance window or association will install them.",
        "not_managed": "Running instances Systems Manager can't see, so Patch Manager can't patch or report on them.",
        "ttp_median": "How long missing patches stayed missing before a scan saw them fixed; counted from the first "
                      "scan that saw each one missing.",
        "eos_past": "Operating systems, runtimes, engines and platforms past vendor support: no more fixes.",
        "eos_soon": f"Support ends within {SOON_DAYS} days: plan the upgrade now.",
        "high": f"Findings to fix first; due in {days['High']} days by default.",
        "medium": f"Findings to plan; due in {days['Medium']} days by default.",
        "low": "Housekeeping items; they don't change the status.",
        "cost_last_month": "AWS cost for the last full month (Cost Explorer; may not match the invoice).",
        "cost_forecast_next": "AWS's own forecast of next month's cost.",
        "cost_gov_estimate": "Rough monthly cost of EC2 and EBS at list price. An estimate, not the bill.",
        "cost_savings": "Monthly saving if the Savings Recommendations are carried out (without commitments).",
        "zombies": (f"{now['zombies_red']} red (idle every day for {RED_DAYS} days: stop them), "
                    f"{now['zombies'] - now['zombies_red']} yellow (low use on {ZOMBIE_LOW_DAYS}+ of the last "
                    f"{ZOMBIE_DAYS} days, AWS Trusted Advisor's rule: downsize or schedule them)."
                    if now.get("zombies") and now.get("zombies_red") is not None else
                    f"Red: idle every day for {RED_DAYS} days. Yellow: low use on {ZOMBIE_LOW_DAYS}+ of the last "
                    f"{ZOMBIE_DAYS} days (AWS Trusted Advisor's rule).") + (
                       f" About ${now['zombie_cost']:,.0f} a month at list price"
                       + (f" (${now['zombie_red_cost']:,.0f} of it red)." if now.get("zombie_red_cost") else ".")
                       if now.get("zombie_cost") else ""),
        "cost_next_if_done": "Next month's cost if every recommendation is carried out.",
        "disks_critical": (f"On {now.get('disk_instances_critical', 0)} instance(s). A server stops working when its "
                           "disk fills: free space or grow the volume now. ") + _disk_coverage(now),
        "disks_warning": f"On {now.get('disk_instances_warning', 0)} instance(s). Plan to free space or grow the volume.",
    }
    text = fixed.get(key, "")
    if key == "critical" and now.get("upper_critical"):
        text = ("Critical patches missing, at most: where Patch Details weren't read this is AWS's non-compliant "
                "count, which also takes in patches waiting for a reboot or rejected.")
    why = ""
    if key in COST_FIGURE and now.get(key) is None:
        from .cost import cost_summary
        why = cost_summary(res).get("mixed", {}).get(COST_FIGURE[key], "")
    how = now.get(f"cov_{key}")
    if how == 0:
        if key.startswith("disks_"):        # its counts would read as a measured zero
            text = "Disks that are filling up, from the CloudWatch agent's figures."
        clause = compliance_na_clause(res, now)[0] if key == "compliance_pct" else ""
        from .coverage import not_offered
        from .summarysheets import FIGURE_SOURCES
        if key in FIGURE_SOURCES and not_offered(res, FIGURE_SOURCES[key]):
            clause = "AWS does not offer this service in the Regions scanned"
        return text.split(" On ")[0] + f" Not checked: {clause or 'its data was not read'}."
    if how and now.get(key) is not None:
        text += " Not all of its data was read, so this is not the whole picture."
    if key == "compliance_pct":
        clause, _ = compliance_na_clause(res, now)
        if now.get(key) is None:
            text += f" n/a: {clause}." if clause else " n/a: no instances are in patch scope."
    elif key == "ttp_median" and now.get(key) is None:
        text += " n/a: no patch was seen fixed between scans yet (needs history from earlier runs)."
    elif key in COST_KEYS and now.get(key) is None:
        text = f"Not added up: {why}." if why else f"n/a: {cost_na_reason(res)}."
    return text


def verdict_sentences(res: ScanResult, now: dict, findings) -> list[str]:
    """Two to four short, plain sentences: the most important facts, patching first."""
    from .lifecycle import SOON_DAYS
    from .patching import PATCH_SLA_DAYS
    cand: list[tuple[int, str, bool]] = []          # (priority, sentence, must keep)
    clause, unread = compliance_na_clause(res, now)

    def n(key):
        return figure_text(now, key, now[key])
    if now.get("compliance_pct") is not None:
        partial = " (not all patch data was read)" if "cov_compliance_pct" in now else ""
        cand.append((1, f"Patch compliance is {now['compliance_pct']}% of the instances Patch Manager has scanned"
                        f"{partial}.", False))
    elif clause:
        cand.append((1, f"Patch compliance can't be stated: {clause}" + (" (see Scan Errors)." if unread else "."), True))
    bits = []
    if now.get("kev_instances"):
        bits.append(f"{n('kev_instances')} instance(s) miss a patch for an actively exploited CVE")
    if now.get("overdue_instances"):
        bits.append(f"{n('overdue_instances')} have a patch missing for over {PATCH_SLA_DAYS} days")
    if bits:
        cand.append((2, " and ".join(bits) + ".", True))
    bits = []
    if now.get("not_managed"):
        bits.append(f"{n('not_managed')} running instance(s) aren't managed by Systems Manager, so Patch Manager "
                    "can't see them")
    if now.get("unscheduled_gap"):
        bits.append(f"{n('unscheduled_gap')} have missing patches that no schedule installs")
    if bits:
        cand.append((3, "; ".join(bits) + ".", False))
    if now.get("eos_past"):
        text = f"{n('eos_past')} resource(s) are past end of support"
        if now.get("eos_soon"):
            text += f" and {n('eos_soon')} more reach it within {SOON_DAYS} days"
        cand.append((4, text + ".", False))
    elif now.get("eos_soon"):
        cand.append((4, f"{n('eos_soon')} resource(s) reach end of support within {SOON_DAYS} days.", False))
    if now.get("disks_critical"):
        cand.append((4, f"{n('disks_critical')} EC2 disk(s) on {now.get('disk_instances_critical', 0)} instance(s) "
                        "are 90% or more full: free space or grow the volume before they fill.", True))
    high = now.get("high", 0)
    if high:
        counts: dict = {}
        for f in findings:
            if f.severity == "High":
                counts[f.check] = counts.get(f.check, 0) + 1
        top = [c for c, _ in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[:2]]
        cand.append((5, f"{n('high')} High finding(s), mainly: {'; '.join(top)}.", True))
    else:
        cand.append((5, "No High findings in what was checked." if "cov_high" in now else "No High findings.", False))
    if now.get("status") != "Complete":
        cand.append((6, f"The scan is {str(now.get('status')).lower()}: figures from the data that couldn't be read "
                        "are missing, not zero (see Scan Errors).", True))
    elif any(k.startswith("cov_") for k in now):
        cand.append((6, "Some data was not read: those figures show \"at least\" or \"not checked\".", True))
    keep = [c for c in cand if c[2]]
    for c in cand:
        if len(keep) >= 4:
            break
        if not c[2]:
            keep.append(c)
    return [text[:1].upper() + text[1:] for _, text, _ in sorted(keep)]      # "at least N ..." starts a sentence


def _lines(text: str, chars: int) -> int:
    return max(1, math.ceil(len(text) / chars))


def write_briefing(sh, res: ScanResult, ops, account_name, Font, head_font, head_fill, link_font) -> None:
    """One printable page: scope, verdict, fix first, figures by theme with status, top actions."""
    from openpyxl.styles import Alignment, PatternFill
    from openpyxl.utils import get_column_letter
    from .checkdocs import reference_for
    from .fixfirst import fix_first_rows, is_minimum, unranked_note
    from .kev import as_of as kev_as_of
    from .marking import handling_note
    from .opschecks import CATEGORY_ORDER
    from .permissions import missing_summary
    from .runner import no_route_regions, policy_blocked_regions
    from .summarysheets import fips_word, report_title, sitrep_summary
    findings, results = ops
    now = res.extras.get("summary") or sitrep_summary(res, ops)
    chg = res.extras.get("changes")
    prev = (chg or {}).get("summary_prev") or {}
    names = sh.parent.sheetnames
    wrap = Alignment(wrap_text=True, vertical="top")
    left = Alignment(horizontal="left", vertical="top")
    ncols = len(COLUMNS)

    def merged(text, font, chars=130, c1=1, c2=ncols, min_height=0):
        """One wrapped line of text across columns c1..c2, sized to fit when printed."""
        sh.append(tuple([""] * (c1 - 1) + [text]))
        r = sh.max_row
        cell = sh.cell(row=r, column=c1)
        cell.font, cell.alignment = font, wrap
        sh.merge_cells(start_row=r, start_column=c1, end_row=r, end_column=c2)
        n = _lines(text, chars)
        if n > 1 or min_height:
            sh.row_dimensions[r].height = max(min_height, 15 * n + 2)
        return cell

    def link(cell, *targets):
        target = next((t for t in targets if t in names), None)
        if target:
            internal_link(cell, target)
            cell.font = link_font
        return target

    def header(*cols):
        sh.append(cols)
        for c in range(1, len(cols) + 1):
            cell = sh.cell(row=sh.max_row, column=c)
            cell.font, cell.fill = head_font, head_fill
            cell.alignment = Alignment(vertical="center")

    banner(sh, res)
    sh.append((f"{report_title(res, account_name)} - Briefing",))
    sh.cell(row=sh.max_row, column=1).font = Font(bold=True, size=14)
    grey = Font(italic=True, color="666666")
    merged(f"Account: {account_text(res, account_name)}  |  Regions: {regions_text(res)}  |  "
           f"{partition_words(res.partition)}, FIPS endpoints {fips_word(res)}", grey)
    merged(f"Marking: {res.marking or 'none'}  |  Generated "
           f"{res.started.astimezone(timezone.utc).strftime('%d %b %Y %H:%M')} UTC  |  Scan status: {now['status']}  |  Version {version_label()}", grey)
    sh.append(())

    # Verdict
    verdict = overall_status(now)
    colour = VERDICT_COLOUR[verdict]
    sh.append((f"Verdict: {verdict}",))
    sh.cell(row=sh.max_row, column=1).font = Font(bold=True, size=16, color=colour)
    for sentence in verdict_sentences(res, now, findings):
        merged(sentence, Font(size=11), chars=125)
    for line in note_lines(res):
        merged(line, Font(bold=True, color="9C5700"), chars=115)
    miss = missing_summary(res)
    if miss:
        merged(miss, Font(bold=True, color="C00000"), chars=125)
    sh.append(())

    # Fix these first: the instances to patch first, and why (exploited CVEs x exposure x age)
    ff = res.extras.get("fix_first")
    if ff is None:
        ff = fix_first_rows(res)
    note = unranked_note(res)
    if not ff and note:
        merged("FIX FIRST: " + note, Font(bold=True, color="C00000"))
        sh.append(())
    if ff:
        header(f"Fix these {min(5, len(ff))} first", "Score", "Account", "Why", "", "")
        for r in ff[:5]:
            why = r["Why"]
            sh.append((f"{r['Rank']}. {r['Name'] or r['InstanceId']} ({r['InstanceId']})", r["Score"], r["Account"], why))
            row = sh.max_row
            if is_minimum(r):
                sh.cell(row=row, column=2).number_format = '0"+"'
            if "Fix First" in names:
                internal_link(sh.cell(row=row, column=1), "Fix First", r["Rank"] + DATA_HEADER_ROW)
                sh.cell(row=row, column=1).font = link_font
            for c in (1, 2, 3):
                sh.cell(row=row, column=c).alignment = wrap if c == 1 else left
            sh.cell(row=row, column=4).alignment = wrap
            sh.merge_cells(start_row=row, start_column=4, end_row=row, end_column=ncols)
            sh.row_dimensions[row].height = 15 * max(_lines(why, 78), _lines(sh.cell(row=row, column=1).value, 36)) + 2
        if note:
            merged("Also: " + note, Font(italic=True, color="C00000"))
        sh.append(("", f"All {len(ff)} ranked ->" if len(ff) > 5 else "Ranking ->"))
        link(sh.cell(row=sh.max_row, column=2), "Fix First")
        sh.append(())

    # Themed panels
    have_prev = bool(prev)
    currency = {}
    if any(k in now for k in COST_FIGURE):
        from .cost import cost_summary
        c = cost_summary(res)
        currency = dict.fromkeys(COST_FIGURE, c["currency"])
        currency["cost_savings"] = c.get("savings_currency", c["currency"])
    extra_scan = []
    blocked = len(policy_blocked_regions(res)) + len(no_route_regions(res))
    if blocked:
        extra_scan.append(("Regions not scanned", blocked, "",
                           "Denied by organization policy (SCP) or with no network route: nothing from them is in the report."))
    partly = sum(bool(c.not_checked) for c in results)
    if partly:
        extra_scan.append(("Checks partly checked", partly, "",
                           "Operations checks that ran on only some of their data (a permission or region was unreadable, or it was "
                           "left out of a no-cost scan)."))
    for title, keys, targets in PANELS:
        present = [k for k in keys if k in now]
        extra = extra_scan if title == "Scan" else []
        if not present and not extra:
            continue
        header(title, "Now", "Last run" if have_prev else "", "Change" if have_prev else "", "Status", "What it means")
        head = sh.cell(row=sh.max_row, column=1)
        if link(head, *targets):
            head.font = Font(name="Calibri", size=11, bold=True, color="FFFFFF", underline="single")
        for key in present:
            v, p = now.get(key), prev.get(key)
            money_row = key.startswith("cost_")
            cur = currency.get(key, "USD")
            fmt = (lambda x: f"{x}%") if key == "compliance_pct" else (lambda x: money(x, cur)) if money_row \
                else (lambda x: x)
            delta = ""
            upper = f"upper_{key}"
            # a change from or to a partial or upper-bound figure says nothing
            if (have_prev and upper not in now and upper not in prev and isinstance(v, (int, float)) and isinstance(p, (int, float)) and v != p
                    and f"cov_{key}" not in now and f"cov_{key}" not in prev):
                delta = f"{'+' if v - p > 0 else '-'}{money(abs(round(v - p, 2)), cur)}" if money_row else f"{v - p:+}"
            if key == "ttp_median":
                fmt = lambda x: f"{x:g} day{'' if x == 1 else 's'}"   # noqa: E731
            shown = figure_text(now, key, "n/a" if v is None else fmt(v))
            if v and upper in now:
                shown = f"{v} non-compliant" if f"cov_{key}" in now else f"up to {v}"
            if key == "ttp_median" and v is not None and now.get("ttp_count"):
                n = now["ttp_count"]
                shown += f" ({n} patch{'' if n == 1 else 'es'} fixed)"
            before = "" if not have_prev or (p is None and f"cov_{key}" not in prev) else \
                figure_text(prev, key, "n/a" if p is None else fmt(p))
            if p and upper in prev and f"cov_{key}" not in prev:
                before = f"up to {p}"
            status = figure_status(key, now)
            sh.append((LABELS[key], shown, before, delta, status, _meaning(key, now, res)))
            row = sh.max_row
            for c in range(1, ncols + 1):
                sh.cell(row=row, column=c).alignment = wrap if c in (1, 6) else left
            sh.cell(row=row, column=6).font = Font(size=10, color="444444")
            if status:
                colour, fill = STATUS_STYLE[status]
                cell = sh.cell(row=row, column=5)
                cell.font = Font(bold=True, color=colour)
                cell.fill = PatternFill("solid", fgColor=fill)
                cell.alignment = Alignment(horizontal="center", vertical="top")
        for label, value, _, text in extra:
            sh.append((label, value, "", "", "", text))
            for c in range(1, ncols + 1):
                sh.cell(row=sh.max_row, column=c).alignment = wrap if c in (1, 6) else left
            sh.cell(row=sh.max_row, column=6).font = Font(size=10, color="444444")
        if title == "Patching":
            trend = [t for t in res.extras.get("trend") or []
                     if t.get("compliance_pct") is not None and "cov_compliance_pct" not in t]
            if trend:
                line = " -> ".join(f"{t['taken'][5:10]} {t['compliance_pct']}%" for t in trend)
                latest = now.get("compliance_pct")
                latest = figure_text(now, "compliance_pct", "n/a" if latest is None else f"{latest}%")
                sh.append(("Patch compliance trend", f"{line} -> now {latest}"))
        sh.append(())

    # Top actions: High findings grouped by check (patching first), topped up with Medium
    header("Top actions", "Resources", "Severity", "Due", "Fix", "Suggested action")
    groups: dict = {}
    for f in findings:
        g = groups.setdefault((f.severity, f.category, f.check),
                              {"n": 0, "action": f.action, "due": [], "overdue": False, "fix": False})
        g["n"] += 1
        if getattr(f, "due", ""):
            g["due"].append(f.due)
        g["overdue"] = g["overdue"] or bool(getattr(f, "overdue", False))
        g["fix"] = g["fix"] or bool(getattr(f, "fix", ""))
    sev = {"High": 0, "Medium": 1, "Low": 2}
    ranked = sorted(groups.items(), key=lambda kv: (sev.get(kv[0][0], 9), CATEGORY_ORDER.index(kv[0][1])
                                                     if kv[0][1] in CATEGORY_ORDER else 9, -kv[1]["n"]))
    shown_actions = [kv for kv in ranked if kv[0][0] in ("High", "Medium")][:10]
    for (severity, _, check_name), g in shown_actions:
        fix = "command" if g["fix"] else "guide" if reference_for(check_name) else ""
        sh.append((check_name, g["n"], severity, min(g["due"]) if g["due"] else "", fix, g["action"]))
        row = sh.max_row
        for c in range(1, ncols + 1):
            sh.cell(row=row, column=c).alignment = wrap if c in (1, 6) else left
        if g["overdue"]:
            sh.cell(row=row, column=4).font = Font(bold=True, color="C00000")
    if not shown_actions:
        sh.append(("No High or Medium findings.",))
    sh.append(("", "All findings ->"))
    link(sh.cell(row=sh.max_row, column=2), "Operations Checks")
    if any(getattr(f, "fix", "") for f in findings):
        cell = sh.cell(row=sh.max_row, column=4)
        cell.value = "Fix commands ->"
        link(cell, "Fix Commands")
    sh.append(())

    # Changes since the last run
    sh.append(("Since the last run",))
    sh.cell(row=sh.max_row, column=1).font = Font(bold=True)
    if chg is None:
        sh.append(("History is off for this run (--no-history).",))
    elif chg["first_run"]:
        sh.append(("First report for these accounts: changes and patch aging start from the next run.",))
    else:
        new_high = sum(f.severity == "High" for f in chg["new"])
        sh.append((f"Previous run {chg['previous_taken'][:10]}: {len(chg['new'])} new findings ({new_high} High), "
                   f"{len(chg['resolved'])} resolved, {len(chg['status'])} instance(s) changed patch status"
                   + (f"; {len(chg['not_rechecked'])} not re-checked (data unreadable this run)"
                      if chg.get("not_rechecked") else "") + ".",))
        sh.append(("", "Details ->"))
        link(sh.cell(row=sh.max_row, column=2), "Changes")
    sh.append(())
    if res.rows.get("ec2_instances"):
        # for scanners that report only an IP address: one line, so the sheet is found from the front page
        from .history import ip_history_rows
        if ip_history_rows(res):
            sh.append(("Which instance had an IP address?", "IP lookup ->"))
            link(sh.cell(row=sh.max_row, column=2), "IP Address History")
            sh.append(())
    hand = handling_note(res.marking)
    merged(f"Known-exploited CVE data: CISA KEV {kev_as_of()}." + (f" {hand}" if hand else ""),
           Font(italic=True, color="666666", size=9))
    sh.append(("How to read this report and the status rules: Summary ->",))
    link(sh.cell(row=sh.max_row, column=1), "Summary")

    for i, w in enumerate(COLUMNS, 1):
        sh.column_dimensions[get_column_letter(i)].width = w
    sh.sheet_view.showGridLines = False
    sh.page_setup.orientation = "portrait"
    sh.page_setup.fitToWidth = 1
    sh.page_setup.fitToHeight = 1
    sh.sheet_properties.pageSetUpPr.fitToPage = True
    sh.page_margins.left = sh.page_margins.right = 0.4
    sh.page_margins.top = sh.page_margins.bottom = 0.5
