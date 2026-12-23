"""Patch Manager sheets: Patch Dashboard, Missing Patches, Patch Coverage, End of Support, SSM Not Managed and Fix First."""
from __future__ import annotations

from .coverage import none_text
from .runner import ScanResult
from .sections import LIFECYCLE_SOURCES
from .xlsxutil import DATA_HEADER_ROW, _cell, _colour_column, banner, internal_link


_STATUS_FILL = {"Non-compliant": "F8CBAD", "Reboot pending": "FFE699", "Compliant": "C6EFCE",
                "Never scanned": "FCE4D6", "Not managed (no SSM agent)": "FCE4D6",
                "Unknown (patch data unreadable)": "EDEDED"}


def _colour_status(ws, PatternFill) -> None:
    hdr = [c.value for c in ws[DATA_HEADER_ROW]]
    if "PatchStatus" not in hdr:
        return
    col = hdr.index("PatchStatus") + 1
    for r in range(DATA_HEADER_ROW + 1, ws.max_row + 1):
        colour = _STATUS_FILL.get(ws.cell(row=r, column=col).value)
        if colour:
            ws.cell(row=r, column=col).fill = PatternFill("solid", fgColor=colour)


def write_patch_dashboard(sh, res: ScanResult, Font, head_font, head_fill, link_font, sheet_for) -> None:
    from openpyxl.styles import Alignment, PatternFill
    from .patching import PATCH_SLA_DAYS, SCAN_STALE_DAYS, dashboard
    d = dashboard(res)
    left = Alignment(horizontal="left")
    banner(sh, res)
    sh.append(("Patch Dashboard",))
    sh.cell(row=sh.max_row, column=1).font = Font(bold=True, size=14)
    sh.append((f"From AWS Systems Manager Patch Manager. Scope: running EC2 instances and SSM-managed servers "
               f"({d['in_scope']}). A scan older than {SCAN_STALE_DAYS} days counts as out of date.",))
    sh.cell(row=sh.max_row, column=1).font = Font(italic=True, color="666666")
    sh.append(())
    first_data = sh.max_row + 1

    def header(*cols):
        sh.append(cols)
        for c in range(1, len(cols) + 1):
            cell = sh.cell(row=sh.max_row, column=c)
            cell.font, cell.fill = head_font, head_fill

    header("Fleet status", "Instances", "Share")
    for status, n in d["status"]:
        sh.append((status, n, f"{round(100 * n / d['in_scope'])}%" if d["in_scope"] else ""))
        colour = _STATUS_FILL.get(status)
        if colour and n:
            sh.cell(row=sh.max_row, column=1).fill = PatternFill("solid", fgColor=colour)
        sh.cell(row=sh.max_row, column=2).alignment = left
    if "patch_compliance" in sheet_for:
        sh.append(("", "Per-instance list ->"))
        internal_link(sh.cell(row=sh.max_row, column=2), sheet_for["patch_compliance"])
        sh.cell(row=sh.max_row, column=2).font = link_font
    sh.append(())

    header("Key figures", "Value")
    from .coverage import extent
    from .statusrules import figure_text
    from .summarysheets import figure_flags, unconfirmed_counts
    flags = figure_flags(res)
    upper = unconfirmed_counts(res)     # no Patch Details: "non-compliant" is all that can be said

    def marked(label, value):
        """The value, or how much of it was read."""
        key = ("kev_instances" if "known-exploited" in label else "overdue_instances" if "missing over" in label
               else "compliance_pct" if label.startswith("Compliance") else "critical")
        how = flags.get(f"cov_{key}")
        if label == "Patching schedules found":
            got = extent(res, ("patch_schedules",))
            how = None if got == "all" else int(got == "some")
        return value if how is None else figure_text({f"cov_{key}": how}, key, value)
    if "cov_compliance_pct" in flags:
        sh.append(("Not all patch data was read: the fleet status counts above are not the whole fleet.",))
        sh.cell(row=sh.max_row, column=1).font = Font(italic=True, color="C00000")
    if upper:
        sh.append(("Patch Details weren't read for every instance: \"non-compliant\" counts also take in patches "
                   "waiting for a reboot or rejected.",))
        sh.cell(row=sh.max_row, column=1).font = Font(italic=True, color="C00000")
    critical, security = (f"{word} patches {'non-compliant' if f'{word}Missing' in upper else 'missing'}"
                          for word in ("Critical", "Security"))
    pct = "n/a (nothing scanned)" if d["compliance_pct"] is None else f"{d['compliance_pct']}% of {d['scanned']} scanned"
    for label, value in (("Compliance rate (AWS definition: reboot-pending and rejected count as non-compliant)", pct),
                         (critical, d["critical"]),
                         (security, d["security"]), ("All missing patches", d["missing"]),
                         ("Failed patch installs", d["failed"]), ("Instances needing a reboot", d["reboot"]),
                         ("Instances with a rejected patch installed", d["rejected"]),
                         (f"Scans older than {SCAN_STALE_DAYS} days", d["stale"]),
                         ("SSM agent offline", d["agent_offline"]),
                         ("Missing patches that fix known-exploited CVEs (CISA KEV)", d["kev_patches"]),
                         ("Instances missing known-exploited fixes", d["kev_instances"]),
                         (f"Instances with a critical/security patch missing over {PATCH_SLA_DAYS} days",
                          d["overdue_instances"]),
                         ("Patching schedules found", len(d["schedules"]))):
        sh.append((label, marked(label, value)))
        sh.cell(row=sh.max_row, column=2).alignment = left
    sh.append(())

    def breakdown(title, rows):
        if not rows:
            return
        cols = ("Instances", "Compliant", "Non-compliant", "Never scanned", "Not managed", "Critical missing",
                "Compliance %")
        header(title, *(("Critical non-compliant" if c == "Critical missing" and "CriticalMissing" in upper else c)
                        for c in cols))
        for r in rows:
            sh.append([r["Group"]] + [r[c] for c in cols])
        sh.append(())

    from .history import time_to_patch
    ttp = time_to_patch(res)
    header(f"Time to patch (last {ttp['window_days']} days)", "Fixed", "Median days", "90th percentile days")
    if ttp["count"]:
        for label, s in (("All patches", ttp), *ttp["by_severity"].items()):
            if label == "All patches" or s["count"]:
                sh.append((label, s["count"], s["median"], s["p90"]))
        sh.append(("Counted from the first scan that saw each patch missing; needs a few runs of history.",))
        sh.cell(row=sh.max_row, column=1).font = Font(italic=True, color="666666")
    else:
        sh.append(("No patches fixed between scans yet (needs history from earlier runs).",))
        sh.cell(row=sh.max_row, column=1).font = Font(italic=True, color="666666")
    sh.append(())

    breakdown("By operating system", d["by_os"])
    breakdown("By region", d["by_region"])
    if any(r["Group"] != "(unknown)" for r in d["by_group"]):
        breakdown("By patch group", d["by_group"])
    if d["top_missing"]:
        header("Most widespread missing patches", "Instances", "Severity", "KB / ID")
        for r in d["top_missing"]:
            sh.append((r["Title"], r["Instances"], r["Severity"], r["KBId"]))
        sh.append(("", "All missing patches ->"))
        internal_link(sh.cell(row=sh.max_row, column=2), "Missing Patches")
        sh.cell(row=sh.max_row, column=2).font = link_font
    elif not d["has_details"]:
        sh.append(("Missing-patch titles need the patch_details collector (included by default).",))
    for row in sh.iter_rows(min_row=first_data):
        for c in row[1:]:
            if isinstance(c.value, (int, float)):
                c.alignment = left
    sh.column_dimensions["A"].width = 60
    for letter in "BCDEFGH":
        sh.column_dimensions[letter].width = 16
    sh.sheet_view.showGridLines = False


def write_missing_patches(wb, res: ScanResult, pos: int, kit) -> None:
    """The Missing Patches sheet."""
    start_table, style_header, filter_all, autosize = (kit.start_table, kit.style_header, kit.filter_all,
                                                        kit.autosize)
    from .patching import missing_patch_rows
    mp = missing_patch_rows(res)
    sh = wb.create_sheet("Missing Patches", pos)
    pos += 1
    cols = ["Severity", "KnownExploited", "Ransomware", "Classification", "Title", "KBId", "Instances",
            "Missing", "Failed", "OldestDaysMissing", "CVEs", "InstanceNames"]
    start_table(sh, cols)
    for r in mp:
        sh.append([_cell(r[c]) for c in cols])
    if not mp:
        sh.append(("", "", none_text(res, ("patch_details",),
                                         "No missing or failed patches reported by Patch Manager")))
    style_header(sh, len(cols))
    if mp:
        filter_all(sh)
    autosize(sh, mp, cols)


def write_patch_coverage(wb, res: ScanResult, kit) -> None:
    """The Patch Coverage sheet: what patches each instance, when, and the gaps."""
    from openpyxl.styles import PatternFill
    start_table, style_header, filter_all, autosize = (kit.start_table, kit.style_header, kit.filter_all,
                                                        kit.autosize)
    from .schedule import coverage_rows
    cov = coverage_rows(res)
    sh = wb.create_sheet("Patch Coverage")
    cols = ["Coverage", "Gap", "InstanceId", "Name", "Account", "Region", "State", "PatchStatus",
            "MissingCount", "NextInstall", "NextScan", "Reboots", "Schedules"]
    start_table(sh, cols)
    for r in cov:
        sh.append([_cell(r[c]) for c in cols])
    if not cov:
        sh.append(("", "", none_text(res, ("ec2_instances",), "No EC2 instances in this scan")))
    style_header(sh, len(cols))
    if cov:
        filter_all(sh)
    autosize(sh, cov, cols)
    _colour_column(sh, "Coverage", PatternFill, {"Not scheduled": "F8CBAD", "Scan only": "FFE699",
                                                 "Schedule disabled": "F8CBAD", "Installs": "C6EFCE",
                                                 "Unknown (schedule data unreadable)": "EDEDED"})


def write_end_of_support(wb, res: ScanResult, kit) -> None:
    """The End of Support register."""
    from openpyxl.styles import PatternFill
    start_table, style_header, filter_all, autosize = (kit.start_table, kit.style_header, kit.filter_all,
                                                        kit.autosize)
    from .lifecycle import support_rows
    sup = support_rows(res)
    sh = wb.create_sheet("End of Support")
    cols = ["Status", "ResourceType", "Resource", "Name", "Account", "Region", "Version",
            "StandardSupportEnds", "ExtendedSupportEnds", "DaysLeft", "Note", "Source"]
    start_table(sh, cols)
    for r in sup:
        sh.append([_cell(r[c]) for c in cols])
    if not sup:
        sh.append(("", "", none_text(res, LIFECYCLE_SOURCES,
                                         "Nothing in this scan has a published end of support date")))
    style_header(sh, len(cols))
    if sup:
        filter_all(sh)
    autosize(sh, sup, cols)
    from .lifecycle import DEPRECATED, EXTENDED, PAST, SOON, SUPPORTED
    _colour_column(sh, "Status", PatternFill, {PAST: "F8CBAD", EXTENDED: "F8CBAD", DEPRECATED: "FFE699",
                                               SOON: "FFE699", SUPPORTED: "C6EFCE"})


def write_ssm_not_managed(wb, res: ScanResult, kit) -> None:
    """EC2 instances SSM doesn't manage, with the likely cause and the fix."""
    start_table, style_header, filter_all, autosize = (kit.start_table, kit.style_header, kit.filter_all,
                                                        kit.autosize)
    from .ssm import unmanaged_rows
    um = unmanaged_rows(res)
    sh = wb.create_sheet("SSM Not Managed")
    cols = ["Status", "InstanceId", "Name", "Account", "Region", "State", "OS", "InstanceType",
            "IamInstanceProfile", "LikelyCause", "Fix", "VpcId", "SubnetId", "PrivateIp", "LaunchTime"]
    start_table(sh, cols)
    for r in um:
        sh.append([_cell(r[c]) for c in cols])
    if not um:
        sh.append(("", "", none_text(res, ("ec2_instances", "ssm_managed_nodes"),
                                         "Every EC2 instance in this scan is managed by Systems Manager")))
    style_header(sh, len(cols))
    if um:
        filter_all(sh)
    autosize(sh, um, cols)


def write_fix_first(wb, res: ScanResult, kit) -> None:
    """The Fix First sheet (also leaves the ranking in res.extras["fix_first"] for the Briefing)."""
    Font = kit.Font
    start_table, style_header, filter_all, autosize = (kit.start_table, kit.style_header, kit.filter_all,
                                                        kit.autosize)
    from .fixfirst import POINTS, fix_first_rows
    ff = res.extras["fix_first"] = fix_first_rows(res)
    sh = wb.create_sheet("Fix First")
    cols = ["Rank", "Score", "InstanceId", "ResourceType", "Name", "Account", "Region", "OS", "PatchStatus",
            "KnownExploitedCVEs", "CriticalSecurityMissing", "OldestMissingDays", "Exposure", "Why"]
    start_table(sh, cols)
    from .fixfirst import is_minimum, unranked_note
    for r in ff:
        sh.append([_cell(r[c]) for c in cols])
        if is_minimum(r):
            sh.cell(row=sh.max_row, column=2).number_format = '0"+"'     # still sorts as a number
    if not ff:
        sh.append(("", "", "Nothing to rank" if unranked_note(res) else none_text(
            res, ("patch_compliance", "patch_details", *LIFECYCLE_SOURCES),
            "Nothing to patch on running instances, and nothing past end of support")))
    if unranked_note(res):
        sh.append(("", "", unranked_note(res)))
        sh.cell(row=sh.max_row, column=3).font = Font(bold=True, color="C00000")
    style_header(sh, len(cols))
    if ff:
        filter_all(sh)
    autosize(sh, ff, cols)
    sh.append(())
    sh.append(("", "", "Score: " + ", ".join(f"{k.replace('_', ' ')} +{v}" for k, v in POINTS.items())
               + ". Every point is listed in Why."))
    sh.cell(row=sh.max_row, column=3).font = Font(italic=True, color="666666")
