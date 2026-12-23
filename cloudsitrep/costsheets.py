"""Cost sheets: Cost Dashboard, Savings Recommendations and Delete Candidates."""
from __future__ import annotations

from .cost_mode import keys_left_out
from .coverage import none_text
from .runner import ScanResult
from .xlsxutil import DATA_HEADER_ROW, _cell, _num, banner, internal_link


def money(v, cur: str = "USD") -> str:
    if v is None:
        return "n/a"
    return (f"${v:,.2f}" if cur == "USD" else f"{v:,.2f} {cur}")


def write_cost_dashboard(sh, res: ScanResult, Font, head_font, head_fill, link_font) -> None:
    from collections import defaultdict
    from openpyxl.styles import Alignment
    from .cost import COMMITMENT, UNBLENDED_NOTE, by_service_rows, cost_summary, prices, rec_currency, savings_rows
    c = cost_summary(res)
    cur = c["currency"]
    left = Alignment(horizontal="left", vertical="top")
    wrap = Alignment(wrap_text=True, vertical="top")
    banner(sh, res)
    sh.append(("Cost Dashboard",))
    sh.cell(row=sh.max_row, column=1).font = Font(bold=True, size=14)
    note = (f"Costs from AWS Cost Explorer (this account only; {UNBLENDED_NOTE}); savings from Cost Optimization "
            "Hub and Compute Optimizer, plus this report's own estimates for what the scan found.")
    if res.partition != "aws":
        note = ("GovCloud: Cost Explorer and Cost Optimization Hub aren't offered here - costs are billed to the "
                "associated commercial account (run a cost scan in the commercial billing account). Savings below come from Compute "
                "Optimizer and this report's own estimates.")
    sh.append((note,))
    sh.cell(row=sh.max_row, column=1).font = Font(italic=True, color="666666")
    sh.append(())
    from .cost import govcloud_estimate, govcloud_estimate_text
    gov = govcloud_estimate(res)
    if gov:
        sh.append((govcloud_estimate_text(gov),))
        sh.cell(row=sh.max_row, column=1).font = Font(bold=True, color="9C5700")
        sh.append(())

    def header(*cols):
        sh.append(cols)
        for i in range(1, len(cols) + 1):
            cell = sh.cell(row=sh.max_row, column=i)
            cell.font, cell.fill = head_font, head_fill

    header("Cost", "Amount", "Notes")
    mixed = c.get("mixed", {})       # figures that can't be added up across the accounts
    for key, label, v, n in (
            ("last_month", f"Last month ({c['last_month_period']})" if c["last_month_period"] else "Last month",
             c["last_month"], ""),
            ("month_to_date", "This month so far", c["month_to_date"], ""),
            ("forecast_this_month", "This month, forecast", c["forecast_this_month"], c["this_month_note"]),
            ("forecast_next_month", "Next month, AWS forecast", c["forecast_next_month"],
             f"{c['range_label']} {money(_num(c['next_low']), cur)} - {money(_num(c['next_high']), cur)}"
             if c["next_low"] not in (None, "") else ""),
            ("savings", "Savings found (per month)", c["savings"],
             f"{c['recommendations']} recommendations, {c['delete_candidates']} to delete or release"),
            ("savings", "Extra with Savings Plans / Reserved Instances", c["savings_commitments"],
             "needs a 1- or 3-year commitment"),
            ("next_if_done", "NEXT MONTH IF EVERY RECOMMENDATION IS DONE", c["next_if_done"],
             f"{c['baseline_basis']} minus the savings found" if c["baseline_basis"] else "no cost baseline"),
            ("next_if_done", "... and with the commitments too", c["next_if_done_with_commitments"], "")):
        if key in mixed:
            n = f"Not added up: {mixed[key]}"
        sh.append((label, money(v, c.get("savings_currency", cur) if key == "savings" else cur), n))
        sh.cell(row=sh.max_row, column=2).alignment = left
        if key in mixed:
            sh.cell(row=sh.max_row, column=3).alignment = wrap
            sh.row_dimensions[sh.max_row].height = 15 * (1 + len(n) // 60) + 2
        if label.startswith("NEXT MONTH"):
            for i in (1, 2):
                sh.cell(row=sh.max_row, column=i).font = Font(bold=True, color="375623")
    if not res.rows.get("cost_by_service"):
        no_fips = any(e.get("Code") == "NoFipsEndpoint" and e.get("Collector") == "cost_by_service" for e in res.errors)
        sh.append(("", "", "No billing data in this run: Cost Explorer was left out of the no-cost scan."
                   if keys_left_out(res, "cost_by_service") else
                   "No billing data in this run: Cost Explorer has no FIPS endpoint, so FIPS mode skips it."
                   if no_fips else
                   "No billing data in this run: needs ce:GetCostAndUsage in the commercial (billing) account."))
    sh.append(())
    if c.get("per_account"):
        header("By account", "Amount", "Month or note")
        for p in c["per_account"]:
            for label, key, n in (("last month", "last_month", p["LastMonthPeriod"]),
                                  ("this month so far", "month_to_date", ""),
                                  ("this month, forecast", "forecast_this_month", ""),
                                  ("next month, forecast", "forecast_next_month", "")):
                sh.append((f"{p['Account']}: {label}", money(p[key], p["Currency"]), n))
                sh.cell(row=sh.max_row, column=2).alignment = left
        sh.append(())
    recs = savings_rows(res)
    code_of = rec_currency(res)
    split = "savings" in mixed            # recommendations in more than one currency: one line per currency
    groups = defaultdict(lambda: [0, 0.0])
    for r in recs:
        g = groups[(r["Action"], code_of(r) if split else c.get("savings_currency", cur))]
        g[0] += 1
        g[1] += r["MonthlySavings"]
    header("Savings by action", "Per month", "Resources")
    for (action, gcur), (n, v) in sorted(groups.items(), key=lambda kv: (kv[0][0] in COMMITMENT, -kv[1][1])):
        sh.append((action, money(round(v, 2), gcur), n))
        sh.cell(row=sh.max_row, column=2).alignment = left
        sh.cell(row=sh.max_row, column=3).alignment = left
    if not groups:
        sh.append(("No recommendations - see the notes below for what was available.",))
    sh.append(("", "All recommendations ->"))
    internal_link(sh.cell(row=sh.max_row, column=2), "Savings Recommendations")
    sh.cell(row=sh.max_row, column=2).font = link_font
    sh.append(())
    svc = by_service_rows(res)
    if svc:
        header("Top services (last month)", "Last month", "Share", "This month so far")
        for r in svc[:12]:
            name = f"{r['Service']} ({r['Account']})" if r.get("Account") else r["Service"]
            sh.append((name, money(r["LastMonth"], r["Currency"]), r["ShareOfLastMonth"],
                       money(r["MonthToDate"], r["Currency"])))
            for i in (2, 3, 4):
                sh.cell(row=sh.max_row, column=i).alignment = left
        sh.append(())
    notes = [e for e in res.errors if e.get("Collector") in ("cost_by_service", "cost_forecast", "cost_optimization_hub",
                                                             "compute_optimizer")]
    sh.append(("How these numbers were made",))
    sh.cell(row=sh.max_row, column=1).font = Font(bold=True)
    for line in (["AWS estimates come from Cost Optimization Hub and Compute Optimizer and are used whenever AWS has "
                  "one for a resource; each resource is counted once.",
                  f"Own estimates use list prices for {prices()['region']} ({prices()['as_of']}): other "
                  "regions, GovCloud and discounts change the real figure.",
                  "Cost Explorer bills $0.01 per API request; a run makes about three per account (more with "
                  "many services, fewer on the 1st)."]
                 + sorted({f"{e.get('Collector')}: {str(e.get('Message'))[:220]}" for e in notes})):
        sh.append((line,))
        sh.cell(row=sh.max_row, column=1).alignment = wrap
        sh.merge_cells(start_row=sh.max_row, start_column=1, end_row=sh.max_row, end_column=4)
        sh.row_dimensions[sh.max_row].height = 30
    for letter, width in zip("ABCD", (52, 18, 60, 18)):
        sh.column_dimensions[letter].width = width
    sh.sheet_view.showGridLines = False


def write_savings_sheets(wb, res: ScanResult, kit) -> None:
    """The Savings Recommendations and Delete Candidates sheets."""
    from openpyxl.styles import Alignment
    from openpyxl.utils import get_column_letter
    Font = kit.Font
    start_table, style_header, filter_all, autosize = (kit.start_table, kit.style_header, kit.filter_all,
                                                        kit.autosize)
    from .cost import rec_currency, savings_rows
    recs = savings_rows(res)
    code_of = rec_currency(res)
    cols = ["Action", "MonthlySavings", "ResourceType", "ResourceId", "Name", "Account", "Region", "Current",
            "Recommended", "Why", "Effort", "Basis", "Source", "Fix"]
    for title, rows, empty in (("Savings Recommendations", recs, "No savings recommendations found"),
                               ("Delete Candidates", [r for r in recs if r["DeleteCandidate"]],
                                "Nothing found to delete")):
        sh = wb.create_sheet(title)
        start_table(sh, cols)
        for r in rows:
            sh.append([_cell(r[c]) for c in cols])
        if not rows:
            sh.append(("", "", none_text(res, ("cost_optimization_hub", "compute_optimizer", "ebs_volumes",
                                               "elastic_ips", "ec2_instances"), empty)))
        style_header(sh, len(cols))
        if rows:
            filter_all(sh)
        autosize(sh, rows, cols)
        money_col = cols.index("MonthlySavings") + 1
        for row in sh.iter_rows(min_row=DATA_HEADER_ROW + 1, min_col=money_col, max_col=money_col):
            row[0].number_format = '"$"#,##0.00'
        if len(set(map(code_of, rows))) > 1:
            for n, r in enumerate(rows, DATA_HEADER_ROW + 1):
                if code_of(r) != "USD":
                    code = "".join(ch for ch in code_of(r) if ch.isalpha())[:3]
                    sh.cell(row=n, column=money_col).number_format = f'#,##0.00 "{code}"'
        fixc = get_column_letter(cols.index("Fix") + 1)
        sh.column_dimensions[fixc].width = 80
        for row in sh.iter_rows(min_row=DATA_HEADER_ROW + 1, min_col=cols.index("Fix") + 1,
                                max_col=cols.index("Fix") + 1):
            row[0].alignment = Alignment(wrap_text=True, vertical="top")
        if title == "Delete Candidates" and rows:
            sh.append(())
            sh.append(("", "", "Deleting is permanent. The commands are shown, never run: check owners, AMIs and "
                               "backup plans that use a resource, and take the snapshot first where it says so."))
            sh.cell(row=sh.max_row, column=3).font = Font(bold=True, color="C00000")
