"""The sitrep as one self-contained HTML file: dashboards plus every sheet of the workbook.

Opens from disk in any modern browser, with no network access at all: no CDN, no fonts, no
external images, and a Content-Security-Policy that forbids loading anything. The sheets are the
workbook's own sheets (read back from the xlsx CloudSitrep just wrote), so the HTML shows exactly
what the Excel report shows, with search, sort, paging, collapsible groups and the same links.

Safety: AWS data (tags, names, descriptions) is embedded as JSON with <, >, & and line separators
escaped, and the page only ever puts it on screen with textContent - never as HTML - so a tag such
as <script> or =HYPERLINK(...) is shown as text and can't run.
"""
from __future__ import annotations

import html
import json
import re
from datetime import date, datetime
from pathlib import Path

from .cost_mode import by_account, note_lines
from .runner import ScanResult

# Reference palette (dataviz skill): status steps for state, slot 1 for single-series magnitude.
STATUS = {"good": "#0aac23", "warning": "#fbb315", "serious": "#f18a59", "critical": "#dc3c3d", "none": "#9c9c9c"}
SERIES_1 = "#257de0"
SEV_COLOUR = {"High": STATUS["critical"], "Medium": STATUS["serious"], "Low": STATUS["warning"]}
PATCH_COLOUR = {"Compliant": STATUS["good"], "Reboot pending": STATUS["warning"], "Non-compliant": STATUS["critical"],
                "Never scanned": STATUS["serious"], "Not managed (no SSM agent)": STATUS["serious"],
                "Unknown (patch data unreadable)": STATUS["none"]}
COVER_COLOUR = {"Installs": STATUS["good"], "Scan only": STATUS["warning"], "Not scheduled": STATUS["critical"],
                "Schedule disabled": STATUS["critical"], "Unknown (schedule data unreadable)": STATUS["none"]}
IMAGE_COLOUR = {"OK": STATUS["good"], "Dynamic": STATUS["good"], "Stale": STATUS["warning"],
                "Deprecated": STATUS["critical"], "Unknown": STATUS["none"]}

_LINK = re.compile(r"^'?(.*?)'?!\$?[A-Z]+\$?(\d+)$")


def _e(v) -> str:
    return html.escape(str(v if v is not None else ""), quote=True)


def _json_for_script(obj) -> str:
    """JSON that is safe inside <script>: no </script>, no HTML comment openers, no JS line breaks."""
    text = json.dumps(obj, ensure_ascii=False, separators=(",", ":"), default=str)
    return (text.replace("&", "\\u0026").replace("<", "\\u003c").replace(">", "\\u003e")
            .replace("\u2028", "\\u2028").replace("\u2029", "\\u2029"))


# ---- workbook -> data ---------------------------------------------------------------------------

def _val(v):
    if v is None:
        return ""
    if isinstance(v, bool):
        return "Yes" if v else "No"
    if isinstance(v, datetime):
        return v.strftime("%Y-%m-%d %H:%M")
    if isinstance(v, date):
        return v.isoformat()
    if isinstance(v, float):
        return f"{v:g}"
    return str(v)


def workbook_sheets(xlsx) -> list[dict]:
    """Every sheet of the report workbook (an open Workbook, or a path) as plain data: header, rows,
    fills, links, outline level. One pass per sheet; style lookups only on styled cells."""
    from openpyxl import load_workbook
    from .output import SECTIONS
    wb = xlsx if hasattr(xlsx, "worksheets") else load_workbook(xlsx)
    section_of_colour = {tab: name for name, tab, _, _ in SECTIONS}
    index = {ws.title: n for n, ws in enumerate(wb.worksheets)}
    out = []
    for ws in wb.worksheets:
        tab = (ws.sheet_properties.tabColor.rgb or "")[-6:] if ws.sheet_properties.tabColor else "A6A6A6"
        data_sheet = ws.cell(row=1, column=1).value == "< Briefing"
        first = 3 if data_sheet else 2           # row 1: navigation bar or marking banner
        header = []
        if data_sheet:
            header = [_val(c.value) for c in next(ws.iter_rows(min_row=2, max_row=2))]
            while header and header[-1] == "":
                header.pop()
        rows, levels, nums = [], [], []
        width = len(header)
        # one pass over the sheet: ws[r] re-measures the whole sheet on every call (quadratic)
        for r, row in enumerate(ws.iter_rows(min_row=first), start=first):
            cells, any_value = [], False
            for c in row:
                v = _val(c.value)
                extra = {}
                if c.hyperlink is not None and c.hyperlink.location:
                    m = _LINK.match(c.hyperlink.location)
                    if m and m.group(1) in index:
                        extra["l"] = [index[m.group(1)], int(m.group(2))]
                if c.has_style:                       # most data cells have no style: skip the lookups
                    fill = c.fill.fgColor.rgb if c.fill is not None and c.fill.fill_type == "solid" else None
                    if isinstance(fill, str) and fill not in ("00000000", "FFFFFFFF") and len(fill) >= 6:
                        extra["f"] = "#" + fill[-6:]
                    if c.font is not None and c.font.bold:
                        extra["b"] = 1
                    fc = c.font.color.rgb if c.font is not None and c.font.color is not None else None
                    if "f" in extra and isinstance(fc, str) and len(fc) >= 6 and fc[-6:].upper() != "000000":
                        extra["c"] = "#" + fc[-6:]           # e.g. white header text on a dark fill
                if v:
                    any_value = True
                cells.append({"v": v, **extra} if extra else v)
            while cells and (cells[-1] == "" or (isinstance(cells[-1], dict) and not cells[-1].get("v")
                                                  and "f" not in cells[-1])):
                cells.pop()
            if not data_sheet and not any_value:
                cells = []                        # spacer row on a report sheet
            elif data_sheet and not any_value:
                continue
            width = max(width, len(cells))
            rows.append(cells)
            levels.append(ws.row_dimensions[r].outline_level or 0)
            nums.append(r)
        out.append({"name": ws.title, "tab": "#" + tab, "section": section_of_colour.get(tab.upper(), "Other"),
                    "data": data_sheet, "header": header, "rows": rows, "lvl": levels, "num": nums,
                    "width": width, "grouped": any(levels)})
    return out


# ---- charts (inline SVG, server-side) -----------------------------------------------------------

def _bars(items: list[tuple[str, int | float, str]], title: str, unit: str = "", max_value=None,
          link: str = "", prefix: str = "") -> str:
    """Horizontal bars: label, value, colour. Values labelled at the bar end; <title> hover."""
    if not items:
        return ""
    w, lw, rh, gap = 520, 190, 22, 8
    vmax = max_value or max((v for _, v, _ in items), default=1) or 1
    h = len(items) * (rh + gap) + 6
    out = [f'<svg viewBox="0 0 {w} {h}" role="img" aria-label="{_e(title)}" class="chart">']
    for n, (label, v, colour) in enumerate(items):
        y = 3 + n * (rh + gap)
        bw = max(0.0, (w - lw - 95) * (v / vmax)) if vmax else 0
        shown = f"{prefix}{v:,.2f}" if prefix else f"{v}{unit}"
        anchor = ""
        out.append(f'<g><title>{_e(label)}: {_e(shown)}</title>'
                   f'<text x="{lw - 8}" y="{y + rh * 0.7:.1f}" text-anchor="end" class="lbl">{_e(_short(label))}</text>'
                   f'<rect x="{lw}" y="{y}" width="{max(bw, 2 if v else 0):.1f}" height="{rh}" rx="4" fill="{colour}"/>'
                   f'<text x="{min(lw + bw + 6, w - 4):.1f}" y="{y + rh * 0.7:.1f}" class="val"'
                   f'{anchor}>{_e(shown)}</text></g>')
    out.append(f'<line x1="{lw}" y1="0" x2="{lw}" y2="{h}" class="axis"/></svg>')
    return "".join(out)


def _short(label: str, n: int = 27) -> str:
    return label if len(label) <= n else label[:n - 1].rstrip() + "\u2026"


def _segmented(items: list[tuple[str, int, str]], title: str) -> str:
    """One horizontal part-to-whole bar (<= 6 segments) with a labelled legend beneath."""
    total = sum(v for _, v, _ in items)
    if not total:
        return '<p class="muted">Nothing to show.</p>'
    w, h = 520, 26
    x, parts = 0.0, [f'<svg viewBox="0 0 {w} {h}" role="img" aria-label="{_e(title)}" class="chart seg">']
    for label, v, colour in items:
        if not v:
            continue
        sw = w * v / total
        parts.append(f'<g><title>{_e(label)}: {v} ({round(100 * v / total)}%)</title>'
                     f'<rect x="{x + 1:.1f}" y="0" width="{max(sw - 2, 1):.1f}" height="{h}" rx="4" fill="{colour}"/></g>')
        x += sw
    parts.append("</svg>")
    legend = "".join(f'<span class="key"><i style="background:{c}"></i>{_e(lab)} <b>{v}</b></span>'
                     for lab, v, c in items if v)
    return "".join(parts) + f'<div class="legend">{legend}</div>'


def _line(points: list[tuple[str, float]], title: str, unit: str = "%") -> str:
    if len(points) < 2:
        return ""
    w, h, pad = 520, 150, 44
    vals = [v for _, v in points]
    lo, hi = 0, max(100, max(vals))
    sx = lambda i: pad + i * (w - 2 * pad) / (len(points) - 1)  # noqa: E731
    sy = lambda v: h - pad - (v - lo) * (h - 2 * pad) / ((hi - lo) or 1)  # noqa: E731
    path = " ".join(f"{'M' if i == 0 else 'L'}{sx(i):.1f},{sy(v):.1f}" for i, (_, v) in enumerate(points))
    out = [f'<svg viewBox="0 0 {w} {h}" role="img" aria-label="{_e(title)}" class="chart">',
           f'<line x1="{pad}" y1="{sy(0):.1f}" x2="{w - pad}" y2="{sy(0):.1f}" class="axis"/>',
           f'<line x1="{pad}" y1="{sy(100):.1f}" x2="{w - pad}" y2="{sy(100):.1f}" class="grid"/>',
           f'<text x="{pad - 4}" y="{sy(100) + 4:.1f}" text-anchor="end" class="tick">100{unit}</text>',
           f'<text x="{pad - 4}" y="{sy(0) + 4:.1f}" text-anchor="end" class="tick">0</text>',
           f'<path d="{path}" fill="none" stroke="{SERIES_1}" stroke-width="2"/>']
    for i, (label, v) in enumerate(points):
        out.append(f'<g><title>{_e(label)}: {v}{unit}</title><circle cx="{sx(i):.1f}" cy="{sy(v):.1f}" r="5" '
                   f'fill="{SERIES_1}" stroke="var(--surface)" stroke-width="2"/></g>')
    out.append(f'<text x="{sx(0):.1f}" y="{h - 8}" class="tick">{_e(points[0][0])}</text>'
               f'<text x="{sx(len(points) - 1):.1f}" y="{h - 8}" text-anchor="end" class="tick">{_e(points[-1][0])}</text>'
               f'<text x="{sx(len(points) - 1) + 0:.1f}" y="{sy(points[-1][1]) - 10:.1f}" text-anchor="end" '
               f'class="val">{_e(points[-1][1])}{unit}</text></svg>')
    return "".join(out)


def _table(cols: list[str], rows: list[list], cls: str = "") -> str:
    head = "".join(f"<th>{_e(c)}</th>" for c in cols)
    body = "".join("<tr>" + "".join(f"<td>{_e(v)}</td>" for v in r) + "</tr>" for r in rows)
    return f'<table class="mini {cls}"><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>'


def _card(title: str, body: str, link: str = "", note: str = "", data_table: str = "") -> str:
    more = f'<a class="more" href="#sheet={_e(link)}">Open {_e(link)} &rsaquo;</a>' if link else ""
    tbl = f"<details><summary>Show data</summary>{data_table}</details>" if data_table else ""
    nt = f'<p class="muted small">{_e(note)}</p>' if note else ""
    return f'<section class="card"><h3>{_e(title)}</h3>{body}{nt}{tbl}{more}</section>'


# ---- dashboard ------------------------------------------------------------------------------------

def dashboard_html(res: ScanResult, ops, sheet_names: set[str]) -> str:
    from collections import Counter
    from .opschecks import CATEGORY_ORDER
    from .output import sitrep_summary
    from .statusrules import figure_text
    findings = ops[0] if ops else []
    now = res.extras.get("summary") or sitrep_summary(res, ops)
    chg = res.extras.get("changes") or {}
    prev = chg.get("summary_prev") or {}

    def tile(label, key, value=None, unit="", good_low=True, link=""):
        v = now.get(key) if value is None else value
        if v is None:
            shown, delta = figure_text(now, key, "n/a"), ""
        else:
            shown = figure_text(now, key, f"{v}{unit}")
            p = prev.get(key)
            delta = ""
            if (isinstance(v, (int, float)) and isinstance(p, (int, float)) and v != p
                    and f"cov_{key}" not in now and f"cov_{key}" not in prev):
                better = (v < p) if good_low else (v > p)
                delta = f'<span class="delta {"up" if better else "down"}">{"+" if v > p else ""}{v - p}{unit} since last</span>'
        tag = "a" if link and link in sheet_names else "div"
        href = f' href="#sheet={_e(link)}"' if tag == "a" else ""
        return f'<{tag} class="tile"{href}><span class="tl">{_e(label)}</span><span class="tv">{_e(shown)}</span>{delta}</{tag}>'

    tiles = [tile("Patch compliance", "compliance_pct", unit="%", good_low=False, link="Patch Dashboard"),
             tile("Missing exploited-CVE fixes", "kev_instances", link="Missing Patches"),
             tile("Overdue patching", "overdue_instances", link="Patch Compliance"),
             tile("Nothing will install their patches", "unscheduled_gap", link="Patch Coverage"),
             tile("Not managed by SSM", "not_managed", link="SSM Not Managed"),
             tile("High findings", "high", link="Operations Checks"),
             tile("Instances in patch scope", "in_scope", good_low=False, link="Patch Compliance"),
             tile("Scan status", "status", link="Summary")]
    if "eos_past" in now:
        tiles.insert(5, tile("Past end of support", "eos_past", link="End of Support"))
    if "disks_critical" in now:
        tiles.insert(-2, tile("EC2 disks 90%+ full", "disks_critical", link="Disk Space"))
    if any(k in now for k in ("cost_last_month", "cost_savings")):
        from .cost import cost_summary
        from .output import money
        cs = cost_summary(res)

        def mtile(label, key, link, good_low=True):
            cur = cs.get("savings_currency", cs["currency"]) if key == "cost_savings" else cs["currency"]
            v, p = now.get(key), prev.get(key)
            delta = ""
            if isinstance(v, (int, float)) and isinstance(p, (int, float)) and round(v - p, 2):
                better = (v < p) if good_low else (v > p)
                delta = (f'<span class="delta {"up" if better else "down"}">{"+" if v > p else "-"}'
                         f'{_e(money(abs(round(v - p, 2)), cur))} since last</span>')
            tag = "a" if link in sheet_names else "div"
            href = f' href="#sheet={_e(link)}"' if tag == "a" else ""
            return (f'<{tag} class="tile money"{href}><span class="tl">{_e(label)}</span>'
                    f'<span class="tv">{_e(money(v, cur))}</span>{delta}</{tag}>')
        tiles += [mtile("AWS cost last month", "cost_last_month", "Cost Dashboard"),
                  mtile("Forecast next month", "cost_forecast_next", "Cost Dashboard"),
                  mtile("Savings found / month", "cost_savings", "Savings Recommendations", good_low=False),
                  mtile("Next month if all done", "cost_next_if_done", "Cost Dashboard")]
    parts = [f'<p><b>{_e(line)}</b></p>' for line in note_lines(res)]
    parts.append(f'<div class="tiles">{"".join(t for t in tiles)}</div>')

    # bottom line
    def n(key, unit=""):
        return figure_text(now, key, f"{now[key]}{unit}")
    bl = []
    if now.get("compliance_pct") is not None:
        bl.append(f"Patching {n('compliance_pct', '%')} compliant")
    if now.get("kev_instances"):
        bl.append(f"{n('kev_instances')} instance(s) missing fixes for actively exploited CVEs")
    if now.get("unscheduled_gap"):
        bl.append(f"{n('unscheduled_gap')} instance(s) missing patches that no schedule installs")
    if now.get("not_managed"):
        bl.append(f"{n('not_managed')} instance(s) invisible to Patch Manager")
    if now.get("eos_past"):
        bl.append(f"{n('eos_past')} resource(s) past end of support")
    if now.get("disks_critical"):
        bl.append(f"{n('disks_critical')} EC2 disk(s) 90% or more full")
    bl.append("High findings not checked" if now.get("cov_high") == 0 else
              f"{figure_text(now, 'high', now.get('high', 0))} High finding(s)")
    if any(k.startswith("cov_") for k in now):
        bl.append("some figures not fully checked")
    if now.get("status") != "Complete":
        bl.append(f"scan {str(now.get('status', '')).upper()} - some data unread")
    from .permissions import missing_summary
    if missing_summary(res):
        parts.insert(0, f'<p class="bottomline">{_e(missing_summary(res))}</p>')
    parts.insert(0, f'<p class="bottomline">{_e("; ".join(bl)[:1].upper() + "; ".join(bl)[1:])}.</p>')

    cards = []
    # fix first
    ff = res.extras.get("fix_first")
    if ff is None and "patch_compliance" in res.rows:
        from .fixfirst import fix_first_rows
        ff = fix_first_rows(res)
    if ff:
        from .fixfirst import is_minimum
        rows = "".join(
            f'<tr><td class="rank">{r["Rank"]}</td><td><a href="#sheet=Fix%20First&row={r["Rank"] + 2}">'
            f'{_e(r["Name"] or r["InstanceId"])}</a><div class="muted small">{_e(r["InstanceId"])} - {_e(r["Account"])} '
            f'{_e(r["Region"])}{" - " + _e(r["ResourceType"]) if r.get("ResourceType", "EC2 Instance") != "EC2 Instance" else ""}</div></td><td class="score">{r["Score"]}{"+" if is_minimum(r) else ""}</td><td>{_e(r["Why"])}</td></tr>'
            for r in ff[:5])
        cards.append(f'<section class="card wide"><h3>Fix these {min(5, len(ff))} first</h3>'
                     f'<table class="mini fix"><thead><tr><th>#</th><th>Resource</th><th>Score</th><th>Why</th></tr>'
                     f'</thead><tbody>{rows}</tbody></table>'
                     f'<a class="more" href="#sheet=Fix%20First">All {len(ff)} ranked &rsaquo;</a></section>')
    # cost
    if any(k in res.rows for k in ("cost_by_service", "cost_optimization_hub", "compute_optimizer")):
        from .cost import COMMITMENT, UNBLENDED_NOTE, by_service_rows, cost_summary, rec_currency, savings_rows
        from .output import money
        c = cost_summary(res)
        recs = savings_rows(res)
        code_of = rec_currency(res)
        mixed = c.get("mixed", {})
        cur, scur = c["currency"], c.get("savings_currency", c["currency"])

        def in_cur(code):          # how _bars writes amounts of this currency
            return {"prefix": "$"} if code == "USD" else {"unit": f" {code}"}
        from .cost import govcloud_estimate, govcloud_estimate_text
        gest = govcloud_estimate(res)
        if gest:
            cards.append(_card("Estimated monthly run rate (GovCloud)", f'<p class="small">'
                               f'{_e(govcloud_estimate_text(gest))} (Scan the cost section in the '
                               f'associated commercial account for actual costs.)</p>', link="Cost Dashboard"))
        if c["baseline"] is not None or recs or mixed:
            steps = [("Baseline: " + (c["baseline_basis"] or "n/a"), "Baseline", c["baseline"], STATUS["none"]),
                     ("Savings found", "Savings found", None if c["savings"] is None else -c["savings"],
                      STATUS["good"]),
                     ("Next month if every recommendation is done", "If all are done", c["next_if_done"], SERIES_1)]
            if c["savings_commitments"]:
                steps.append(("... plus Savings Plans / RIs (commitment)", "+ Savings Plans / RIs",
                              c["next_if_done_with_commitments"], SERIES_1))
            rows_html = "".join(f'<tr><td>{_e(lab)}</td><td class="num">{_e(money(abs(v), scur if short == "Savings found" else cur) if v is not None else "n/a")}'
                                f'{" saved" if isinstance(v, (int, float)) and v < 0 else ""}</td></tr>'
                                for lab, short, v, _ in steps)
            ok = [(short, abs(v), col) for _, short, v, col in steps if isinstance(v, (int, float))]
            chart = _bars([(short, round(v, 2), col) for short, v, col in ok], "Next month", **in_cur(cur)) \
                if ok and not mixed else ""
            if mixed:                  # no combined totals: say why and show each account's own
                chart = "".join(f'<p class="small">Not added up: {_e(why)}.</p>' for why in dict.fromkeys(mixed.values())) \
                    + _table(["Account", "Month", "Last month", "This month so far", "Next month, forecast"],
                             [[p["Account"], p["LastMonthPeriod"], money(p["last_month"], p["Currency"]),
                               money(p["month_to_date"], p["Currency"]), money(p["forecast_next_month"], p["Currency"])]
                              for p in c["per_account"]])
            gov = ('<p class="muted small">GovCloud: actual costs are billed to the associated commercial account '
                   '(scan the cost section there); savings here come from Compute Optimizer and '
                   'this report\'s own estimates.</p>' if res.partition != "aws" else "")
            unb = ("" if gov else f'<p class="muted small">Cost Explorer figures: {_e(UNBLENDED_NOTE)}.</p>')
            cards.append(f'<section class="card"><h3>Next month: now vs. every recommendation done</h3>{chart}'
                         f'<table class="mini">{rows_html}</table>'
                         f'{unb}{gov}'
                         f'<a class="more" href="#sheet=Cost%20Dashboard">Open Cost Dashboard &rsaquo;</a></section>')
        if recs:
            from collections import defaultdict
            split = "savings" in mixed        # recommendations in more than one currency: kept apart
            g = defaultdict(float)
            for r in recs:
                g[(r["Action"], code_of(r) if split else scur)] += r["MonthlySavings"]
            by_action = [(a, code, round(v, 2)) for (a, code), v in sorted(g.items(), key=lambda kv: -kv[1]) if v]
            items = [(a, v, STATUS["warning"] if a in COMMITMENT else SERIES_1) for a, _, v in by_action]
            dels = [r for r in recs if r["DeleteCandidate"]][:6]
            dl = "".join(f'<tr><td>{_e(r["ResourceType"])}</td><td>{_e(r["ResourceId"])}</td>'
                         f'<td class="num">{_e(money(r["MonthlySavings"], code_of(r) if split else scur))}</td>'
                         f'<td>{_e(r["Why"][:80])}</td></tr>'
                         for r in dels)
            cards.append(_card("Savings by action (per month)",
                               ("" if split else _bars(items, "Savings by action", **in_cur(scur))) +
                               (f'<h3 style="margin-top:14px">Biggest things to delete</h3><table class="mini"><thead>'
                                f'<tr><th>Type</th><th>Resource</th><th>Per month</th><th>Why</th></tr></thead>'
                                f'<tbody>{dl}</tbody></table>' if dels else ""),
                               link="Savings Recommendations", note="Savings Plans / Reserved Instances (amber) "
                               "need a commitment.",
                               data_table=_table(["Action", "Per month"], [[a, money(v, code)] for a, code, v in by_action])))
        svc = by_service_rows(res)[:8]
        if svc:
            codes = {r["Currency"] for r in svc}
            bars = _bars([(r["Service"][:30] + (f" ({str(r['Account'])[-4:]})" if r.get("Account") else ""), r["LastMonth"], SERIES_1)
                          for r in svc], "Cost by service", **in_cur(next(iter(codes)))) if len(codes) == 1 else \
                '<p class="muted">Different currencies: see the table.</p>'
            cards.append(_card("Top services, last month", bars,
                               link="Cost by Service", note=mixed.get("last_month", ""), data_table=_table(
                                   ["Service", "Last month", "Share", "This month so far"],
                                   [[r["Service"] + (f" ({r['Account']})" if r.get("Account") else ""),
                                     money(r["LastMonth"], r["Currency"]), r["ShareOfLastMonth"],
                                     money(r["MonthToDate"], r["Currency"])] for r in svc])))
    # patch status
    if "patch_compliance" in res.rows:
        from .patching import dashboard
        d = dashboard(res)
        items = [(s, n, PATCH_COLOUR.get(s, STATUS["none"])) for s, n in d["status"] if n]
        partly = " Not all patch data was read." if "cov_compliance_pct" in now else ""
        cards.append(_card("Patch status (instances in scope)", _segmented(items, "Patch status"),
                           link="Patch Compliance",
                           note="AWS's definition: reboot-pending counts as non-compliant." + partly,
                           data_table=_table(["Status", "Instances"], [[s, n] for s, n, _ in items])))
        by_os = [(r["Group"], r["Compliance %"], SERIES_1) for r in d["by_os"][:8]
                 if (r["Compliant"] + r["Non-compliant"])]
        if by_os:
            cards.append(_card("Compliance by operating system", _bars(by_os, "Compliance by OS", "%", 100),
                               link="Patch Dashboard", note=partly.strip(),
                               data_table=_table(["OS", "Instances", "Compliant", "Non-compliant", "Compliance %"],
                                                 [[r["Group"], r["Instances"], r["Compliant"], r["Non-compliant"],
                                                   r["Compliance %"]] for r in d["by_os"]])))
        if d["top_missing"]:
            cards.append(_card("Most widespread missing patches", _table(
                ["Patch", "Severity", "KEV", "Instances", "Oldest (days)"],
                [[r["Title"][:60], r["Severity"], r["KnownExploited"][:30], r["Instances"], r["OldestDaysMissing"]]
                 for r in d["top_missing"][:8]]), link="Missing Patches"))
    # coverage
    if "patch_schedules" in res.rows and "ec2_instances" in res.rows:
        from .schedule import coverage_rows
        cov = [r for r in coverage_rows(res) if r["State"] == "running"]
        cnt = Counter(r["Coverage"] for r in cov)
        items = [(k, cnt[k], COVER_COLOUR[k]) for k in COVER_COLOUR if cnt.get(k)]
        gap = sum(bool(r["Gap"]) for r in cov)
        cards.append(_card("Patch schedule coverage (running instances)", _segmented(items, "Coverage"),
                           link="Patch Coverage",
                           note=(f"{figure_text(now, 'unscheduled_gap', gap)} instance(s) are missing patches that "
                                 "nothing will install.") if gap else
                           "Not fully checked: patch or schedule data wasn't read." if "cov_unscheduled_gap" in now else
                           "Every instance missing patches has a schedule that installs them.",
                           data_table=_table(["Coverage", "Instances"], [[k, v] for k, v, _ in items])))
    # findings by category x severity
    if findings:
        by = {}
        for f in findings:
            by.setdefault(f.category, Counter())[f.severity] += 1
        cats = sorted(by, key=lambda c: CATEGORY_ORDER.index(c) if c in CATEGORY_ORDER else 99)
        w, lw, rh, gap = 520, 150, 22, 8
        total_max = max(sum(c.values()) for c in by.values()) or 1
        h = len(cats) * (rh + gap) + 6
        svg = [f'<svg viewBox="0 0 {w} {h}" role="img" aria-label="Findings by category" class="chart">']
        for n, cat in enumerate(cats):
            y, x = 3 + n * (rh + gap), float(lw)
            svg.append(f'<text x="{lw - 8}" y="{y + rh * 0.7:.1f}" text-anchor="end" class="lbl">{_e(cat)}</text>')
            for sev in ("High", "Medium", "Low"):
                v = by[cat].get(sev, 0)
                if not v:
                    continue
                sw = (w - lw - 50) * v / total_max
                svg.append(f'<g><title>{_e(cat)} - {sev}: {v}</title><rect x="{x + 1:.1f}" y="{y}" '
                           f'width="{max(sw - 2, 1):.1f}" height="{rh}" rx="4" fill="{SEV_COLOUR[sev]}"/></g>')
                x += sw
            svg.append(f'<text x="{x + 6:.1f}" y="{y + rh * 0.7:.1f}" class="val">{sum(by[cat].values())}</text>')
        svg.append("</svg>")
        legend = "".join(f'<span class="key"><i style="background:{SEV_COLOUR[s]}"></i>{s}</span>'
                         for s in ("High", "Medium", "Low"))
        cards.append(_card("Findings by category and severity", "".join(svg) + f'<div class="legend">{legend}</div>',
                           link="Operations Checks",
                           data_table=_table(["Category", "High", "Medium", "Low"],
                                             [[c, by[c].get("High", 0), by[c].get("Medium", 0), by[c].get("Low", 0)]
                                              for c in cats])))
        # top actions
        groups = {}
        for f in findings:
            g = groups.setdefault((f.severity, f.category, f.check), {"n": 0, "action": f.action})
            g["n"] += 1
        sev = {"High": 0, "Medium": 1, "Low": 2}
        ranked = sorted(groups.items(), key=lambda kv: (sev.get(kv[0][0], 9), CATEGORY_ORDER.index(kv[0][1])
                                                         if kv[0][1] in CATEGORY_ORDER else 9, -kv[1]["n"]))[:8]
        rows = "".join(f'<tr><td><span class="pill" style="--c:{SEV_COLOUR.get(s, STATUS["none"])}">{_e(s)}</span></td>'
                       f'<td>{_e(check)}</td><td class="num">{g["n"]}</td><td>{_e(g["action"])}</td></tr>'
                       for (s, _, check), g in ranked)
        cards.append(f'<section class="card wide"><h3>Top actions</h3><table class="mini"><thead><tr><th>Severity</th>'
                     f'<th>Check</th><th>Resources</th><th>Suggested action</th></tr></thead><tbody>{rows}</tbody>'
                     f'</table><a class="more" href="#sheet=Operations%20Checks">All {len(findings)} findings &rsaquo;</a>'
                     + ('<a class="more" href="#sheet=Fix%20Commands">Fix commands &rsaquo;</a>'
                        if "Fix Commands" in sheet_names else "") + "</section>")
    # image age
    if res.rows.get("image_age"):
        cnt = Counter(r["Status"] for r in res.rows["image_age"] if r.get("Source") != "Running instances")
        items = [(k, cnt[k], IMAGE_COLOUR[k]) for k in IMAGE_COLOUR if cnt.get(k)]
        if items:
            cards.append(_card("Machine images behind Auto Scaling and templates", _segmented(items, "Image age"),
                               link="Image Age", note="Stale or deprecated images bring replacement instances back "
                                                      "unpatched.",
                               data_table=_table(["Status", "Sources"], [[k, v] for k, v, _ in items])))
    # trend
    trend = [t for t in res.extras.get("trend") or []
             if t.get("compliance_pct") is not None and "cov_compliance_pct" not in t]
    if trend and now.get("compliance_pct") is not None and "cov_compliance_pct" not in now:
        pts = [(t["taken"][:10], t["compliance_pct"]) for t in trend] + [("now", now["compliance_pct"])]
        cards.append(_card("Patch compliance over time", _line(pts, "Compliance trend"),
                           data_table=_table(["Report", "Compliance %"], [list(p) for p in pts])))
    # changes
    if chg and not chg.get("first_run"):
        cards.append(_card("Since the last report", _table(
            ["", "Count"], [["New findings", len(chg.get("new", []))],
                            ["New High findings", sum(f.severity == "High" for f in chg.get("new", []))],
                            ["Resolved", len(chg.get("resolved", []))],
                            ["Not re-checked (data unread this run)", len(chg.get("not_rechecked", []))],
                            ["Instances that changed patch status", len(chg.get("status", []))]]),
            link="Changes", note=f"Compared with {str(chg.get('previous_taken', ''))[:10]}."))
    parts.append(f'<div class="cards">{"".join(cards)}</div>')
    return "".join(parts)


# ---- network diagram ------------------------------------------------------------------------------

NET_NOTE = ("One diagram per account and region (a very large region is split into parts), drawn from the scan: VPCs, availability zones, subnets and what runs "
            "in them. Subnet colour comes from the route tables (public = default route to an internet gateway, "
            "private = via NAT or a transit / virtual private gateway, isolated = no default route), not from the "
            "public-IP setting. Solid lines are attachments, dashed lines are VPN and VPC peering. "
            "Scroll sideways for wide diagrams; hover a shape for details.")


def network_html(res: ScanResult, account_name: str = "") -> tuple[str, int]:
    """The 'Network diagram' section and how many diagrams it holds. The dashboard gets a short block with a link;
    the inline SVGs sit in an inert <template> that the script copies into the Network diagram sheet view when it is
    opened, so the page draws them once, on demand (a large environment makes a very tall picture)."""
    from urllib.parse import quote

    from .netdiagram import HIDDEN_COLUMNS, build, clean, to_svg
    from .netsheet import SHEET as NET_SHEET
    diagrams = build(res)
    if not diagrams:
        return "", 0
    single = len({d.account for d in diagrams}) == 1
    parts = []
    for d in diagrams:
        if account_name and single:
            d.title = f"{clean(account_name)} ({d.account}) {d.region}" + d.title[len(f"{d.account} {d.region}"):]
        parts.append(f'<h4>{_e(d.title)}</h4><div class="netscroll">{to_svg(d)}</div>')
        if d.hidden:
            head = "".join(f"<th>{_e(c)}</th>" for c in HIDDEN_COLUMNS)
            body = "".join("<tr>" + "".join(f"<td>{_e(v)}</td>" for v in r) + "</tr>" for r in d.hidden)
            parts.append(f'<p class="small"><b>Not drawn on the diagram ({len(d.hidden)})</b></p>'
                         f'<table class="mini nethidden"><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>')
    split = sum(1 for d in diagrams if "(part " in d.title)
    count = f"{len(diagrams)} diagram(s)" + (f", {split} of them parts of regions too tall for one picture" if split else "")
    return (f'<section class="netdiag" id="network"><h3>Network diagram</h3><p class="muted small">{_e(NET_NOTE)}</p>'
            f'<p class="small">{count}. <a href="#sheet={quote(NET_SHEET)}">Open the network diagram</a></p>'
            f'<template id="network-tpl"><div class="netdiag"><p class="muted small">{_e(NET_NOTE)}</p>'
            f'{"".join(parts)}</div></template></section>'), len(diagrams)


# ---- page -----------------------------------------------------------------------------------------

def write_html(res: ScanResult, path: Path, account_name: str, ops, xlsx: Path | None = None,
               sheets: list | None = None) -> Path:
    from . import version_label
    __version__ = version_label()
    from .kev import as_of as kev_as_of
    from .marking import handling_note
    from .output import SECTION_NOTES, SECTIONS, report_title, resumed_text
    if sheets is None:
        sheets = workbook_sheets(xlsx)
    names = {s["name"] for s in sheets}
    title = report_title(res, account_name)
    marking = res.marking or ""
    sections = []
    for name, tab, _, _ in SECTIONS + [("Other", "A6A6A6", [], [])]:
        members = [n for n, s in enumerate(sheets) if s["section"] == name]
        if members:
            sections.append({"name": name, "tab": "#" + tab, "note": SECTION_NOTES.get(name, ""), "sheets": members})
    from .summarysheets import fips_word
    fips = fips_word(res)
    meta = {"title": title, "marking": marking, "designation": res.designation, "version": __version__,
            "generated": res.started.strftime("%d %b %Y %H:%M UTC"), "partition": res.partition,
            "regions": len(res.regions), "fips": "mixed" if fips == "mixed" else fips == "on", "kev": kev_as_of(),
            "handling": handling_note(marking)}
    dash = dashboard_html(res, ops, names)
    net, net_count = network_html(res, account_name)
    dash += net
    meta["network"] = net_count
    if net_count:   # the workbook's Network Diagram sheet holds a picture, which the HTML can't carry: show the SVG
        from .netsheet import SHEET as NET_SHEET
        meta["network_sheet"] = NET_SHEET
    banner = (f'<div class="marking top" role="note">{_e(marking)}'
              + (f'<span class="desig">{_e(res.designation)}</span>' if res.designation else "") + "</div>"
              + f'<div class="marking bottom" role="note">{_e(marking)}</div>') if marking else ""
    meta_text = _e(f"Generated {meta['generated']} - partition {res.partition}, "
                                     f"{len(res.regions)} region(s), FIPS {fips} - "
                                     f"Version {__version__} - CISA KEV {meta['kev']}"
                                     + (" - No-cost scan" if by_account(res) else "")
                                     + (f" - Resumed data: {resumed_text(res)}" if resumed_text(res) else ""))
    payload = _json_for_script({"meta": meta, "sheets": sheets, "sections": sections})
    # one pass: text inserted for one placeholder is never scanned again (a "{{DATA}}" in a name can't copy the payload)
    vals = {"TITLE": _e(title), "BANNER": banner, "DASH": dash, "META": meta_text,
            "HASMARK": "marked" if marking else "", "DATA": payload}
    doc = _PLACEHOLDER.sub(lambda m: vals[m.group(1)], PAGE)
    path.write_text(doc, encoding="utf-8")
    return path


_PLACEHOLDER = re.compile(r"\{\{(TITLE|BANNER|DASH|META|HASMARK|DATA)\}\}")

PAGE = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'">
<meta name="referrer" content="no-referrer">
<title>{{TITLE}}</title>
<style>
:root{color-scheme:light;--surface:#ffffff;--plane:#f6f7f9;--ink:#191919;--ink2:#666666;--hair:#e7e7e7;--axis:#c2c2c2;
--accent:#1f3864;--link:#1b64be;--row:#fafbfc;--sel:#fff4c2;--good:#006c10;--bad:#c00000;--side:#fbfbfc}
@media (prefers-color-scheme:dark){:root:where(:not([data-theme="light"])){color-scheme:dark;--surface:#191919;--plane:#0b0b0b;
--ink:#efefef;--ink2:#9c9c9c;--hair:#303030;--axis:#474747;--accent:#9dc8f7;--link:#84b9f3;--row:#1f1f1f;--sel:#4a3f00;
--good:#53c556;--bad:#eb6263;--side:#121212}}
:root[data-theme="dark"]{color-scheme:dark;--surface:#191919;--plane:#0b0b0b;--ink:#efefef;--ink2:#9c9c9c;--hair:#303030;
--axis:#474747;--accent:#9dc8f7;--link:#84b9f3;--row:#1f1f1f;--sel:#4a3f00;--good:#53c556;--bad:#eb6263;--side:#121212}
*{box-sizing:border-box}
body{margin:0;font:14px/1.45 system-ui,-apple-system,"Segoe UI",sans-serif;color:var(--ink);background:var(--plane)}
body.marked{padding-top:26px;padding-bottom:26px}
.marking{position:fixed;left:0;right:0;z-index:50;background:#c00000;color:#fff;text-align:center;font-weight:700;
letter-spacing:.06em;font-size:13px;line-height:26px;height:26px}
.marking.top{top:0}.marking.bottom{bottom:0}.desig{font-weight:400;letter-spacing:0;margin-left:14px;font-size:12px}
a{color:var(--link)}
header.top{display:flex;gap:16px;align-items:center;padding:12px 20px;background:var(--surface);border-bottom:1px solid var(--hair);
position:sticky;top:0;z-index:40}
body.marked header.top{top:26px}
header.top h1{font-size:17px;margin:0;flex:1;min-width:0;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
header.top .meta{color:var(--ink2);font-size:12px}
input[type=search]{font:inherit;padding:6px 10px;border:1px solid var(--axis);border-radius:6px;background:var(--surface);color:var(--ink);width:260px}
button{font:inherit;padding:5px 10px;border:1px solid var(--axis);border-radius:6px;background:var(--surface);color:var(--ink);cursor:pointer}
button:hover{border-color:var(--ink2)}
.layout{display:grid;grid-template-columns:260px 1fr;min-height:calc(100vh - 60px)}
nav.side{background:var(--side);border-right:1px solid var(--hair);padding:10px 8px;position:sticky;top:57px;height:calc(100vh - 57px);overflow:auto}
body.marked nav.side{top:83px;height:calc(100vh - 109px)}
nav.side .home{display:block;padding:6px 10px;border-radius:6px;font-weight:600;text-decoration:none;color:var(--ink)}
nav.side details{margin:4px 0}
nav.side summary{cursor:pointer;padding:6px 8px;border-radius:6px;font-weight:600;list-style:none;display:flex;gap:8px;align-items:center}
nav.side summary::-webkit-details-marker{display:none}
nav.side summary::before{content:"+";width:12px;color:var(--ink2);font-weight:400}
nav.side details[open]>summary::before{content:"\2212"}
nav.side summary .sw{width:10px;height:10px;border-radius:3px;flex:none}
nav.side summary .cnt{margin-left:auto;color:var(--ink2);font-weight:400;font-size:12px}
nav.side a.sheet{display:flex;justify-content:space-between;gap:6px;padding:4px 10px 4px 30px;border-radius:6px;text-decoration:none;color:var(--ink);font-size:13px}
nav.side a.sheet .n{color:var(--ink2);font-size:12px}
nav.side a.sheet.empty{color:var(--ink2)}
nav.side a:hover,nav.side a.on{background:var(--hair)}
main{padding:18px 22px;min-width:0}
.bottomline{font-size:16px;font-weight:600;margin:0 0 14px;padding:12px 14px;background:var(--surface);border-left:4px solid var(--bad);border-radius:6px}
.tiles{display:grid;grid-template-columns:repeat(auto-fill,minmax(170px,1fr));gap:10px;margin-bottom:14px}
.tile{background:var(--surface);border:1px solid var(--hair);border-radius:10px;padding:12px 14px;text-decoration:none;color:var(--ink);display:flex;flex-direction:column;gap:2px}
a.tile:hover{border-color:var(--axis)}
.tl{color:var(--ink2);font-size:12px}.tv{font-size:26px;font-weight:650}
.delta{font-size:12px}.delta.up{color:var(--good)}.delta.down{color:var(--bad)}
.cards{display:grid;grid-template-columns:repeat(auto-fill,minmax(460px,1fr));gap:12px}
.card{background:var(--surface);border:1px solid var(--hair);border-radius:10px;padding:14px 16px;min-width:0}
.card.wide{grid-column:1/-1}
.card h3{margin:0 0 10px;font-size:14px}
.card .more{display:inline-block;margin-top:8px;margin-right:14px;font-size:13px}
.card details{margin-top:6px;font-size:12px}.card summary{cursor:pointer;color:var(--ink2)}
svg.chart{width:100%;height:auto;max-width:640px;display:block}
svg .lbl,svg .tick{fill:var(--ink2);font-size:12px}svg .val{fill:var(--ink);font-size:12px;font-weight:600}
svg .axis{stroke:var(--axis);stroke-width:1}svg .grid{stroke:var(--hair);stroke-width:1}
.legend{display:flex;flex-wrap:wrap;gap:6px 14px;margin-top:8px;font-size:12px;color:var(--ink2)}
.key{display:inline-flex;align-items:center;gap:6px}.key i{width:10px;height:10px;border-radius:3px;display:inline-block}
.key b{color:var(--ink)}
.netdiag{margin-top:16px;background:var(--surface);border:1px solid var(--hair);border-radius:10px;padding:14px 16px}
.netdiag h3{margin:0 0 6px;font-size:14px}.netdiag h4{margin:14px 0 6px;font-size:13px}
.netscroll{overflow:auto;border:1px solid var(--hair);border-radius:8px;max-height:85vh;background:#fff}.netscroll svg{display:block}.nethidden{font-size:12px;margin-bottom:8px}
.muted{color:var(--ink2)}.small{font-size:12px}
table.mini{border-collapse:collapse;width:100%;font-size:13px}
table.mini th{text-align:left;color:var(--ink2);font-weight:600;border-bottom:1px solid var(--axis);padding:4px 8px}
table.mini td{border-bottom:1px solid var(--hair);padding:5px 8px;vertical-align:top}
td.num,td.score,td.rank{font-variant-numeric:tabular-nums;text-align:right}td.score{font-weight:700}
.pill{display:inline-block;padding:1px 8px;border-radius:10px;font-size:12px;font-weight:600;color:#fff;background:var(--c)}
.sheethead{display:flex;flex-wrap:wrap;gap:10px;align-items:center;margin-bottom:10px}
.sheethead h2{margin:0;font-size:18px;display:flex;gap:10px;align-items:center}
.sheethead .sw{width:14px;height:14px;border-radius:4px}
.sheethead .info{color:var(--ink2);font-size:13px}
.sheethead .tools{margin-left:auto;display:flex;gap:8px;align-items:center;flex-wrap:wrap}
.wrap{overflow:auto;background:var(--surface);border:1px solid var(--hair);border-radius:10px;max-height:calc(100vh - 210px)}
table.grid{border-collapse:separate;border-spacing:0;font-size:13px;min-width:100%}
table.grid th{position:sticky;top:0;background:var(--accent);color:#fff;text-align:left;padding:7px 10px;white-space:nowrap;cursor:pointer;user-select:none;z-index:2}
:root[data-theme="dark"] table.grid th{color:#0b0b0b}
@media (prefers-color-scheme:dark){:root:where(:not([data-theme="light"])) table.grid th{color:#0b0b0b}}
table.grid th .dir{opacity:.8;margin-left:4px}
table.grid td{padding:5px 10px;border-bottom:1px solid var(--hair);vertical-align:top;white-space:nowrap;background:var(--surface)}
table.grid td.long{white-space:pre-wrap;word-break:break-word;min-width:300px;max-width:560px}
table.grid tr:nth-child(even) td{background:var(--row)}
table.grid.data td:first-child,table.grid.data th:first-child{position:sticky;left:0;z-index:1}
table.grid.data th:first-child{z-index:3}
table.grid.data td:first-child{box-shadow:1px 0 0 var(--hair)}
table.grid td.filled{color:#191919}
table.grid tr.hit td{background:var(--sel)!important}
table.grid tr.grp td{font-weight:600;cursor:pointer}
table.grid tr.grp td:first-child::before{content:"+ ";color:var(--ink2)}table.grid tr.grp.open td:first-child::before{content:"\2212  "}
table.grid td.b{font-weight:700}
table.report td{border-bottom:none;padding:3px 10px}table.report tr:nth-child(even) td{background:transparent}
table.report tr.blank td{height:10px}
.pager{display:flex;gap:8px;align-items:center;justify-content:flex-end;padding:8px 2px;color:var(--ink2);font-size:13px}
#results{background:var(--surface);border:1px solid var(--hair);border-radius:10px;padding:12px 16px;margin-bottom:14px}
#results ul{margin:6px 0 0;padding-left:18px}
footer{color:var(--ink2);font-size:12px;padding:16px 22px 30px}
.hidden{display:none!important}
@media (max-width:900px){.layout{grid-template-columns:1fr}nav.side{position:static;height:auto}.cards{grid-template-columns:1fr}input[type=search]{width:160px}}
@media print{header.top input,header.top button,nav.side,.pager,.tools,details summary{display:none!important}
.layout{display:block}.wrap{max-height:none;overflow:visible;border:none}body{background:#fff}.card{break-inside:avoid}}
</style>
</head>
<body class="{{HASMARK}}">
{{BANNER}}
<header class="top">
  <h1>{{TITLE}}</h1>
  <input type="search" id="q" placeholder="Search every sheet..." aria-label="Search every sheet">
  <button id="theme" title="Switch light / dark">Theme</button>
  <button id="print" title="Print or save as PDF">Print</button>
</header>
<div class="layout">
  <nav class="side" id="side" aria-label="Sheets"></nav>
  <main id="main">
    <div id="results" class="hidden"></div>
    <div id="dash">
      <div class="sheethead"><h2>Dashboard</h2><span class="info">{{META}}</span></div>
      {{DASH}}
    </div>
    <div id="sheet" class="hidden"></div>
  </main>
</div>
<footer id="foot"></footer>
<script id="report-data" type="application/json">{{DATA}}</script>
<script>
(function(){
"use strict";
var D = JSON.parse(document.getElementById("report-data").textContent);
var S = D.sheets, PAGE = 300;
var $ = function(id){ return document.getElementById(id); };
function el(tag, cls, text){ var e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; }
function cv(c){ return c == null ? "" : (typeof c === "object" ? c.v : c); }
function idx(name){ for (var i = 0; i < S.length; i++) if (S[i].name === name) return i; return -1; }
function dataRows(s){ var n = 0; for (var i = 0; i < s.rows.length; i++) if (s.rows[i].length) n++; return n; }

// ---- theme / print
var root = document.documentElement;
try { var t = localStorage.getItem("awsreport-theme"); if (t) root.setAttribute("data-theme", t); } catch (e) {}
$("theme").onclick = function(){
  var dark = root.getAttribute("data-theme") ? root.getAttribute("data-theme") === "dark"
           : window.matchMedia("(prefers-color-scheme: dark)").matches;
  root.setAttribute("data-theme", dark ? "light" : "dark");
  try { localStorage.setItem("awsreport-theme", dark ? "light" : "dark"); } catch (e) {}
};
$("print").onclick = function(){ window.print(); };
$("foot").textContent = (D.meta.handling ? D.meta.handling + " " : "") + "AWS Situation Report " + D.meta.version +
  " - read-only. This file needs no network and loads nothing from outside.";

// ---- side navigation: sections in tab colours (the legend), sheets with sizes
var side = $("side");
var home = el("a", "home", "Dashboard"); home.href = "#dashboard"; side.appendChild(home);
if (D.meta.network){ var nd = el("a", "home", "Network diagram");
  nd.href = S.some(function(x){ return x.name === D.meta.network_sheet; }) ? "#sheet=" + encodeURIComponent(D.meta.network_sheet) : "#network";
  side.appendChild(nd); }
D.sections.forEach(function(sec, n){
  var d = el("details"); if (n < 3) d.open = true;
  var sm = el("summary"); var sw = el("span", "sw"); sw.style.background = sec.tab; sm.appendChild(sw);
  sm.appendChild(el("span", null, sec.name)); sm.appendChild(el("span", "cnt", String(sec.sheets.length)));
  sm.title = sec.note; d.appendChild(sm);
  sec.sheets.forEach(function(i){
    var s = S[i], a = el("a", "sheet"); a.href = "#sheet=" + encodeURIComponent(s.name); a.dataset.i = i;
    a.appendChild(el("span", null, s.name));
    if (s.data) { var k = dataRows(s); a.appendChild(el("span", "n", k ? k.toLocaleString() : "empty")); if (!k) a.classList.add("empty"); }
    d.appendChild(a);
  });
  side.appendChild(d);
});

// ---- sheet view
var state = {i: -1, q: "", sort: -1, dir: 1, page: 0, open: {}, hitRow: 0};
function cellNode(c, s){
  var td = el("td"), v = cv(c);
  if (c && typeof c === "object"){
    if (c.f){ td.style.background = c.f; td.classList.add("filled"); }
    if (c.c){ td.style.color = c.c; }
    if (c.b) td.classList.add("b");
    if (c.l){
      var a = el("a", null, v || "open"); var tgt = S[c.l[0]]; if (c.c) a.style.color = c.c;
      a.href = "#sheet=" + encodeURIComponent(tgt.name) + "&row=" + c.l[1]; td.appendChild(a); return td;
    }
  }
  if (String(v).length > 48) td.classList.add("long");
  td.textContent = v; return td;
}
function visibleRows(s){
  var q = state.q.toLowerCase(), out = [];
  for (var r = 0; r < s.rows.length; r++){
    var row = s.rows[r];
    if (q){ var hit = false; for (var c = 0; c < row.length; c++) if (String(cv(row[c])).toLowerCase().indexOf(q) >= 0){ hit = true; break; }
      if (!hit) continue; }
    out.push(r);
  }
  if (s.data && state.sort >= 0){
    var k = state.sort, dir = state.dir;
    out.sort(function(a, b){
      var x = cv(s.rows[a][k]), y = cv(s.rows[b][k]); var nx = parseFloat(x), ny = parseFloat(y);
      if (!isNaN(nx) && !isNaN(ny) && String(nx) === String(x).trim() && String(ny) === String(y).trim()) return (nx - ny) * dir;
      return String(x).localeCompare(String(y), undefined, {numeric: true}) * dir;
    });
  }
  return out;
}
function groupOf(s, r){ for (var g = r; g >= 0; g--) if (!s.lvl[g]) return g; return 0; }
function render(){
  var s = S[state.i], box = $("sheet"); box.textContent = "";
  var head = el("div", "sheethead"), h2 = el("h2"), sw = el("span", "sw"); sw.style.background = s.tab;
  h2.appendChild(sw); h2.appendChild(el("span", null, s.name)); head.appendChild(h2);
  var rows = visibleRows(s);
  head.appendChild(el("span", "info", s.section + (s.data ? " - " + rows.length.toLocaleString() + " of " + dataRows(s).toLocaleString() + " rows" : "")));
  var tools = el("div", "tools");
  var nav = function(label, j){ var b = el("button", null, label); b.disabled = j < 0 || j >= S.length;
    b.onclick = function(){ location.hash = "#sheet=" + encodeURIComponent(S[j].name); }; return b; };
  if (s.data){
    var f = el("input"); f.type = "search"; f.placeholder = "Filter this sheet..."; f.value = state.q;
    f.oninput = function(){ state.q = f.value; state.page = 0; render(); var g = document.querySelector("#sheet input[type=search]"); g.focus(); g.setSelectionRange(g.value.length, g.value.length); };
    tools.appendChild(f);
    if (s.grouped){ var ex = el("button", null, Object.keys(state.open).length ? "Collapse all" : "Expand all"); ex.onclick = function(){ var all = Object.keys(state.open).length > 0;
      state.open = {}; if (!all) for (var r = 0; r < s.rows.length; r++) if (!s.lvl[r]) state.open[r] = 1; render(); }; tools.appendChild(ex); }
    var dl = el("button", null, "CSV"); dl.title = "Download the rows shown as CSV"; dl.onclick = function(){ download(s, rows); }; tools.appendChild(dl);
  }
  tools.appendChild(nav("< Previous", state.i - 1)); tools.appendChild(nav("Next >", state.i + 1));
  head.appendChild(tools); box.appendChild(head);
  if (D.meta.network && s.name === D.meta.network_sheet && $("network-tpl")){
    box.appendChild(document.importNode($("network-tpl").content, true));
    document.querySelectorAll("nav.side a.sheet").forEach(function(a){ a.classList.toggle("on", +a.dataset.i === state.i); });
    return;
  }
  var wrap = el("div", "wrap"), table = el("table", "grid" + (s.data ? " data" : " report"));
  if (s.data && s.header.length){
    var thead = el("thead"), tr = el("tr");
    s.header.forEach(function(h, k){ var th = el("th", null, h);
      if (state.sort === k) th.appendChild(el("span", "dir", state.dir > 0 ? "\u25B2" : "\u25BC"));
      th.onclick = function(){ if (state.sort === k) state.dir = -state.dir; else { state.sort = k; state.dir = 1; } state.page = 0; render(); };
      tr.appendChild(th); });
    thead.appendChild(tr); table.appendChild(thead);
  }
  var tb = el("tbody");
  var mc = 0; if (!s.data) s.rows.forEach(function(rw){ if (rw.length > mc) mc = rw.length; });
  var shown = rows;
  if (s.grouped && !state.q && state.sort < 0) shown = rows.filter(function(r){ return !s.lvl[r] || state.open[groupOf(s, r)]; });
  var start = s.data ? state.page * PAGE : 0, end = s.data ? Math.min(shown.length, start + PAGE) : shown.length;
  for (var n = start; n < end; n++){
    var r = shown[n], row = s.rows[r], tr2 = el("tr");
    if (!row.length){ tr2.className = "blank"; tr2.appendChild(el("td")); tb.appendChild(tr2); continue; }
    if (s.grouped && !s.lvl[r] && r + 1 < s.rows.length && s.lvl[r + 1]){
      tr2.classList.add("grp"); if (state.open[r]) tr2.classList.add("open");
      (function(rr){ tr2.onclick = function(ev){ if (ev.target.tagName === "A") return; if (state.open[rr]) delete state.open[rr]; else state.open[rr] = 1; render(); }; })(r);
    }
    if (s.num[r] === state.hitRow) tr2.classList.add("hit");
    var w = s.data ? Math.max(s.header.length, row.length) : row.length;
    for (var c = 0; c < w; c++) tr2.appendChild(cellNode(row[c], s));
    if (!s.data && w === 1 && mc > 1) tr2.firstChild.colSpan = mc;   // a one-line note spans the sheet, as merged in Excel
    tb.appendChild(tr2);
  }
  table.appendChild(tb); wrap.appendChild(table); box.appendChild(wrap);
  if (s.data && shown.length > PAGE){
    var pg = el("div", "pager"), pages = Math.ceil(shown.length / PAGE);
    var prev = el("button", null, "\u2039"); prev.disabled = state.page === 0; prev.onclick = function(){ state.page--; render(); };
    var next = el("button", null, "\u203A"); next.disabled = state.page >= pages - 1; next.onclick = function(){ state.page++; render(); };
    pg.appendChild(prev); pg.appendChild(el("span", null, "Page " + (state.page + 1) + " of " + pages)); pg.appendChild(next);
    box.appendChild(pg);
  }
  var hit = document.querySelector("tr.hit"); if (hit) hit.scrollIntoView({block: "center"});
  document.querySelectorAll("nav.side a.sheet").forEach(function(a){ a.classList.toggle("on", +a.dataset.i === state.i); });
}
function download(s, rows){
  var q = function(v){ v = String(v); if (/^[=+\-@\t\r]/.test(v)) v = "'" + v; return '"' + v.replace(/"/g, '""') + '"'; };
  var lines = [s.header.map(q).join(",")];
  rows.forEach(function(r){ lines.push(s.rows[r].map(function(c){ return q(cv(c)); }).join(",")); });
  var a = el("a"); a.href = URL.createObjectURL(new Blob([lines.join("\r\n")], {type: "text/csv"}));
  a.download = s.name.replace(/[^A-Za-z0-9 ._-]/g, "") + ".csv"; document.body.appendChild(a); a.click(); a.remove();
}
var pendingQ = "";
function showSheet(i, row){
  if (i !== state.i){ state = {i: i, q: "", sort: -1, dir: 1, page: 0, open: {}, hitRow: 0}; }
  if (pendingQ){ state.q = pendingQ; state.page = 0; pendingQ = ""; }
  state.hitRow = row || 0;
  var s = S[i];
  if (row){
    var r = s.num.indexOf(row);
    if (r < 0){ for (var k = 0; k < s.num.length; k++) if (s.num[k] >= row){ r = k; break; } }
    if (r >= 0){
      state.hitRow = s.num[r];
      if (s.grouped && s.lvl[r]) state.open[groupOf(s, r)] = 1;
      if (s.data){ state.q = ""; state.sort = -1;
        var shown = visibleRows(s); if (s.grouped) shown = shown.filter(function(x){ return !s.lvl[x] || state.open[groupOf(s, x)]; });
        var pos = shown.indexOf(r); state.page = pos < 0 ? 0 : Math.floor(pos / PAGE); }
    }
  }
  $("dash").classList.add("hidden"); $("sheet").classList.remove("hidden"); render();
  if (!row) window.scrollTo(0, 0);
}
function showNetworkOnly(){   // no Network diagram sheet in the workbook: show the diagrams on their own
  state.i = -1; var box = $("sheet"); box.textContent = "";
  var head = el("div", "sheethead"), h2 = el("h2"); h2.appendChild(el("span", null, "Network diagram")); head.appendChild(h2); box.appendChild(head);
  if ($("network-tpl")) box.appendChild(document.importNode($("network-tpl").content, true));
  $("dash").classList.add("hidden"); box.classList.remove("hidden"); window.scrollTo(0, 0);
  document.querySelectorAll("nav.side a.sheet").forEach(function(a){ a.classList.remove("on"); });
}
function route(){
  var h = decodeURIComponent(location.hash.slice(1)); $("results").classList.add("hidden");
  var m = /^sheet=(.*?)(?:&row=(\d+))?$/.exec(h);
  if (m && idx(m[1]) >= 0){ showSheet(idx(m[1]), m[2] ? +m[2] : 0); return; }
  if (D.meta.network && (h === "network" || (m && m[1] === D.meta.network_sheet))){
    if (idx(D.meta.network_sheet) >= 0) showSheet(idx(D.meta.network_sheet), 0); else showNetworkOnly();
    return;
  }
  state.i = -1; $("sheet").classList.add("hidden"); $("dash").classList.remove("hidden");
  document.querySelectorAll("nav.side a.sheet").forEach(function(a){ a.classList.remove("on"); });
}
window.addEventListener("hashchange", route);

// ---- search every sheet
var timer = null;
$("q").addEventListener("input", function(){ clearTimeout(timer); timer = setTimeout(globalSearch, 200); });
function globalSearch(){
  var q = $("q").value.trim().toLowerCase(), box = $("results"); box.textContent = "";
  if (q.length < 2){ box.classList.add("hidden"); return; }
  var total = 0, list = el("ul");
  S.forEach(function(s, i){
    var hits = 0, first = 0;
    for (var r = 0; r < s.rows.length; r++){ var row = s.rows[r];
      for (var c = 0; c < row.length; c++) if (String(cv(row[c])).toLowerCase().indexOf(q) >= 0){ hits++; if (!first) first = s.num[r]; break; } }
    if (!hits) return; total += hits;
    var li = el("li"), a = el("a", null, s.name);
    a.href = "#sheet=" + encodeURIComponent(s.name) + (s.data ? "" : "&row=" + first);
    a.onclick = function(){ if (s.data) pendingQ = $("q").value.trim(); };
    li.appendChild(a); li.appendChild(document.createTextNode(" - " + hits + " row" + (hits > 1 ? "s" : ""))); list.appendChild(li);
  });
  box.appendChild(el("strong", null, total ? total + " matching rows for \u201C" + $("q").value.trim() + "\u201D" : "No matches"));
  box.appendChild(list); box.classList.remove("hidden");
}
route();
})();
</script>
</body>
</html>
"""
