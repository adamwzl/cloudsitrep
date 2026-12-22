"""The fixed status rules behind the Briefing: one place, used by the Briefing, the Summary's rules note and the tests.

Every figure the Briefing shows gets one of three statuses from these rules (or none, when the figure is
only context). The verdict at the top of the Briefing is the worst status found. The rules look only at the
numbers in sitrep_summary(); nothing here reads AWS.
"""
from __future__ import annotations

ACT, WATCH, OK = "Act", "Watch", "OK"

# status -> (font colour, fill) for the Status cell; verdict word -> font colour
STATUS_STYLE = {ACT: ("C00000", "FFC7CE"), WATCH: ("9C5700", "FFEB9C"), OK: ("375623", "C6EFCE")}
VERDICT_COLOUR = {"Needs action": "C00000", "Watch": "9C5700", "Not fully checked": "9C5700", "On track": "375623"}


def _pos(v) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool) and v > 0


# (summary key, rule in plain words - {sla} and {soon} are filled in at run time, test on the summary dict)
ACT_RULES = (
    ("high", "Any High finding.", lambda n: _pos(n.get("high"))),
    ("kev_instances", "Any instance missing a patch for a known-exploited (CISA KEV) CVE.",
     lambda n: _pos(n.get("kev_instances"))),
    ("critical", "Any critical patch missing.", lambda n: _pos(n.get("critical"))),
    ("overdue_instances", "Any instance with a patch missing or failed for more than {sla} days.",
     lambda n: _pos(n.get("overdue_instances"))),
    ("eos_past", "Any resource past end of support.", lambda n: _pos(n.get("eos_past"))),
    ("not_managed", "Any running instance that Systems Manager does not manage.",
     lambda n: _pos(n.get("not_managed"))),
    ("unscheduled_gap", "Any instance with missing patches that no schedule will install.",
     lambda n: _pos(n.get("unscheduled_gap"))),
    ("compliance_pct", "Patch compliance cannot be stated (no patch scan data) while instances are in patch scope.",
     lambda n: "compliance_pct" in n and n["compliance_pct"] is None and _pos(n.get("in_scope"))),
    ("disks_critical", "Any EC2 disk {disk_crit}% or more full (a server stops working when its disk fills).",
     lambda n: _pos(n.get("disks_critical"))),
    ("status", "The scan is not Complete (some data could not be read).",
     lambda n: n.get("status", "Complete") != "Complete"),
)
WATCH_RULES = (
    ("medium", "Any Medium finding.", lambda n: _pos(n.get("medium"))),
    ("eos_soon", "Any resource whose support ends within {soon} days.", lambda n: _pos(n.get("eos_soon"))),
    ("zombies", "Any red zombie instance, idle every day for {zombie_red} days (a cost, not a risk). Yellow ones, low use "
     "on {zombie_low} or more of the last {zombie} days, are listed but don't change the status: a quiet weekend "
     "is enough to meet that rule.",
     lambda n: _pos(n.get("zombies_red"))),
    ("disks_warning", "Any EC2 disk {disk_warn}% or more full.", lambda n: _pos(n.get("disks_warning"))),
    ("compliance_pct", "Patch compliance below 100%.",
     lambda n: isinstance(n.get("compliance_pct"), (int, float)) and n["compliance_pct"] < 100),
)
# keys that get a status at all; the rest (low findings, instances in scope, accounts, every cost figure) are context
STATUS_KEYS = ("high", "medium", "compliance_pct", "critical", "kev_instances", "overdue_instances",
               "unscheduled_gap", "not_managed", "eos_past", "eos_soon", "zombies", "disks_critical",
               "disks_warning", "status")


def figure_text(now: dict, key: str, shown) -> str:
    """A figure's value as printed. now["cov_<key>"] is set when its sources weren't fully read: 0 = nothing was
    read, 1 = some (the number is a minimum)."""
    how = now.get(f"cov_{key}")
    if how is None:
        return shown
    if not how:
        return "not checked"
    if now.get(key, shown) is None:
        return "n/a"
    return f"{shown} of what was read" if key == "compliance_pct" else f"at least {shown}"


def figure_status(key: str, now: dict) -> str:
    """'Act', 'Watch', 'OK', or '' for a figure that carries no status. A figure that wasn't fully read is never
    OK: it is graded only when what was read already breaks a rule."""
    for k, _, test in ACT_RULES:
        if k == key and test(now):
            return ACT
    for k, _, test in WATCH_RULES:
        if k == key and test(now):
            return WATCH
    return OK if key in STATUS_KEYS and f"cov_{key}" not in now else ""


def overall_status(now: dict) -> str:
    """The verdict word: 'Needs action' if any rule says Act, 'Watch' if any says Watch, else 'On track', or
    'Not fully checked' when a figure with a status wasn't fully read."""
    found = {figure_status(k, now) for k in STATUS_KEYS}
    unread = any(f"cov_{k}" in now for k in STATUS_KEYS)
    return ("Needs action" if ACT in found else "Watch" if WATCH in found
            else "Not fully checked" if unread else "On track")


def rule_lines() -> list[tuple[str, str]]:
    """[(status, rule in plain words)], for the Summary: every Act rule, every Watch rule, then OK."""
    from .lifecycle import SOON_DAYS
    from .patching import PATCH_SLA_DAYS
    from .collectors.zombie import RED_DAYS, ZOMBIE_DAYS, ZOMBIE_LOW_DAYS
    from .collectors.diskspace import CRIT_PCT, WARN_PCT
    fill = {"sla": PATCH_SLA_DAYS, "soon": SOON_DAYS, "zombie": ZOMBIE_DAYS, "zombie_low": ZOMBIE_LOW_DAYS,
            "zombie_red": RED_DAYS, "disk_crit": CRIT_PCT, "disk_warn": WARN_PCT}
    out = [(ACT, text.format(**fill)) for _, text, _ in ACT_RULES]
    out += [(WATCH, text.format(**fill)) for _, text, _ in WATCH_RULES]
    out.append((OK, "None of the above."))
    return out
