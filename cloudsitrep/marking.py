"""Handling markings for the reports.

Whether information is CUI is the information owner's decision, based on what it is, not on the
AWS partition it was read from: GovCloud also hosts non-government workloads, and a federal system
in a commercial region can produce CUI. So the partition never chooses CUI.

* Commercial -> "FOR INTERNAL USE ONLY". GovCloud and China -> a neutral handling banner,
  "COMPANY CONFIDENTIAL" (or "<ORGANIZATION> CONFIDENTIAL"). The bare word CONFIDENTIAL is
  deliberately not used: in U.S. government use it is a national security classification level.
* CUI is an explicit operator choice: --marking CUI (plus --cui-designation), or CUI in the menu's
  classification question. A CUI banner on information that isn't CUI is itself a marking error.
  The menu offers commercial accounts INTERNAL USE ONLY or CUI, and GovCloud accounts CUI or
  CONFIDENTIAL (company-named); --marking still takes any text.
* Any other partition (for example aws-iso / aws-iso-b) -> no default. The operator must give the
  marking with --marking, because only they know the correct classification banner.

`--marking "TEXT"` sets any banner; `--marking none` turns marking off.
"""
from __future__ import annotations

import os

NEUTRAL = "COMPANY CONFIDENTIAL"
INTERNAL = "FOR INTERNAL USE ONLY"
DEFAULTS = {"aws-us-gov": NEUTRAL, "aws": INTERNAL, "aws-cn": NEUTRAL}

HANDLING = {
    INTERNAL: "For internal use only. Describes the organization's AWS environment; do not share "
              "outside the organization.",
    "CUI": "Controlled Unclassified Information. Handle, store and share according to your "
           "organization's CUI program; do not post to public sites.",
    "COMPANY CONFIDENTIAL": "Internal use only. Describes the organization's AWS environment; "
                            "share only with people who need it.",
}


class MarkingRequired(ValueError):
    pass


def clean_org(name: str | None) -> str:
    """Organization name as it goes on a banner: printable, single line, at most 60 characters."""
    text = " ".join("".join(ch for ch in (name or "") if ch.isprintable()).split())
    return text[:60].upper()


def resolve(partition: str, override: str | None = None, organization: str | None = None) -> str:
    """The banner for this partition, or the operator's override ('' = unmarked).

    With an organization name, the neutral banner (GovCloud, China) names it: "ACME CORP CONFIDENTIAL"
    instead of "COMPANY CONFIDENTIAL"; the commercial FOR INTERNAL USE ONLY never takes a name. CUI is
    only ever the operator's choice and is never renamed (the
    organization goes in the designation line)."""
    override = override if override is not None else os.environ.get("CLOUDSITREP_MARKING")
    if override is not None and override.strip():
        text = override.strip()
        return "" if text.lower() == "none" else text.upper()
    if partition in DEFAULTS:
        org = clean_org(organization if organization is not None else os.environ.get("CLOUDSITREP_ORGANIZATION"))
        if org and DEFAULTS[partition] == NEUTRAL:
            return f"{org} CONFIDENTIAL"
        return DEFAULTS[partition]
    raise MarkingRequired(f"partition {partition!r} has no default marking; give the correct "
                          "classification banner with --marking (or CLOUDSITREP_MARKING)")


def handling_note(marking: str) -> str:
    if not marking:
        return ""
    if marking.endswith(" CONFIDENTIAL") and marking not in HANDLING:
        return HANDLING["COMPANY CONFIDENTIAL"]
    return HANDLING.get(marking, "Handle according to the marking above.")


def apply_print_marking(wb, marking: str) -> None:
    """Banner at the top and bottom of every printed page of every sheet."""
    if not marking:
        return
    for ws in wb.worksheets:
        for hf in (ws.oddHeader, ws.oddFooter, ws.evenHeader, ws.evenFooter, ws.firstHeader, ws.firstFooter):
            hf.center.text = marking
            hf.center.size = 12
            hf.center.font = "Calibri,Bold"
            hf.center.color = "C00000"


def cui_hint(partition: str, marking: str) -> str:
    """A one-line reminder for GovCloud runs that are not marked CUI (the operator decides)."""
    if partition == "aws-us-gov" and marking and marking != "CUI":
        return ("Report marked " + marking + ". If this inventory is CUI, re-run with --marking CUI "
                "(and --cui-designation).")
    return ""
