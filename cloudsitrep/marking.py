"""Handling markings for the reports.

A sitrep describes a whole environment, so every report is marked:

* AWS GovCloud (US)  -> "CUI" (Controlled Unclassified Information banner, DoDI 5200.48 style).
* AWS commercial     -> "COMPANY CONFIDENTIAL". The bare word CONFIDENTIAL is deliberately not used:
                        in U.S. government use it is a national security classification level.
* Any other partition (for example aws-iso / aws-iso-b) -> no default. The operator must give the
  marking with --marking, because only they know the correct classification banner.

`--marking "TEXT"` overrides the default; `--marking none` turns marking off.
"""
from __future__ import annotations

import os

DEFAULTS = {"aws-us-gov": "CUI", "aws": "COMPANY CONFIDENTIAL", "aws-cn": "COMPANY CONFIDENTIAL"}

HANDLING = {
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

    With an organization name, the commercial banner names it: "ACME CORP CONFIDENTIAL" instead of
    "COMPANY CONFIDENTIAL". CUI is never renamed (the organization goes in the designation line)."""
    override = override if override is not None else os.environ.get("CLOUDSITREP_MARKING")
    if override is not None and override.strip():
        text = override.strip()
        return "" if text.lower() == "none" else text.upper()
    if partition in DEFAULTS:
        org = clean_org(organization if organization is not None else os.environ.get("CLOUDSITREP_ORGANIZATION"))
        if org and DEFAULTS[partition] == "COMPANY CONFIDENTIAL":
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
