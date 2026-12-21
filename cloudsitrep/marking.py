"""Handling markings for the reports.

* GovCloud -> "CUI". AWS GovCloud (US) is for unclassified workloads only (up to FedRAMP High and
  DoD Impact Level 5), and an inventory of a GovCloud environment is handled as Controlled
  Unclassified Information. --organization becomes the "Controlled by" line, and --cui-designation
  sets the whole designation indicator. Markings that name a national security classification
  level (CONFIDENTIAL, SECRET, TOP SECRET) are refused in GovCloud: nothing classified belongs there.
* Commercial -> "FOR INTERNAL USE ONLY"; CUI is the operator's choice (--marking CUI, or CUI in the
  menu's classification question), because a commercial account holds CUI only when the
  organization's own program says so.
* China -> a neutral handling banner, "COMPANY CONFIDENTIAL" (or "<ORGANIZATION> CONFIDENTIAL").
* Any other partition (for example aws-iso / aws-iso-b) -> no default. The operator must give the
  marking with --marking, because only they know the correct classification banner.

`--marking "TEXT"` sets any banner; `--marking none` turns marking off.
"""
from __future__ import annotations

import os
import re

NEUTRAL = "COMPANY CONFIDENTIAL"
INTERNAL = "FOR INTERNAL USE ONLY"
DEFAULTS = {"aws-us-gov": "CUI", "aws": INTERNAL, "aws-cn": NEUTRAL}
UNCLASSIFIED_ONLY = ("aws-us-gov",)   # partitions that may not carry a classification level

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


class MarkingNotAllowed(MarkingRequired):
    """A classification level on a partition that only holds unclassified workloads."""


_CLASSIFIED = re.compile(r"\b(CONFIDENTIAL|SECRET)\b")   # TOP SECRET contains SECRET


def _check_allowed(partition: str, text: str) -> str:
    if partition in UNCLASSIFIED_ONLY and _CLASSIFIED.search(text.upper()):
        raise MarkingNotAllowed(
            f"marking {text!r} names a classification level, and AWS GovCloud (US) holds only unclassified "
            "workloads (up to FedRAMP High and DoD Impact Level 5). GovCloud reports are marked CUI by "
            "default; use --marking CUI, another unclassified marking, or none")
    return text


def clean_org(name: str | None) -> str:
    """Organization name as it goes on a banner: printable, single line, at most 60 characters."""
    text = " ".join("".join(ch for ch in (name or "") if ch.isprintable()).split())
    return text[:60].upper()


def resolve(partition: str, override: str | None = None, organization: str | None = None) -> str:
    """The banner for this partition, or the operator's override ('' = unmarked).

    GovCloud defaults to CUI and refuses classification levels (MarkingNotAllowed). With an organization
    name, the neutral China banner names it ("ACME CORP CONFIDENTIAL"); FOR INTERNAL USE ONLY and CUI
    are never renamed (for CUI the organization goes in the designation line)."""
    override = override if override is not None else os.environ.get("CLOUDSITREP_MARKING")
    if override is not None and override.strip():
        text = override.strip()
        return "" if text.lower() == "none" else _check_allowed(partition, text.upper())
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


HEADER_MAX = 255   # Excel's limit for one header/footer section


def header_text(marking: str) -> str:
    """The banner as print header/footer text: '&' starts a code there (&T time, &P page...), so it is doubled;
    the result is cut to Excel's 255-character limit without splitting a '&&' pair."""
    text = " ".join(str(marking).split()).replace("&", "&&")
    if len(text) > HEADER_MAX:
        text = text[:HEADER_MAX]
        trailing = len(text) - len(text.rstrip("&"))
        if trailing % 2:
            text = text[:-1]
    return text


def apply_print_marking(wb, marking: str) -> None:
    """Banner at the top and bottom of every printed page of every sheet."""
    if not marking:
        return
    marking = header_text(marking)
    for ws in wb.worksheets:
        for hf in (ws.oddHeader, ws.oddFooter, ws.evenHeader, ws.evenFooter, ws.firstHeader, ws.firstFooter):
            hf.center.text = marking
            hf.center.size = 12
            hf.center.font = "Calibri,Bold"
            hf.center.color = "C00000"


def cui_hint(partition: str, marking: str) -> str:
    """A one-line reminder for GovCloud runs that are not marked CUI (the operator decides)."""
    if partition == "aws-us-gov" and marking != "CUI":
        return ("Report marked " + (marking or "with no banner") + ". GovCloud reports are CUI by default; "
                "leave --marking out (or give --marking CUI) to mark it CUI.")
    return ""
