"""Work out an EC2 instance's operating system and version.

Sources, best first:
  1. SSM agent inventory (DescribeInstanceInformation) - what is actually installed,
     including in-place upgrades.
  2. The launch AMI's name/description (DescribeImages) - e.g.
     "Windows_Server-2016-English-Full-Base-..." or "RHEL-7.9_HVM-...".
  3. EC2 PlatformDetails - family only ("Red Hat Enterprise Linux", "Windows").
"""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from .util import paginate

# Windows Server build number -> release (SSM reports e.g. 10.0.14393).
WINDOWS_BUILDS = {
    "6.0.6": "2008", "6.1.7": "2008 R2", "6.2.9": "2012", "6.3.9": "2012 R2",
    "10.0.14393": "2016", "10.0.17763": "2019", "10.0.20348": "2022", "10.0.26100": "2025",
}

# End-of-support dates live in a dated reference file with a source per row
# (cloudsitrep/data/os_support.csv), never hard-coded. Point CLOUDSITREP_OS_SUPPORT_CSV at your
# own copy to update it without a new release. Versions not listed get no flag.
WARN_DAYS = 365   # flag releases whose support ends within this many days


class TableUnavailable(RuntimeError):
    """A bundled support table (or its override) is missing or damaged."""


def load_support_table(path: str | None = None) -> list[dict]:
    import csv
    import datetime as dt
    import os
    from pathlib import Path
    src = path or os.environ.get("CLOUDSITREP_OS_SUPPORT_CSV") or str(Path(__file__).parent / "data" / "os_support.csv")
    try:
        with open(src, newline="", encoding="utf-8") as fh:
            rows = list(csv.DictReader(fh))
        if not rows:
            raise ValueError("no rows")
        for r in rows:
            if not r.get("os") or r.get("meaning") is None:
                raise ValueError("a row has no os or meaning")
            dt.date.fromisoformat(r.get("support_ends") or "")
    except (OSError, ValueError, csv.Error) as exc:
        raise TableUnavailable(f"{src} could not be read ({exc})") from exc
    return rows


def support_status(os_name: str, today=None, table: list[dict] | None = None) -> str:
    """'' if supported/unknown; otherwise e.g. 'End of support (2026-06-30)' or 'Support ends 2027-01-12'."""
    import datetime as dt
    today = today or dt.date.today()
    for row in table if table is not None else _TABLE:
        if row["os"] == os_name:
            ends = dt.date.fromisoformat(row["support_ends"])
            if today > ends:
                return f"{row['meaning']} ({row['support_ends']})"
            if (ends - today).days <= WARN_DAYS:
                return f"Support ends {row['support_ends']}"
            return ""
    return ""


def support_ends(os_name: str, table: list[dict] | None = None):
    """The date vendor support ends for this OS (a date), or None if the OS is unknown or not in the table."""
    import datetime as dt
    base = re.sub(r"\s*\(version unknown\)$", "", str(os_name or "")).strip()
    for row in table if table is not None else _TABLE:
        if row["os"] == base:
            try:
                return dt.date.fromisoformat(row["support_ends"])
            except ValueError:
                return None
    return None


def support_table_as_of(table: list[dict] | None = None) -> str:
    rows = table if table is not None else _TABLE
    return max((r.get("checked", "") for r in rows), default="")


try:
    _TABLE = load_support_table()
except TableUnavailable:   # no flags rather than a crash; lifecycle.check_tables records it
    _TABLE = []

# Windows 11 build -> feature version. SSM reports the build as PlatformVersion (10.0.22631);
# Microsoft's Windows 11 release information page maps build to version. Support ends per version.
WINDOWS_11_BUILDS = {"22621": "22H2", "22631": "23H2", "26100": "24H2", "26200": "25H2"}


def _windows_client(m) -> tuple[str, None]:
    """Windows 10/11 client. LTSC/IoT have their own lifecycle, so they never take the plain row.
    Windows 11 is only dated when the string carries a build we can map to a feature version."""
    text = m.string
    major = m[1]
    if re.search(r"ltsc|ltsb|\biot\b", text):
        return f"Windows {major} LTSC", None
    if major == "11":
        b = re.search(r"\b10\.0\.(\d{5})\b", text)
        ver = WINDOWS_11_BUILDS.get(b[1]) if b else None
        return (f"Windows 11 {ver}" if ver else "Windows 11"), None
    return "Windows 10", None


def _sles(m) -> tuple[str, str]:
    """SLES 12 keeps one row; SLES 15 support is per service pack (SSM reports 15.6 = SP6)."""
    major = m[1]
    sp = m[2] or m[3]
    if major == "15" and sp and sp != "0":
        return f"SLES 15 SP{sp}", f"15.{sp}"
    return f"SLES {major}", f"{major}.{sp}" if sp else major


_PATTERNS: list[tuple[re.Pattern, callable]] = [
    (re.compile(r"windows[\s_-]*server[\s_-]*(20\d\d)(?:[\s_-]*(r2))?"),
     lambda m: (f"Windows Server {m[1]}{' R2' if m[2] else ''}", None)),
    # Client Windows: never when "server" appears, and "windows 10.0.x" (a build number) is not Windows 10.
    (re.compile(r"^(?!.*server).*?windows[\s_-]*(10|11)(?![.\d])"), _windows_client),
    (re.compile(r"(?:\brhel|red\s*hat\s*enterprise\s*linux(?:\s*server)?)[\s_-]*(\d{1,2})(?:\.(\d{1,2}))?"),
     lambda m: (f"RHEL {m[1]}", f"{m[1]}.{m[2]}" if m[2] else m[1])),
    (re.compile(r"(?:amazon\s*linux\s*2023|\bal2023)"), lambda m: ("Amazon Linux 2023", None)),
    (re.compile(r"(?:amazon\s*linux\s*2\b|\bamzn2)"), lambda m: ("Amazon Linux 2", None)),
    (re.compile(r"(?:amazon\s*linux\s*ami|amzn-ami|amazon\s*linux\s*20\d\d\.\d\d)"),
     lambda m: ("Amazon Linux 1", None)),
    (re.compile(r"ubuntu[^0-9]{0,40}(\d\d\.\d\d)"), lambda m: (f"Ubuntu {m[1]}", m[1])),
    (re.compile(r"centos[^0-9]{0,20}(\d{1,2})(?:\.(\d{1,2}))?"),
     lambda m: (f"CentOS {m[1]}", f"{m[1]}.{m[2]}" if m[2] else m[1])),
    (re.compile(r"rocky[^0-9]{0,20}(\d{1,2})(?:\.(\d{1,2}))?"),
     lambda m: (f"Rocky Linux {m[1]}", f"{m[1]}.{m[2]}" if m[2] else m[1])),
    (re.compile(r"alma[^0-9]{0,20}(\d{1,2})(?:\.(\d{1,2}))?"),
     lambda m: (f"AlmaLinux {m[1]}", f"{m[1]}.{m[2]}" if m[2] else m[1])),
    (re.compile(r"oracle\s*linux[^0-9]{0,20}(\d{1,2})(?:\.(\d{1,2}))?"),
     lambda m: (f"Oracle Linux {m[1]}", f"{m[1]}.{m[2]}" if m[2] else m[1])),
    (re.compile(r"(?:sles|suse\s*linux\s*enterprise\s*server)[\s_-]*(\d{2})(?:[\s_-]*sp(\d)|\.(\d))?"), _sles),
    (re.compile(r"debian[^0-9]{0,20}(\d{1,2})"), lambda m: (f"Debian {m[1]}", m[1])),
]


def normalize(text: str, version: str = "") -> tuple[str, str]:
    """Return (friendly OS name, version) from free text such as an AMI or SSM platform name."""
    t = f"{text} {version}".lower()
    for pat, build in _PATTERNS:
        m = pat.search(t)
        if m:
            name, ver = build(m)
            return name, version or ver or ""
    if "windows" in t:
        for prefix, rel in WINDOWS_BUILDS.items():
            if version.startswith(prefix):
                return f"Windows Server {rel}", version
    return "", version


def ssm_inventory(ctx) -> tuple[dict[str, dict], str]:
    """InstanceId -> SSM platform info for this region, plus an error note if SSM was unreadable."""
    try:
        items = paginate(ctx.client("ssm"), "describe_instance_information", "InstanceInformationList")
        return {i["InstanceId"]: i for i in items if i.get("InstanceId", "").startswith("i-")}, ""
    except Exception as exc:  # noqa: BLE001 - OS lookup must never break the EC2 inventory
        code = exc.response.get("Error", {}).get("Code") if isinstance(exc, ClientError) else None
        return {}, code or type(exc).__name__


def ami_details(ec2, image_ids: set[str], ctx=None) -> dict[str, dict]:
    """ImageId -> image, for every AMI still visible (deregistered ones are simply missing)."""
    found: dict[str, dict] = {}
    ids = sorted(i for i in image_ids if i)
    for i in range(0, len(ids), 200):
        chunk = ids[i:i + 200]
        kwargs = {"Filters": [{"Name": "image-id", "Values": chunk}]}
        try:
            imgs = ec2.describe_images(IncludeDeprecated=True, **kwargs)["Images"]
        except Exception:  # noqa: BLE001 - e.g. older APIs without IncludeDeprecated
            try:
                imgs = ec2.describe_images(**kwargs)["Images"]
            except Exception as exc:  # noqa: BLE001 - recorded; those instances fall back to platform-only OS info
                if ctx is not None:
                    ctx.note(type(exc).__name__, f"ec2:DescribeImages failed for {len(chunk)} AMIs: {exc}")
                continue
        for img in imgs:
            found[img["ImageId"]] = img
    return found


def classify(instance: dict, ssm: dict | None, ami: dict | None, ssm_note: str = "") -> dict:
    """Columns describing the OS of one instance."""
    platform = instance.get("PlatformDetails") or instance.get("Platform") or ""
    name = version = detail = source = ""

    if ssm and ssm.get("PlatformName"):
        detail = f"{ssm.get('PlatformName', '')} {ssm.get('PlatformVersion', '')}".strip()
        name, version = normalize(ssm.get("PlatformName", ""), ssm.get("PlatformVersion", ""))
        source = "SSM agent"
    if not name and ami:
        ami_text = f"{ami.get('Name', '')} {ami.get('Description', '')}"
        name, version = normalize(ami_text)
        if name:
            detail = detail or ami.get("Name", "")
            source = "AMI name (OS at launch)"
    if not name:
        fam = platform.lower()
        if "red hat" in fam:
            name = "RHEL (version unknown)"
        elif "windows" in fam:
            name = "Windows (version unknown)"
        elif "suse" in fam:
            name = "SLES (version unknown)"
        elif "ubuntu" in fam:
            name = "Ubuntu (version unknown)"
        else:
            name = "Linux/UNIX (version unknown)" if platform else "Unknown"
        detail = detail or (ami.get("Name", "") if ami else "AMI no longer available")
        source = "EC2 platform only"

    if ssm:
        agent = ssm.get("PingStatus", "")
    elif ssm_note:
        agent = f"<{ssm_note}>"
    else:
        agent = "Not managed"
    base = re.sub(r"\s*\(version unknown\)$", "", name)
    return {
        "OS": name,
        "OSVersion": version,
        "OSSupport": support_status(base),
        "OSSource": source,
        "OSDetail": detail,
        "SSMAgent": agent,
    }
