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

# Releases past the end of their vendor's standard/extended support.
END_OF_SUPPORT = {
    "Windows Server 2003": "End of support", "Windows Server 2008": "End of support",
    "Windows Server 2008 R2": "End of support", "Windows Server 2012": "End of support",
    "Windows Server 2012 R2": "End of support",
    "Windows Server 2016": "Extended support ends 2027-01-12",
    "RHEL 5": "End of support", "RHEL 6": "End of maintenance (ELS only)",
    "RHEL 7": "End of maintenance (ELS only)",
    "CentOS 6": "End of life", "CentOS 7": "End of life", "CentOS 8": "End of life",
    "Amazon Linux 1": "End of support",
    "Ubuntu 14.04": "End of standard support", "Ubuntu 16.04": "End of standard support",
    "Ubuntu 18.04": "End of standard support", "Ubuntu 20.04": "End of standard support",
}

_PATTERNS: list[tuple[re.Pattern, callable]] = [
    (re.compile(r"windows[\s_-]*server[\s_-]*(20\d\d)(?:[\s_-]*(r2))?"),
     lambda m: (f"Windows Server {m[1]}{' R2' if m[2] else ''}", None)),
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
    (re.compile(r"(?:sles|suse\s*linux\s*enterprise\s*server)[\s_-]*(\d{2})(?:[\s_-]*sp(\d))?"),
     lambda m: (f"SLES {m[1]}", f"{m[1]} SP{m[2]}" if m[2] else m[1])),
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
        "OSSupport": END_OF_SUPPORT.get(base, ""),
        "OSSource": source,
        "OSDetail": detail,
        "SSMAgent": agent,
    }
