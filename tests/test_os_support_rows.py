"""The bundled os_support.csv rows must be matched by realistic EC2 (SSM/AMI) and WorkSpaces OS strings."""
import datetime as dt

import pytest

from cloudsitrep.collectors.endusers import WORKSPACE_OS
from cloudsitrep.osinfo import load_support_table, normalize, support_status

TABLE = load_support_table()
D = dt.date(2026, 12, 16)

# (EC2 platform name, version) -> expected os column value
EC2 = [
    ("Microsoft Windows Server 2019 Datacenter", "10.0.17763", "Windows Server 2019"),
    ("Microsoft Windows Server 2022 Datacenter", "10.0.20348", "Windows Server 2022"),
    ("Microsoft Windows Server 2025 Datacenter", "10.0.26100", "Windows Server 2025"),
    ("Red Hat Enterprise Linux Server", "8.10", "RHEL 8"),
    ("Red Hat Enterprise Linux", "9.4", "RHEL 9"),
    ("Red Hat Enterprise Linux", "10.0", "RHEL 10"),
    ("Amazon Linux", "2023", "Amazon Linux 2023"),
    ("Ubuntu", "24.04", "Ubuntu 24.04"),
    ("AlmaLinux", "9.4", "AlmaLinux 9"),
    ("SLES", "12.5", None),   # SSM reports 12.5; no SP, so no SLES 12 flag expected from this string
    ("SUSE Linux Enterprise Server 12 SP5", "", "SLES 12"),
]
WS = {"WINDOWS_10": "Windows 10", "WINDOWS_SERVER_2019": "Windows Server 2019",
      "WINDOWS_SERVER_2022": "Windows Server 2022", "WINDOWS_SERVER_2025": "Windows Server 2025",
      "RHEL_8": "RHEL 8", "RHEL_9": "RHEL 9", "RHEL_10": "RHEL 10", "UBUNTU_24_04": "Ubuntu 24.04"}

STATUS = {   # os -> (status as of D)
    "Windows 10": "End of support (all editions; ESU is paid and optional) (2025-10-14)",
    "Windows Server 2019": "",
    "Windows Server 2022": "",
    "Windows Server 2025": "",
    "RHEL 8": "", "RHEL 9": "", "RHEL 10": "",
    "Amazon Linux 2023": "", "Ubuntu 24.04": "",
    "AlmaLinux 8": "", "AlmaLinux 9": "", "AlmaLinux 10": "",
    "SLES 12": "End of general support (LTSS available until 2027-10-31) (2024-10-31)",
}


@pytest.mark.parametrize("text,version,expected", EC2)
def test_ec2_strings_map_to_rows(text, version, expected):
    name, _ = normalize(text, version)
    if expected is None:
        pytest.skip("SSM gives no SP for this string")
    assert name == expected
    assert any(r["os"] == name for r in TABLE)


@pytest.mark.parametrize("enum,name", sorted(WS.items()))
def test_workspaces_names_map_to_rows(enum, name):
    assert WORKSPACE_OS[enum] == name
    assert any(r["os"] == name for r in TABLE)


@pytest.mark.parametrize("os_name,expected", sorted(STATUS.items()))
def test_status_as_of_fixed_date(os_name, expected):
    assert support_status(os_name, today=D, table=TABLE) == expected


def test_status_flips_inside_warning_window():
    assert support_status("RHEL 8", today=dt.date(2029, 1, 1), table=TABLE) == "Support ends 2029-05-31"
    assert support_status("RHEL 8", today=dt.date(2029, 6, 1), table=TABLE).startswith("End of maintenance")


def test_no_undated_windows_11_row():
    # WorkSpaces reports WINDOWS_11 with no feature version, and Windows 11 support differs per version
    assert not any(r["os"] == "Windows 11" for r in TABLE)


def test_new_rows_have_sources_and_dates():
    for r in TABLE:
        assert r["source"].startswith("https://") and r["checked"]
        dt.date.fromisoformat(r["support_ends"])
