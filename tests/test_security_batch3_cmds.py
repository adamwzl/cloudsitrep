"""Security hardening, batch 3: copy-paste commands (bash only), Jira markup, print header, combine marking."""
import copy
import csv

import pytest

from cloudsitrep import tickets
from cloudsitrep.marking import HEADER_MAX, MarkingNotAllowed, apply_print_marking, header_text
from cloudsitrep.opschecks import OpsFinding

REGION = "us-east-1"
EVIL = ["x\u2019; Write-Output INJECTED #", "x&echo INJECTED&", "x\u2018y", "a b", "x$(id)", "x\ny"]


def _cmd(ids, check="Patched but reboot pending", region=REGION, raw=False):
    return tickets.command_for(check, "EC2 Instance", ids, region, raw=raw)


# ---- 1. flagged commands ----------------------------------------------------------------------------

@pytest.mark.parametrize("name", EVIL)
def test_special_name_command_is_commented_out(name):
    cmd = _cmd([name])
    lines = cmd.split("\n")
    assert len(lines) == 1 and lines[0].startswith("# check first: a name has special characters - bash only: ")
    assert "\x02" not in cmd and "\x03" not in cmd


def test_plain_ids_are_unchanged():
    assert _cmd(["i-0abc123", "i-0def456"]) == (
        "aws ec2 reboot-instances --instance-ids i-0abc123 i-0def456 --region us-east-1")
    assert _cmd(["i-0abc123"], raw=True) == _cmd(["i-0abc123"])


def test_raw_command_is_still_the_bash_quoted_command():
    import shlex
    name = "x\u2019; Write-Output INJECTED #"
    raw = _cmd([name], raw=True)
    assert raw.startswith("aws ec2 reboot-instances") and shlex.split(raw)[4] == name


def test_only_the_line_with_the_value_is_flagged():
    from cloudsitrep.cost import _co_fix
    out = _co_fix({"ResourceType": "EC2 Instance", "ResourceId": "i-1&x", "Region": REGION, "Recommended": "m5.large"})
    lines = out.split("\n")
    assert lines[0].startswith("# needs a stop/start")
    assert lines[1].startswith("# check first:") and "&x" in lines[1]      # one line: stop, wait, change, start
    assert all(ln.startswith("#") for ln in lines)


def test_cost_fix_flags_special_volume_id():
    from cloudsitrep.cost import _q
    assert tickets.flag_commands(f"aws ec2 x {_q('vol-1')}") == "aws ec2 x vol-1"
    assert tickets.flag_commands(f"aws ec2 x {_q('vol&1')}").startswith("# check first:")


def test_control_characters_in_a_flagged_line_are_escaped():
    out = _cmd(["a\u2028b\x85c"])
    assert "\u2028" not in out and "\x85" not in out and "\\u2028" in out


def test_morechecks_prose_never_carries_a_quoted_special_value():
    assert tickets.q_text("i-0abc") == "i-0abc"
    assert "INJECTED" not in tickets.q_text("x\u2019; Write-Output INJECTED #")


def _finding(name):
    f = OpsFinding("111111111111", "Patching", "High", "Patched but reboot pending", "EC2 Instance", name, "n",
                   REGION, "d", "a")
    f.finding_id, f.first_seen, f.due, f.due_basis = "CS-0123456789", "2026-01-01", "2026-02-01", "basis"
    f.fix = tickets.command_for(f.check, f.resource_type, [name], REGION)
    return f


def test_fix_rows_flag_the_command_but_keep_raw_for_the_script(tmp_path):
    f = _finding("x&echo INJECTED&")
    rows = tickets.fix_command_rows([f])
    assert rows[0]["Command"].startswith("# check first:")
    assert "&echo INJECTED&" in rows[0]["_raw"] and not rows[0]["_raw"].startswith("#")
    from cloudsitrep.fixscript import write_fix_script
    sh = write_fix_script(rows, tmp_path / "f.sh", "t", risk="review").read_text(encoding="utf-8")
    assert "reboot-instances" in sh and "INJECTED" in sh      # the bash script still runs it, quoted for bash


# ---- 2. bash-only header ----------------------------------------------------------------------------

def test_txt_has_bash_only_header(tmp_path):
    txt = tickets.write_fix_commands_txt([], tmp_path / "f.txt", "T").read_text(encoding="utf-8")
    assert "bash" in txt.splitlines()[1].lower() and "PowerShell" in txt and "cmd.exe" in txt


def test_sheet_has_bash_only_header():
    from openpyxl import Workbook
    from cloudsitrep.fixsheets import write_fix_commands
    from cloudsitrep.xlsxutil import SheetKit
    wb = Workbook()
    write_fix_commands(wb, ([_finding("i-0abc")], []), SheetKit())
    sh = wb["Fix Commands"]
    text = " ".join(str(c.value) for r in sh.iter_rows() for c in r if c.value)
    assert sh["H1"].value == tickets.BASH_ONLY and "PowerShell" in sh["H1"].value
    assert text.count("PowerShell") == 2     # top line and the note under the table


# ---- 3. Jira ------------------------------------------------------------------------------------------

def test_jira_description_escapes_wiki_markup():
    f = _finding("i-1")
    f.name = "[Re-authenticate|https://evil] !https://host/x.png! {color:red}x{color} *b* _i_"
    f.detail, f.action = "see [a|b] and !img.png!", "{code}x{code}"
    d = tickets._description(f, jira=True)
    for raw in ("[Re-authenticate|", "!https://host/x.png!", "{color:red}", "*b*", "[a|b]", "!img.png!"):
        assert raw not in d
    assert "\\[Re" in d and "\\!https://host/x.png\\!" in d and "\\{color:red\\}" in d
    assert "[Re-authenticate|" in tickets._description(f)   # ServiceNow: as is


def test_jira_fix_command_is_a_literal_block():
    f = _finding("i-1")
    f.fix = "aws x {noformat}"
    d = tickets._description(f, jira=True)
    assert "{noformat}\naws x { noformat}\n{noformat}" in d


def _export(tmp_path, header, rows):
    p = tmp_path / "jira.csv"
    with open(p, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(header)
        w.writerows(rows)
    return p


def test_export_without_labels_is_not_matched(tmp_path):
    p = _export(tmp_path, ["Issue key", "Summary", "Description", "Comment", "Status"],
                [["P-1", "[High] x CS-AAAAAAAAAA", "", "", "To Do"],
                 ["P-2", "harmless", "CS-BBBBBBBBBB in the description", "CS-CCCCCCCCCC", "Done"]])
    with pytest.raises(ValueError, match="Labels"):
        tickets.read_jira_export(p)


def test_export_prefers_the_labels_column(tmp_path):
    p = _export(tmp_path, ["Issue key", "Summary", "Labels"], [["P-1", "CS-AAAAAAAAAA", "cloudsitrep CS-DDDDDDDDDD"]])
    assert set(tickets.read_jira_export(p)) == {"CS-DDDDDDDDDD"}


def test_export_status_priority_key_are_neutralised(tmp_path):
    p = _export(tmp_path, ["Issue key", "Summary", "Labels", "Status", "Priority"],
                [["P-1", "s", "CS-AAAAAAAAAA", "=cmd|' /C calc'!A0", "@SUM(1)"]])
    hit = tickets.read_jira_export(p)["CS-AAAAAAAAAA"]
    assert hit["status"].startswith("'=") and hit["priority"].startswith("'@")


# ---- 4. print marking ---------------------------------------------------------------------------------

def test_header_text_doubles_ampersand_and_caps_length():
    assert header_text("A&B &P") == "A&&B &&P"
    long = header_text("X&" * 300)
    assert len(long) <= HEADER_MAX
    assert len(header_text("A" * 400)) == HEADER_MAX
    t = header_text("A" * 254 + "&")           # would cut a '&&' pair in half
    assert len(t) <= HEADER_MAX and not (len(t) - len(t.rstrip("&"))) % 2 == 1


def test_apply_print_marking_uses_escaped_text():
    from openpyxl import Workbook
    wb = Workbook()
    apply_print_marking(wb, "R&D &T " + "Z" * 400)
    ws = wb.active
    assert ws.oddHeader.center.text.startswith("R&&D &&T ") and len(ws.oddHeader.center.text) <= HEADER_MAX
    assert ws.oddFooter.center.text == ws.oddHeader.center.text


# ---- 5. combine takes the marking from the files through the same check ----------------------------

def test_combine_checks_marking_read_from_the_files():
    from types import SimpleNamespace
    from cloudsitrep.combine import CombineError, _marking
    args = SimpleNamespace(marking=None, organization=None, cui_designation=None)
    res = [SimpleNamespace(partition="aws-us-gov", marking="TOP SECRET", designation="") for _ in range(2)]
    with pytest.raises(CombineError, match="classification level"):
        _marking(args, res)
    ok = [SimpleNamespace(partition="aws-us-gov", marking="CUI", designation="") for _ in range(2)]
    assert _marking(args, ok)[0] == "CUI"
    com = [SimpleNamespace(partition="aws", marking="CONFIDENTIAL", designation="")]
    assert _marking(args, com)[0] == "CONFIDENTIAL"      # commercial accounts may carry it
