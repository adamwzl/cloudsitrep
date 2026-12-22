"""Security batch 4 (supply chain): the release workflow takes one file from the audit job, verify fails on added
data, update runs no program from the current folder and merges only what it listed, and the docs match the
policy."""
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from cloudsitrep import update as up

ROOT = Path(__file__).resolve().parent.parent


def _text(rel):
    return (ROOT / rel).read_text(encoding="utf-8")


# ---- release.yml ----------------------------------------------------------------------------------

def test_audit_artifact_stays_out_of_dist_until_after_signing():
    bundle = _text(".github/workflows/release.yml").split("\n  bundle:\n")[1]
    assert "needs: [test, audit]" in bundle
    download = bundle.index("actions/download-artifact")
    assert bundle.index("gh-action-sigstore-python") < download
    assert "path: audit-report\n" in bundle[download:] and "path: dist" not in bundle
    assert 'if [ -L "$f" ] || [ ! -f "$f" ]' in bundle and "json.load" in bundle
    assert 'cp -- "$f" dist/vulnerability-report.json' in bundle
    assert "dist/vulnerability-report.json)" in bundle and "vulnerability-report*" not in bundle
    assert bundle.count("audit-report") == 2                   # the download folder and the one file in it


# ---- launch.py verify -----------------------------------------------------------------------------

@pytest.fixture(scope="module")
def built(tmp_path_factory):
    from test_scan import _mini_bundle
    dest = _mini_bundle(tmp_path_factory.mktemp("b4"))
    with open(dest / "SHA256SUMS", "a", newline="") as fh:
        import hashlib
        rel = "vendor-aws/botocore/data/sts/2011-06-15/service-2.json"
        (dest / rel).parent.mkdir(parents=True)
        (dest / rel).write_text("{}")
        fh.write(f"{hashlib.sha256(b'{}').hexdigest()}  {rel}\n")
    return dest


def _verify(built, tmp_path, *added):
    dest = tmp_path / "cloudsitrep"
    shutil.copytree(built, dest)
    for rel in added:
        (dest / rel).parent.mkdir(parents=True, exist_ok=True)
        (dest / rel).write_text("{}")
    return subprocess.run([sys.executable, "-I", "-B", "-X", "utf8", str(dest / "launch.py"), "verify"],
                          capture_output=True, text=True, timeout=120)


@pytest.mark.parametrize("rel", [
    "vendor-aws/botocore/data/sts/2099-01-01/service-2.json",
    "vendor-aws/botocore/data/sts/__pycache__/service-2.json",        # sorts after every date: botocore's pick
    "vendor-aws/botocore/data/endpoints.json",
    "cloudsitrep/data/extra.csv",
    "cloudsitrep/__pycache__/sub/x.json",
])
def test_added_data_in_a_program_folder_fails(built, tmp_path, rel):
    r = _verify(built, tmp_path, rel)
    assert r.returncode == 5 and f"unexpected file: {rel}" in r.stderr, r.stdout + r.stderr


@pytest.mark.parametrize("rel", ["report.xlsx", "notes.txt", "my-reports/report.xlsx",
                                 "cloudsitrep/__pycache__/cli.cpython-312.pyc", "vendor-aws/botocore/Thumbs.db",
                                 "cloudsitrep/desktop.ini"])
def test_harmless_additions_pass(built, tmp_path, rel):
    r = _verify(built, tmp_path, rel)
    assert r.returncode == 0, r.stdout + r.stderr


def test_folder_name_case_does_not_slip_through(built, tmp_path):
    """On Windows these are the listed folders themselves; on Linux new folders, refused all the same."""
    r = _verify(built, tmp_path, "Vendor-AWS/botocore/x.json", "Cloudsitrep/y.json", "Vendor-Mine/z.json")
    err = r.stderr.lower()
    assert r.returncode == 5 and "vendor-aws/botocore/x.json" in err and "cloudsitrep/y.json" in err, r.stderr
    assert "z.json" not in err                                  # a folder of the user's own


# ---- update: programs are never taken from the current folder ---------------------------------------

@pytest.mark.skipif(os.name != "nt", reason="only Windows looks in the current folder")
def test_git_in_the_current_folder_is_not_run(tmp_path, monkeypatch):
    here, tools = tmp_path / "here", tmp_path / "tools"
    for d in (here, tools):
        d.mkdir()
        (d / "git.exe").write_bytes(b"")
        (d / "bash.exe").write_bytes(b"")
    monkeypatch.chdir(here)
    monkeypatch.setenv("NoDefaultCurrentDirectoryInExePath", "")
    for path in ("", ".", os.pathsep.join(["", ".", "..\\here"])):
        monkeypatch.setenv("PATH", path)
        assert up._which("git") is None and not up._have_git()
        assert up._git(tmp_path, "status") == (127, "git was not found on PATH")
    monkeypatch.setenv("PATH", os.pathsep.join([".", str(tools)]))
    assert up._which("git") == str(tools / "git.exe")
    assert os.environ["NoDefaultCurrentDirectoryInExePath"] == "1"
    monkeypatch.setenv("PATH", str(here))                      # really on PATH: the user's choice
    assert up._which("git") == str(here / "git.exe")


def test_git_and_bash_are_run_by_their_full_path(tmp_path, monkeypatch):
    ran = []
    monkeypatch.setattr(up, "_which", lambda name: str(tmp_path / name))
    monkeypatch.setattr(up.subprocess, "run", lambda args, **kw: ran.append(args) or
                        subprocess.CompletedProcess(args, 0, "", ""))
    (tmp_path / "tools").mkdir()
    (tmp_path / "tools" / "from-git.sh").write_text("")
    up._git(tmp_path, "status")
    up._rebuild(tmp_path, tmp_path / "out")
    assert [a[0] for a in ran] == [str(tmp_path / "git"), str(tmp_path / "bash")]


# ---- update: only the listed commits are merged -----------------------------------------------------

def test_commits_arriving_after_the_list_are_not_merged(tmp_path, monkeypatch):
    if not shutil.which("git"):
        pytest.skip("no git")
    env = {"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.com", "GIT_COMMITTER_NAME": "t",
           "GIT_COMMITTER_EMAIL": "t@example.com", "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
    for k, v in env.items():
        monkeypatch.setenv(k, v)

    def git(cwd, *args):
        return subprocess.run(["git", "-C", str(cwd), *args], check=True, capture_output=True, text=True).stdout

    def commit(cwd, name):
        (cwd / name).write_text(name)
        git(cwd, "add", name)
        git(cwd, "commit", "-qm", name)
    origin, clone = tmp_path / "origin", tmp_path / "clone"
    origin.mkdir()
    git(origin, "init", "-q")
    commit(origin, "first")
    subprocess.run(["git", "clone", "-q", str(origin), str(clone)], check=True, capture_output=True)
    commit(origin, "listed")
    listed = git(origin, "rev-parse", "HEAD").strip()

    def confirm(question):
        commit(origin, "later")
        git(clone, "fetch", "-q")                              # even a fetch meanwhile changes nothing
        return True
    out = up.git_update(up.Install("git-checkout", clone, clone), False, confirm, lambda s: None)
    assert out.code == 0 and out.stop
    assert git(clone, "rev-parse", "HEAD").strip() == listed and not (clone / "later").exists()


# ---- the docs match the policy ----------------------------------------------------------------------

def _actions():
    policy = json.loads(_text("policies/cloudsitrep-readonly.json"))
    return {a for st in policy["Statement"] for a in st["Action"]}


@pytest.mark.parametrize("doc", ["SECURITY.md", "docs/ASD-STIG-SELF-ASSESSMENT.md", "docs/HOW-TO.md"])
def test_action_counts_match_the_policy(doc):
    counts = re.findall(r"(?<!top )\b(\d+) actions\b", _text(doc))      # not the Briefing list
    assert counts and set(counts) == {str(len(_actions()))}, counts


@pytest.mark.parametrize("action", [
    "ec2:DescribeVpnConnections", "directconnect:DescribeVirtualInterfaces", "cloudfront:ListDistributions",
    "cloudfront:ListDistributionsByWebACLId", "ssm:DescribeAssociation", "ssm:DescribeMaintenanceWindowTasks",
    "securityhub:GetFindings"])
def test_role_reach_list_names_the_action(action):
    section = _text("SECURITY.md").split("## What the read-only role can read beyond the report")[1]
    assert f"`{action}`" in section.split("\n## ")[0] and action in _actions()
