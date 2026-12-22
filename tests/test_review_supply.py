"""External review fixes (supply chain): updates delete nothing early, the bundled AWS SDK is the default,
junctions fail verify, the tool's files are private, the hub role pattern, policy sizes and the policy rule."""
import functools
import hashlib
import importlib.util
import io
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import zipfile
from fnmatch import fnmatch
from pathlib import Path

import pytest

from cloudsitrep import cli
from cloudsitrep import update as up
from test_update import NEW, Release, _git_run, _run, home  # noqa: F401 - `home` is a fixture

ROOT = Path(__file__).resolve().parent.parent
POLICIES = ROOT / "policies"


def _module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture
def launch():
    return _module("launch_review", ROOT / "launch.py")


def _bash():
    if os.name != "nt":
        return shutil.which("bash")
    git = shutil.which("git")                    # Git Bash, never System32\bash.exe (WSL)
    for folder in Path(git).resolve().parents if git else ():     # git may be in cmd\ or mingw64\bin\
        if (folder / "bin" / "bash.exe").is_file() and (folder / "cmd" / "git.exe").is_file():
            return str(folder / "bin" / "bash.exe")
    return None


def _write_bundle(root, files=None, extra=None):
    """A folder with these files listed in SHA256SUMS."""
    files = {"launch.py": "x", "cloudsitrep/__init__.py": '__version__ = "1"\n', **(files or {})}
    lines = []
    for rel, text in files.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_bytes(text.encode())
        lines.append(f"{hashlib.sha256(text.encode()).hexdigest()}  {rel}\n")
    (root / "SHA256SUMS").write_text("".join(lines))
    for rel, text in (extra or {}).items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(text)
    return root


# ---- F-21: nothing is deleted before the new copy is active ----------------------------------------

def test_pure_bundle(tmp_path):
    good = _write_bundle(tmp_path / "good", extra={"cloudsitrep/__pycache__/x.pyc": "x"})
    assert up.pure_bundle(good)
    assert not up.pure_bundle(_write_bundle(tmp_path / "added", extra={"notes.txt": "mine"}))
    assert not up.pure_bundle(_write_bundle(tmp_path / "data", extra={"cloudsitrep/__pycache__/n.txt": "mine"}))
    changed = _write_bundle(tmp_path / "changed")
    (changed / "launch.py").write_text("edited")
    assert not up.pure_bundle(changed)
    bare = tmp_path / "bare"
    bare.mkdir()
    (bare / "SHA256SUMS").write_text("")
    assert not up.pure_bundle(bare) and not up.pure_bundle(tmp_path / "missing")


def test_an_earlier_pure_old_copy_is_replaced_only_after_activation(tmp_path, monkeypatch, home):  # noqa: F811
    root, _ = home
    previous = _write_bundle(root.parent / "cloudsitrep.old", files={"was-old": "1"})
    Release(tmp_path, monkeypatch)
    real = os.rename

    def flaky(a, b):
        if Path(a).name.startswith("cloudsitrep.new-"):
            raise PermissionError("in use")
        return real(a, b)
    monkeypatch.setattr(up.os, "rename", flaky)
    out, _ = _run(root, lambda s: None)
    assert out.code == 4 and (previous / "was-old").exists() and (root / "keep.txt").exists()
    monkeypatch.setattr(up.os, "rename", real)
    lines = []
    out, _ = _run(root, lines.append)
    assert out.code == 0 and (previous / "keep.txt").exists() and not (previous / "was-old").exists()
    assert not (root.parent / "cloudsitrep.old-2").exists()
    assert f"old copy kept at {previous}" in "\n".join(lines)


def test_prompt_says_what_happens_to_the_old_copy(tmp_path, monkeypatch, home):  # noqa: F811
    root, _ = home
    (root.parent / "cloudsitrep.old").mkdir()
    (root.parent / "cloudsitrep.old" / "notes").write_text("mine")
    Release(tmp_path, monkeypatch)
    lines = []
    out, _ = _run(root, lines.append)
    text = "\n".join(lines)
    assert "removed only if it is an unchanged CloudSitrep bundle" in text
    assert out.code == 0 and f"old copy kept at {root.parent / 'cloudsitrep.old-2'}" in text
    assert (root.parent / "cloudsitrep.old" / "notes").read_text() == "mine"


def test_make_bundle_replaces_only_an_earlier_bundle(tmp_path, monkeypatch):
    mb = _module("make_bundle_review", ROOT / "tools" / "make_bundle.py")
    monkeypatch.setattr(mb, "VENDOR", [])                 # no downloads
    for marker in ("notes.txt", ".git/HEAD"):
        out = tmp_path / marker.split("/")[0].strip(".")
        dest = out / "cloudsitrep"
        (dest / marker).parent.mkdir(parents=True)
        (dest / marker).write_text("mine")
        if marker.startswith(".git"):
            (dest / "SHA256SUMS").write_text("")
        with pytest.raises(SystemExit) as e:
            mb.main(out)
        assert "not replacing it" in str(e.value) and (dest / marker).read_text() == "mine"
    (tmp_path / "empty" / "cloudsitrep").mkdir(parents=True)
    mb.main(tmp_path / "empty")                           # an empty folder is fine, and so is rebuilding
    mb.main(tmp_path / "empty")


def _from_git(tmp_path, verify_rc):
    """A checkout whose make_bundle.py is a stub: the real from-git.sh, no downloads."""
    src = tmp_path / "src"
    (src / "tools").mkdir(parents=True, exist_ok=True)
    (src / "cloudsitrep").mkdir(exist_ok=True)
    shutil.copy2(ROOT / "cloudsitrep" / "__init__.py", src / "cloudsitrep")
    shutil.copy2(ROOT / "cloudsitrep" / "update.py", src / "cloudsitrep")
    (src / "tools" / "from-git.sh").write_bytes((ROOT / "tools" / "from-git.sh").read_bytes().replace(b"\r\n", b"\n"))
    run_sh = f"#!/usr/bin/env bash\necho verified\nexit {verify_rc}\n"
    files = {"run.sh": run_sh, "launch.py": "new", "cloudsitrep/__init__.py": "new"}
    sums = "".join(f"{hashlib.sha256(v.encode()).hexdigest()}  {k}\n" for k, v in files.items())
    (src / "tools" / "make_bundle.py").write_text(
        "import sys, zipfile\n"
        "with zipfile.ZipFile(sys.argv[1] + '/cloudsitrep-portable.zip', 'w') as z:\n"
        f"    for name, text in {dict(files, SHA256SUMS=sums)!r}.items():\n"
        "        info = zipfile.ZipInfo('cloudsitrep/' + name)\n"
        "        info.external_attr = 0o100755 << 16\n"
        "        z.writestr(info, text)\n")
    env = dict(os.environ, PYTHON=Path(sys.executable).as_posix())
    return subprocess.run([_bash(), (src / "tools" / "from-git.sh").as_posix(), (tmp_path / "dest").as_posix()],
                          capture_output=True, text=True, env=env, timeout=300)


@pytest.mark.skipif(not _bash(), reason="needs bash")
def test_from_git_keeps_the_users_files_and_restores_on_failure(tmp_path):
    dest = _write_bundle(tmp_path / "dest", extra={"my-report.xlsx": "mine"})
    r = _from_git(tmp_path, verify_rc=5)
    assert r.returncode != 0 and (dest / "my-report.xlsx").read_text() == "mine", r.stdout + r.stderr
    assert (dest / "launch.py").read_text() == "x" and not list(tmp_path.glob("dest.old*"))
    r = _from_git(tmp_path, verify_rc=0)
    assert r.returncode == 0, r.stdout + r.stderr
    assert (dest / "launch.py").read_text() == "new"
    assert (tmp_path / "dest.old" / "my-report.xlsx").read_text() == "mine" and "Kept the previous build" in r.stdout
    r = _from_git(tmp_path, verify_rc=0)                  # the build it just made is pure: removed
    assert r.returncode == 0 and "Kept" not in r.stdout, r.stdout + r.stderr
    assert sorted(p.name for p in tmp_path.glob("dest*")) == ["dest", "dest.old"]


# ---- F-52: a failed comparison is not "up to date"; a stale bundle is noticed ----------------------

@pytest.mark.parametrize("broken,answer", [("rev-list", (128, "fatal: bad object")), ("rev-list", (0, "??\n")),
                                           ("log", (128, "fatal: bad object"))])
def test_failed_git_comparison_is_an_error(monkeypatch, tmp_path, broken, answer):
    from test_update import FakeGit
    real = FakeGit.git
    monkeypatch.setattr(FakeGit, "git", lambda self, src, *a, **k: answer if a[0] == broken else real(self, src, *a))
    out, _, lines, asked, *_ = _git_run(monkeypatch, tmp_path, behind=2)
    assert out.code == 4 and not asked and not any("Up to date" in ln for ln in lines)


def _stale(monkeypatch, tmp_path, **kw):
    from test_update import FakeGit
    real = FakeGit.git
    monkeypatch.setattr(FakeGit, "git", lambda self, src, *a, **k: (0, "def5678\n")
                        if a[:2] == ("rev-parse", "--short") else real(self, src, *a))
    return _git_run(monkeypatch, tmp_path, behind=0, **kw)


def test_stale_git_bundle_is_offered_a_rebuild(monkeypatch, tmp_path):
    out, fg, lines, asked, root, src = _stale(monkeypatch, tmp_path)
    assert out.code == 0 and out.stop and fg.rebuilds == [(src, root)] and not fg.pulled
    assert asked == [f"Rebuild {root} from the checkout?"] and "needs a rebuild" in "\n".join(lines)


@pytest.mark.parametrize("kw,code", [({"check_only": True}, 10), ({"answer": False}, 0), ({"dirty": True}, 0)])
def test_stale_git_bundle_is_not_rebuilt_without_a_yes(monkeypatch, tmp_path, kw, code):
    out, fg, lines, *_ = _stale(monkeypatch, tmp_path, **kw)
    assert out.code == code and not fg.rebuilds and "needs a rebuild" in "\n".join(lines)


def test_check_wording_names_the_fetch():
    for rel in ("cloudsitrep/update.py", "README.md", "SECURITY.md"):
        text = (ROOT / rel).read_text(encoding="utf-8")
        assert re.search(r"updates remote-tracking\s+refs and tags", text), rel


# ---- F-51: the bundled AWS SDK is the default ------------------------------------------------------

def _sdk_path(launch, monkeypatch, tmp_path, value, installed):
    site_dir = tmp_path / "site-packages"
    (site_dir / "boto3" if installed else site_dir).mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(sys, "path", [str(site_dir)])
    monkeypatch.setattr(launch, "_user_site", lambda: "")
    if value is None:
        monkeypatch.delenv("CLOUDSITREP_BUNDLED_BOTO3", raising=False)
    else:
        monkeypatch.setenv("CLOUDSITREP_BUNDLED_BOTO3", value)
    return any(p.endswith("vendor-aws") for p in launch.import_path())


@pytest.mark.parametrize("value,installed,bundled", [
    (None, True, True), ("1", True, True), ("", True, True), ("maybe", True, True),
    ("0", True, False), ("off", True, False), ("0", False, True)])
def test_which_sdk_runs(launch, monkeypatch, tmp_path, capsys, value, installed, bundled):
    assert _sdk_path(launch, monkeypatch, tmp_path, value, installed) == bundled
    assert ("no boto3 is installed" in capsys.readouterr().err) == (value == "0" and not installed)


def test_awscrt_only_in_the_user_site_is_reachable_with_0(launch, monkeypatch, tmp_path):
    system, user = tmp_path / "system", tmp_path / "user"
    (system / "boto3").mkdir(parents=True)
    (user / "awscrt").mkdir(parents=True)
    monkeypatch.setattr(sys, "path", [str(system)])
    monkeypatch.setattr(launch, "_user_site", lambda: str(user))
    monkeypatch.setenv("CLOUDSITREP_BUNDLED_BOTO3", "0")
    launch.import_path()
    assert launch.LATE == [str(user)]


@pytest.mark.parametrize("value", ["", "0"])
def test_pythonuserbase_is_ignored(tmp_path, value):
    """-I alone does not stop site from honouring PYTHONUSERBASE."""
    base = tmp_path / "planted"
    code = ("import sys, site, importlib.util\n"
            "spec = importlib.util.spec_from_file_location('l', sys.argv[1])\n"
            "l = importlib.util.module_from_spec(spec); spec.loader.exec_module(l)\n"
            "import os\n"
            "planted = site.getusersitepackages()\n"
            "os.makedirs(os.path.join(planted, 'boto3'), exist_ok=True)\n"
            "sys.path[:] = [p for p in sys.path if 'site-packages' not in p]\n"
            "paths = l.import_path()\n"
            "print(planted); print([p for p in paths + l.LATE if p.startswith(sys.argv[2])])\n")
    env = dict(os.environ, PYTHONUSERBASE=str(base), CLOUDSITREP_BUNDLED_BOTO3=value)
    r = subprocess.run([sys.executable, "-I", "-B", "-c", code, str(ROOT / "launch.py"), str(base)],
                       capture_output=True, text=True, env=env, timeout=120)
    assert r.returncode == 0, r.stderr
    planted, found = r.stdout.splitlines()[-2:]
    assert planted.startswith(str(base)) and found == "[]"


def test_user_site_boto3_is_ignored_by_default(launch, monkeypatch, tmp_path):
    import site
    user = tmp_path / "usersite"
    (user / "boto3").mkdir(parents=True)
    monkeypatch.setattr(site, "getusersitepackages", lambda: str(user))
    monkeypatch.setattr(sys, "path", [os.path.dirname(os.__file__)])
    monkeypatch.delenv("CLOUDSITREP_BUNDLED_BOTO3", raising=False)
    paths = launch.import_path()
    assert launch.LATE == [] and str(user) not in paths and any(p.endswith("vendor-aws") for p in paths)


def test_missing_awscrt_names_the_setting(launch, monkeypatch):
    from botocore.exceptions import MissingDependencyException
    monkeypatch.setattr(MissingDependencyException, "fmt", MissingDependencyException.fmt)
    launch._bundled_sdk_only()
    launch._bundled_sdk_only()
    assert str(MissingDependencyException(msg="x")).count("CLOUDSITREP_BUNDLED_BOTO3=0") == 1


def test_verify_says_which_sdk_and_ends_with_the_digest(tmp_path):
    from test_scan import _mini_bundle
    dest = _mini_bundle(tmp_path)
    env = {k: v for k, v in os.environ.items() if k != "CLOUDSITREP_BUNDLED_BOTO3"}
    r = subprocess.run([sys.executable, "-I", "-B", "-X", "utf8", str(dest / "launch.py"), "verify"],
                       capture_output=True, text=True, env=env, timeout=120)
    lines = r.stdout.splitlines()
    assert r.returncode == 0 and "AWS SDK for a run: bundled" in lines[-2], r.stdout + r.stderr
    assert lines[-1].startswith("SHA256SUMS digest: ")


def test_audit_record_names_the_sdk():
    from cloudsitrep.audit import _sdk_record
    import boto3
    rec = _sdk_record()
    assert rec["source"] == "installed" and rec["boto3"] == boto3.__version__
    assert rec["botocore"] and rec["urllib3"]


@pytest.mark.skipif(not _bash(), reason="needs bash")
@pytest.mark.parametrize("value,probed", [("", False), ("1", False), ("0", True)])
def test_run_sh_probes_for_boto3_only_with_0(tmp_path, value, probed):
    log = tmp_path / "log"
    stub = tmp_path / "python"
    stub.write_bytes(f'#!/usr/bin/env bash\necho "$*" >> "{log.as_posix()}"\nexit 0\n'.encode())
    stub.chmod(0o755)
    run_sh = tmp_path / "run.sh"
    run_sh.write_bytes((ROOT / "run.sh").read_bytes().replace(b"\r\n", b"\n"))
    bindir = tmp_path / "bin"
    bindir.mkdir()
    shutil.copy2(stub, bindir / "python3.13")
    env = {k: v for k, v in os.environ.items() if k != "PYTHON"}
    env["CLOUDSITREP_BUNDLED_BOTO3"] = value
    env["PATH"] = str(bindir) + os.pathsep + env["PATH"]
    r = subprocess.run([_bash(), run_sh.as_posix(), "list"], capture_output=True, text=True, env=env, timeout=120)
    ran = log.read_text()
    assert r.returncode == 0 and ("import boto3" in ran) == probed, ran + r.stderr
    assert all(line.startswith("-I ") for line in ran.splitlines() if line.startswith("-"))


def test_run_cmd_probes_are_isolated_and_crlf():
    data = (ROOT / "run.cmd").read_bytes()
    probes = re.findall(rb"^(?:py -3|python3?) .*-c .*$", data, re.M)
    assert len(probes) == 3 and all(b" -I -c " in p for p in probes)


@pytest.mark.skipif(os.name != "nt", reason="cmd.exe")
@pytest.mark.parametrize("running", ["this", "0.36.0"])
def test_run_cmd_survives_being_replaced_by_an_update(tmp_path, running):
    """cmd.exe reads a script by byte position, so a run.cmd swapped by `update` must not run on into the new one."""
    data = (ROOT / "run.cmd").read_bytes()
    launch = b'launch.py" %*'
    leave = b" & call exit /b %%ERRORLEVEL%%"
    assert data.count(launch + leave + b"\r\n") == data.count(launch) == 4
    if running == "this":                                    # whatever a later version looks like
        first, second = data, b"not-a-command\r\n" * 400
    else:                                                    # 0.36.0: no exit on the launch line, no run of spaces
        first = re.sub(rb" {100,}exit /b %ERRORLEVEL%\r\n\r\n", b"", data.replace(leave, b""))
        second = data
        spaces = re.search(rb" {100,}", data)
        lands = [m.end() + 2 for m in re.finditer(re.escape(launch), first)]
        assert all(spaces.start() <= n < spaces.end() for n in lands)
    (tmp_path / "run.cmd").write_bytes(first)
    (tmp_path / "next.cmd").write_bytes(second)
    (tmp_path / "launch.py").write_text(
        "import pathlib, sys\nd = pathlib.Path(__file__).parent\n"
        "(d / 'run.cmd').write_bytes((d / 'next.cmd').read_bytes())\nprint(sys.argv[1:])\nsys.exit(7)\n")
    env = {k: v for k, v in os.environ.items() if k != "PYTHON"}
    for extra in ({}, {"PYTHON": sys.executable}):
        (tmp_path / "run.cmd").write_bytes(first)
        r = subprocess.run(["cmd", "/c", str(tmp_path / "run.cmd"), "update", "a b"], capture_output=True, text=True,
                           cwd=tmp_path, env={**env, **extra}, timeout=60)
        assert (r.returncode, r.stdout.strip(), r.stderr) == (7, "['update', 'a b']", "")


# ---- F-66: junctions ---------------------------------------------------------------------------------

def test_verify_fails_on_a_junction_without_isjunction(tmp_path):
    if os.name != "nt":
        pytest.skip("junctions are a Windows thing")
    from test_scan import _mini_bundle
    dest = _mini_bundle(tmp_path)
    (tmp_path / "elsewhere").mkdir()
    subprocess.run(["cmd", "/c", "mklink", "/J", str(dest / "linked"), str(tmp_path / "elsewhere")],
                   check=True, capture_output=True)
    code = ("import os, runpy, sys\n"
            "if hasattr(os.path, 'isjunction'): del os.path.isjunction\n"      # as on Python 3.10 and 3.11
            "sys.argv = [sys.argv[1], 'verify']\n"
            "runpy.run_path(sys.argv[0], run_name='__main__')\n")
    r = subprocess.run([sys.executable, "-I", "-B", "-c", code, str(dest / "launch.py")],
                       capture_output=True, text=True, timeout=120)
    assert r.returncode == 5 and "unexpected link: linked" in r.stderr, r.stdout + r.stderr
    assert up._is_link(dest / "linked") and not up.pure_bundle(dest)


def test_only_the_junction_reparse_tag_counts(launch, monkeypatch, tmp_path):
    """OneDrive placeholders are reparse points too."""
    monkeypatch.setattr(stat, "IO_REPARSE_TAG_MOUNT_POINT", 0xA0000003, raising=False)
    monkeypatch.delattr(launch.os.path, "isjunction", raising=False)
    plain = os.lstat(tmp_path)
    for tag, linked in ((0xA0000003, True), (0x9000601A, False)):
        class Stat:
            st_mode, st_reparse_tag = plain.st_mode, tag
        monkeypatch.setattr(launch.os, "lstat", lambda p, _s=Stat: _s)
        monkeypatch.setattr(launch.os.path, "islink", lambda p: False)
        assert launch._is_link(str(tmp_path)) is linked


# ---- F-50: the tool's own files are private even when they existed -----------------------------------

posix = pytest.mark.skipif(os.name != "posix", reason="Windows uses folder permissions")


def _mode(path):
    return stat.S_IMODE(os.stat(path).st_mode)


def _loose(path):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("")
    path.chmod(0o644)
    return path


@posix
def test_existing_run_log_and_settings_become_private(tmp_path, monkeypatch):
    from cloudsitrep import menu, runner
    log = _loose(tmp_path / "last-run.log")
    monkeypatch.setenv("CLOUDSITREP_RUN_LOG", str(log))
    runner._run_log("x")
    assert _mode(log) == 0o600
    monkeypatch.delenv("CLOUDSITREP_RUN_LOG")
    log.chmod(0o644)
    monkeypatch.setattr(cli, "_do_scan", functools.wraps(cli._do_scan)(lambda *a, **k: 0))
    cli.do_scan(None, None, ["all"], ["xlsx"], tmp_path)
    assert _mode(log) == 0o600
    settings = _loose(menu._settings_path())
    menu.save_settings({"name": "x"})
    assert _mode(settings) == 0o600


def _record(log):
    import argparse
    from datetime import datetime, timezone
    from cloudsitrep.audit import append_audit_record
    now = datetime.now(timezone.utc)
    aws = argparse.Namespace(endpoints=set(), arn="a", account="1", partition="aws", fips=False)
    result = argparse.Namespace(started=now, finished=now, regions=[], collectors=[], rows={}, errors=[],
                                extras={}, accounts=[])
    append_audit_record(log, aws, result, [])


@posix
def test_only_the_default_audit_log_is_chmodded():
    default = _loose(Path(os.environ["CLOUDSITREP_OUTPUT_ROOT"]) / "audit.log")
    chosen = _loose(default.parent.parent / "mine.log")
    _record(default)
    _record(chosen)
    assert _mode(default) == 0o600 and _mode(chosen) == 0o644


def test_own_only_is_used_for_history_and_audit():
    for rel, count in (("cloudsitrep/history.py", 2), ("cloudsitrep/audit.py", 1), ("cloudsitrep/runner.py", 1)):
        assert (ROOT / rel).read_text(encoding="utf-8").count("own_only(f") == count, rel


# ---- F-62 and F-63: the hub role name and the policy files -----------------------------------------

def test_hub_role_name_needs_three_literal_characters():
    tpl = json.loads((POLICIES / "cloudsitrep-member-role.cfn.json").read_text())
    pattern = tpl["Parameters"]["HubRoleName"]["AllowedPattern"]
    for good in ("CloudSitrepHub", "ops/Hub", "*/AWSReservedSSO_Admin_*", "Hub-*"):
        assert re.fullmatch(pattern, good), good
    for bad in ("*", "*/*", "??*", "a*b*c", "*ab*", "has space"):
        assert not re.fullmatch(pattern, bad), bad


def _policy(name):
    doc = json.loads((POLICIES / name).read_text())
    if "Resources" in doc:
        doc = doc["Resources"]["CloudSitrepRole"]["Properties"]["Policies"][0]["PolicyDocument"]
    return doc


def _size(doc):
    return len(re.sub(r"\s", "", json.dumps(doc)))


def test_policy_sizes():
    names = sorted(p.name for p in POLICIES.glob("*.json"))
    assert names == ["cloudsitrep-hub.json", "cloudsitrep-member-role.cfn.json", "cloudsitrep-readonly-1.json",
                     "cloudsitrep-readonly-2.json", "cloudsitrep-readonly.json"]
    for name in ("cloudsitrep-readonly-1.json", "cloudsitrep-readonly-2.json"):
        assert _size(_policy(name)) <= 5000, name          # managed policy (6,144), with room to grow
    for name in names:
        assert _size(_policy(name)) <= 10240, name         # inline role policy
    assert not any("Sid" in st for name in names for st in _policy(name)["Statement"])


def test_split_policies_equal_the_full_one():
    def grants(doc):
        return {(st["Effect"], a, json.dumps(st["Resource"])) for st in doc["Statement"] for a in st["Action"]}
    one, two = (grants(_policy(f"cloudsitrep-readonly-{n}.json")) for n in (1, 2))
    assert not one & two and one | two == grants(_policy("cloudsitrep-readonly.json"))


def test_policy_files_are_what_the_generator_writes(tmp_path):
    _module("make_policies", ROOT / "tools" / "make_policies.py").write(tmp_path)
    for path in tmp_path.iterdir():
        assert json.loads(path.read_text()) == json.loads((POLICIES / path.name).read_text()), path.name
    assert len(list(tmp_path.iterdir())) == len(list(POLICIES.glob("*.json")))


def test_policy_over_the_limit_says_so(monkeypatch, capsys):
    monkeypatch.setattr(cli, "MANAGED_POLICY_LIMIT", 100)
    assert cli.main(["policy"]) == 0
    captured = capsys.readouterr()
    assert "--part 1" in captured.err and json.loads(captured.out)["Statement"]


# ---- F-76: every statement of every policy file -----------------------------------------------------

READ = ("Describe*", "List*", "Get*", "BatchGet*")
FORBIDDEN = ("*:GetSecretValue", "*:GetParameter*", "*:Decrypt", "ec2:DescribeInstanceAttribute")


@pytest.mark.parametrize("name", sorted(p.name for p in POLICIES.glob("*.json")))
def test_every_statement_only_reads(name):
    for st in _policy(name)["Statement"]:
        actions = [st["Action"]] if isinstance(st["Action"], str) else st["Action"]
        assert st["Effect"] == "Allow" and not {"NotAction", "NotResource"} & set(st)
        for action in actions:
            service, verb = action.split(":")
            assert "*" not in action, action
            assert not any(fnmatch(action, bad) for bad in FORBIDDEN), action
            if action == "apigateway:GET":
                assert st["Resource"] == ["arn:*:apigateway:*::/restapis", "arn:*:apigateway:*::/apis"]
            elif action == "sts:AssumeRole":
                assert name == "cloudsitrep-hub.json" and st["Resource"] == "arn:*:iam::*:role/CloudSitrepReadOnly"
            elif action != "iam:GenerateCredentialReport":
                assert any(fnmatch(verb, ok) for ok in READ), action
