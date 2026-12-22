"""Security batch 3 (launcher): a planted .pyw is caught, CODE follows importlib, the user site goes after the
standard library, and `python -m cloudsitrep` does not import from the folder it is run in."""
import importlib.machinery
import importlib.util
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


def _load_launch(name="launch_b3"):
    spec = importlib.util.spec_from_file_location(name, ROOT / "launch.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture
def launch():
    return _load_launch()


def test_planted_pyw_is_reported_by_verify(tmp_path):
    from test_scan import _mini_bundle
    dest = _mini_bundle(tmp_path)
    (dest / "cloudsitrep" / "json.pyw").write_text("print('PLANTED-PYW-RAN')\n")
    env = {k: v for k, v in os.environ.items() if not k.startswith("PYTHON")}
    r = subprocess.run([sys.executable, "-I", "-B", "-X", "utf8", str(dest / "launch.py"), "verify"],
                       cwd=tmp_path, env=env, capture_output=True, text=True, timeout=120)
    assert r.returncode == 5
    assert "unexpected code: cloudsitrep/json.pyw" in r.stderr
    assert "PLANTED-PYW-RAN" not in r.stdout + r.stderr


def test_code_covers_every_import_suffix_and_the_scripts(launch):
    for s in importlib.machinery.all_suffixes():
        assert s.lower().endswith(launch.CODE), s
    for s in (".py", ".pyw", ".pyc", ".pyd", ".so", ".dll", ".pth", ".sh", ".cmd", ".bat", ".ps1"):
        assert s in launch.CODE
    assert all(s == s.lower() for s in launch.CODE)
    # a tagged extension module and an upper-case name are caught by the endswith check
    assert "x.cp312-win_amd64.pyd".endswith(launch.CODE) and "X.PYW".lower().endswith(launch.CODE)


def test_user_site_comes_after_the_standard_library(launch, monkeypatch, tmp_path):
    import site
    user = tmp_path / "usersite"
    (user / "boto3").mkdir(parents=True)
    std = os.path.dirname(os.__file__)
    monkeypatch.setattr(site, "getusersitepackages", lambda: str(user))
    monkeypatch.setattr(sys, "path", [str(tmp_path), std])
    monkeypatch.setenv("CLOUDSITREP_BUNDLED_BOTO3", "0")
    front = launch.import_path()
    assert str(user) not in front and launch.LATE == [str(user)]
    assert not any("vendor-aws" in p for p in front)          # boto3 found there: the bundled copy is not used
    # main() assembles the path: the user site is last, after the standard library
    monkeypatch.setattr(launch, "private_bytecode_cache", lambda: None)
    monkeypatch.setattr(launch, "verify", lambda verbose=False: 0)
    monkeypatch.setenv("CLOUDSITREP_OUTPUT_ROOT", str(tmp_path / "out"))
    import cloudsitrep.cli as cli
    monkeypatch.setattr(cli, "main", lambda argv: 0)
    old_umask = os.umask(0o022)
    try:
        assert launch.main(["list"]) == 0
    finally:
        os.umask(old_umask)
    assert sys.path.index(std) < sys.path.index(str(user)) and sys.path[-1] == str(user)


def test_import_path_resets_late_between_calls(launch, monkeypatch, tmp_path):
    import site
    user = tmp_path / "u"
    (user / "boto3").mkdir(parents=True)
    monkeypatch.setattr(site, "getusersitepackages", lambda: str(user))
    monkeypatch.setattr(sys, "path", [os.path.dirname(os.__file__)])
    monkeypatch.setenv("CLOUDSITREP_BUNDLED_BOTO3", "0")
    launch.import_path()
    assert launch.LATE == [str(user)]
    monkeypatch.setenv("CLOUDSITREP_BUNDLED_BOTO3", "1")
    launch.import_path()
    assert launch.LATE == []


def test_main_module_drops_the_current_folder_from_the_path(monkeypatch, tmp_path):
    import cloudsitrep.__main__ as m
    other = tmp_path / "elsewhere"
    other.mkdir()
    (tmp_path / "boto3.py").write_text("raise SystemExit('planted')\n")
    std = os.path.dirname(os.__file__)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(sys, "path", ["", ".", str(tmp_path), str(other), std])
    m._drop_current_folder()
    assert sys.path == [str(other), std]


def test_python_dash_m_ignores_a_planted_boto3_in_the_current_folder(tmp_path):
    work = tmp_path / "work"
    work.mkdir()
    (work / "boto3.py").write_text("raise SystemExit('PLANTED-BOTO3-IMPORTED')\n")
    env = {k: v for k, v in os.environ.items() if not k.startswith("PYTHON")}
    env["PYTHONPATH"] = str(ROOT)             # stands in for an installed package; not the current folder
    r = subprocess.run([sys.executable, "-m", "cloudsitrep", "--version"], cwd=work, env=env,
                       capture_output=True, text=True, timeout=120)
    assert "PLANTED-BOTO3" not in r.stdout + r.stderr
    assert r.returncode == 0, r.stderr


def test_launcher_refuses_python_3_9(monkeypatch, capsys):
    import runpy
    fake = (3, 9, 18, "final", 0)
    monkeypatch.setattr(sys, "version_info", fake)
    with pytest.raises(SystemExit) as e:
        runpy.run_path(str(ROOT / "launch.py"), run_name="launch_old_python")
    assert e.value.code == 1
    err = capsys.readouterr().err
    assert "needs Python 3.10 or newer (this is 3.9)" in err and "sudo dnf install -y python3.11" in err


def test_no_python_3_9_vendor_or_floor_left():
    spec = importlib.util.spec_from_file_location("make_bundle_b3", ROOT / "tools" / "make_bundle.py")
    mb = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mb)
    assert not any("py39" in d or "py39" in f or v == "3.9" for d, v, f in mb.VENDOR)
    assert not (mb.REQ_DIR / "requirements-vendor-urllib3-py39.txt").exists()
    assert 'requires-python = ">=3.10"' in (ROOT / "pyproject.toml").read_text()
