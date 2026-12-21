"""Security hardening, batch 2: verify (links, build-info.json), member role trust, pinned vendor files."""
import hashlib
import importlib.util
import json
import os
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


def _launch():
    spec = importlib.util.spec_from_file_location("launch_under_test", ROOT / "launch.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _bundle(tmp_path, extra=()):
    """A tiny bundle: three files and a SHA256SUMS that lists them and `extra`."""
    dest = tmp_path / "cloudsitrep"
    (dest / "cloudsitrep").mkdir(parents=True)
    (dest / "launch.py").write_text("x = 1\n")
    (dest / "cloudsitrep" / "__init__.py").write_text("y = 2\n")
    for name in extra:
        (dest / name).write_text("{}\n")
    files = sorted(p for p in dest.rglob("*") if p.is_file())
    (dest / "SHA256SUMS").write_text("".join(
        f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.relative_to(dest).as_posix()}\n" for p in files))
    return dest


def _verify(mod, dest, capsys):
    mod.HERE = str(dest)
    rc = mod.verify()
    return rc, capsys.readouterr().err


def test_verify_accepts_a_clean_bundle(tmp_path, capsys):
    assert _verify(_launch(), _bundle(tmp_path), capsys)[0] == 0


def _symlink(link, target, is_dir):
    try:
        link.symlink_to(target, target_is_directory=is_dir)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks not available")


@pytest.mark.parametrize("is_dir", [True, False])
def test_verify_fails_on_a_symlink(tmp_path, capsys, is_dir):
    dest = _bundle(tmp_path)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (elsewhere / "evil.py").write_text("print(1)\n")
    _symlink(dest / "vendor", elsewhere if is_dir else elsewhere / "evil.py", is_dir)
    rc, err = _verify(_launch(), dest, capsys)
    assert rc == 5 and "unexpected link: vendor" in err


def test_verify_link_check_uses_islink(tmp_path, capsys, monkeypatch):
    """Same check without needing symlink rights (Windows): os.path.islink says a name is a link."""
    dest = _bundle(tmp_path)
    (dest / "docs").mkdir()
    mod = _launch()
    real = os.path.islink
    monkeypatch.setattr(mod.os.path, "islink", lambda p: str(p).endswith("docs") or real(p))
    rc, err = _verify(mod, dest, capsys)
    assert rc == 5 and "unexpected link: docs" in err


def test_verify_fails_on_an_unlisted_build_info(tmp_path, capsys):
    dest = _bundle(tmp_path)
    (dest / "build-info.json").write_text(json.dumps({"built_from": "git", "source": "/somewhere"}))
    rc, err = _verify(_launch(), dest, capsys)
    assert rc == 5 and "unexpected file: build-info.json" in err


def test_verify_accepts_a_listed_build_info(tmp_path, capsys):
    assert _verify(_launch(), _bundle(tmp_path, extra=["build-info.json"]), capsys)[0] == 0


def test_verify_fails_when_a_listed_build_info_changed(tmp_path, capsys):
    dest = _bundle(tmp_path, extra=["build-info.json"])
    (dest / "build-info.json").write_text('{"built_from": "git"}\n')
    rc, err = _verify(_launch(), dest, capsys)
    assert rc == 5 and "modified: build-info.json" in err


# ---- the member role trusts the hub role, not the whole hub account ----------------------------------

def test_member_role_trust_is_limited_to_the_hub_role():
    tpl = json.loads((ROOT / "policies" / "cloudsitrep-member-role.cfn.json").read_text())
    trust = tpl["Resources"]["CloudSitrepRole"]["Properties"]["AssumeRolePolicyDocument"]["Statement"][0]
    assert trust["Principal"]["AWS"]["Fn::Sub"] == "arn:${AWS::Partition}:iam::${HubAccountId}:root"
    cond = trust["Condition"]["ArnLike"]["aws:PrincipalArn"]["Fn::Sub"]
    assert cond == "arn:${AWS::Partition}:iam::${HubAccountId}:role/${HubRoleName}"
    p = tpl["Parameters"]["HubRoleName"]
    assert p["Default"] and re.fullmatch(p["AllowedPattern"], p["Default"])
    assert not re.fullmatch(p["AllowedPattern"], "x y")


# ---- bundled packages are pinned by hash -------------------------------------------------------------

def _make_bundle():
    spec = importlib.util.spec_from_file_location("make_bundle_b2", ROOT / "tools" / "make_bundle.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_every_vendored_package_is_pinned_with_a_hash():
    mb = _make_bundle()
    assert [f for _, _, f in mb.VENDOR] == ["requirements-vendor.txt", "requirements-vendor-aws.txt", "requirements-vendor-urllib3.txt",
                                            "requirements-vendor-urllib3-py39.txt"]
    for _, _, f in mb.VENDOR:
        lines = [ln for ln in (mb.REQ_DIR / f).read_text().splitlines() if ln.strip() and not ln.startswith("#")]
        assert lines
        for ln in lines:
            assert re.fullmatch(r"[A-Za-z0-9_.-]+==[0-9][A-Za-z0-9.]* --hash=sha256:[0-9a-f]{64}", ln), ln
        assert all("==" in p and "--hash" not in p for p in mb.pins(f))      # pip-audit input stays plain pins


def test_pip_is_isolated_from_the_environment(monkeypatch):
    mb = _make_bundle()
    seen = {}
    monkeypatch.setattr(mb.subprocess, "run", lambda cmd, **kw: seen.update(cmd=cmd, env=kw["env"]))
    monkeypatch.setenv("PIP_INDEX_URL", "https://evil.example/simple")
    monkeypatch.setenv("PIP_EXTRA_INDEX_URL", "https://evil.example/extra")
    mb.pip("download", "-r", "x.txt")
    assert "--isolated" in seen["cmd"] and not [k for k in seen["env"] if k.startswith("PIP_")]
    src = (ROOT / "tools" / "make_bundle.py").read_text()
    assert "--require-hashes" in src and '"--index-url", INDEX_URL' in src and "https://pypi.org/simple" in src
