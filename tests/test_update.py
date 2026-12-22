"""Check for updates (cloudsitrep/update.py): no network, no real git; downloads and git are replaced."""
import hashlib
import importlib.util
import io
import json
import zipfile
from pathlib import Path

import pytest

from cloudsitrep import update as up
from cloudsitrep.cli import main

ROOT = Path(__file__).resolve().parent.parent
NEW = "99.0.0"
REAL_FETCH = up.fetch_latest


# ---- pure helpers ------------------------------------------------------------------------------

def test_version_compare():
    assert up.is_newer("0.25.0", "0.24.0") and up.is_newer("0.24.1", "0.24.0") and up.is_newer("1.0.0", "0.99.9")
    assert up.is_newer("0.10.0", "0.9.0")                       # numeric, not alphabetical
    assert not up.is_newer("0.24.0", "0.24.0") and not up.is_newer("0.23.9", "0.24.0")
    assert up.parse_version("v0.24.0") == (0, 24, 0)
    with pytest.raises(ValueError):
        up.parse_version("latest")


@pytest.mark.parametrize("tag", ["v0.25.0", "v10.2.33"])
def test_tag_validation_accepts_releases(tag):
    assert up.tag_version(tag) == tag[1:]


@pytest.mark.parametrize("tag", ["0.25.0", "v0.25", "v0.25.0-rc1", "v0.25.0/../x", "v1.2.3\n", "V1.2.3", "",
                                 "v0.25.0 ", "../../evil", None, 5, "v1.2.3;rm"])
def test_tag_validation_rejects_odd_tags(tag):
    assert up.tag_version(tag) is None


def test_digests_parsing():
    h = "ab" * 32
    text = f"CloudSitrep 0.25.0\ncloudsitrep-portable.zip SHA-256: {h.upper()}\nSHA256SUMS digest (./run.sh verify): {'cd' * 32}\n"
    assert up.parse_digests(text) == h
    assert up.digests_version(text) == "0.25.0"
    assert up.parse_digests("cloudsitrep-portable.zip SHA-256: abc\n") is None
    assert up.parse_digests("something.zip SHA-256: " + h) is None
    assert up.parse_digests("") is None


def test_only_github_https_urls():
    up._require_https("https://api.github.com/repos/adamwzl/cloudsitrep/releases/latest")
    up._require_https("https://release-assets.githubusercontent.com/x")
    for bad in ("http://github.com/x", "file:///etc/passwd", "https://evilgithub.com/x", "https://github.com.evil.io/x",
                "ftp://github.com/x", "https://example.com/github.com"):
        with pytest.raises(up.UpdateError):
            up._require_https(bad)


def test_parse_counts():
    assert up.parse_counts("1\t4\n") == (1, 4)
    with pytest.raises(up.UpdateError):
        up.parse_counts("garbage")


# ---- safe extraction ---------------------------------------------------------------------------

def _zip(path, members):
    """members: name -> bytes | (bytes, external_attr)"""
    with zipfile.ZipFile(path, "w") as z:
        for name, data in members.items():
            attr = None
            if isinstance(data, tuple):
                data, attr = data
            info = zipfile.ZipInfo(name)
            if attr is not None:
                info.external_attr = attr << 16
            z.writestr(info, data)
    return path


def test_safe_extract_good_zip(tmp_path):
    z = _zip(tmp_path / "a.zip", {"cloudsitrep/": b"", "cloudsitrep/run.sh": b"#!/bin/sh\n",
                                  "cloudsitrep/cloudsitrep/__init__.py": b"x = 1\n"})
    dest = tmp_path / "staged"
    assert up.safe_extract(z, dest) == 2
    assert (dest / "cloudsitrep" / "__init__.py").read_text() == "x = 1\n"
    assert not (dest / "cloudsitrep" / "cloudsitrep").exists()          # the top folder itself is dropped
    import os
    if os.name != "nt":
        assert os.access(dest / "run.sh", os.X_OK)


@pytest.mark.parametrize("name", ["../x", "cloudsitrep/../x", "/etc/passwd", "evil/run.sh", "run.sh",
                                  "cloudsitrep/a/../../b", "C:/x", "cloudsitrep\\..\\x", "cloudsitrep2/x"])
def test_safe_extract_rejects_bad_paths(tmp_path, name):
    z = _zip(tmp_path / "a.zip", {"cloudsitrep/ok.txt": b"ok", name: b"bad"})
    dest = tmp_path / "staged"
    with pytest.raises(up.UpdateError):
        up.safe_extract(z, dest)
    assert not dest.exists()                                            # rejected before anything is written
    assert not (tmp_path / "x").exists()


def test_safe_extract_rejects_symlinks(tmp_path):
    z = _zip(tmp_path / "a.zip", {"cloudsitrep/ok.txt": b"ok", "cloudsitrep/link": (b"/etc/passwd", 0o120777)})
    with pytest.raises(up.UpdateError, match="link"):
        up.safe_extract(z, tmp_path / "staged")


# ---- install detection ---------------------------------------------------------------------------

def _bundle(base, version="0.24.0", name="cloudsitrep", build_info=None):
    root = base / name
    (root / "cloudsitrep").mkdir(parents=True)
    (root / "cloudsitrep" / "__init__.py").write_text(f'__version__ = "{version}"\n')
    (root / "launch.py").write_text("import sys; sys.exit(0)\n")
    (root / "SHA256SUMS").write_text("")
    if build_info is not None:
        (root / "build-info.json").write_text(json.dumps(build_info))
    return root


def test_detect_release_bundle(tmp_path):
    root = _bundle(tmp_path)
    inst = up.detect_install(root / "cloudsitrep")
    assert inst.kind == "release" and inst.root == root.resolve() and "release zip" in inst.describe()


def test_detect_git_bundle(tmp_path):
    src = tmp_path / "src"
    (src / ".git").mkdir(parents=True)
    root = _bundle(tmp_path, build_info={"built_from": "git", "source": str(src), "branch": "main", "commit": "abc1234"})
    inst = up.detect_install(root / "cloudsitrep")
    assert inst.kind == "git-bundle" and inst.source == src
    assert inst.describe() == "built from git main @ abc1234"


def test_detect_git_bundle_whose_checkout_is_gone_updates_like_a_release(tmp_path):
    root = _bundle(tmp_path, build_info={"built_from": "git", "source": str(tmp_path / "gone"), "branch": "main",
                                         "commit": "abc1234"})
    inst = up.detect_install(root / "cloudsitrep")
    assert inst.kind == "release" and "gone" in inst.note


def test_detect_release_build_info_is_a_release(tmp_path):
    root = _bundle(tmp_path, build_info={"built_from": "release"})
    assert up.detect_install(root / "cloudsitrep").kind == "release"


def test_detect_checkout_and_pip(tmp_path, monkeypatch):
    monkeypatch.setattr(up, "pip_source", lambda: (None, False))
    (tmp_path / "co" / "cloudsitrep").mkdir(parents=True)
    (tmp_path / "co" / ".git").mkdir()
    inst = up.detect_install(tmp_path / "co" / "cloudsitrep")
    assert inst.kind == "git-checkout" and inst.source == (tmp_path / "co").resolve()
    (tmp_path / "site" / "cloudsitrep").mkdir(parents=True)
    assert up.detect_install(tmp_path / "site" / "cloudsitrep").kind == "pip"


@pytest.mark.parametrize("editable, cmd", [(False, "pip install ."), (True, "pip install -e .")])
def test_detect_pip_install_from_a_clone(tmp_path, monkeypatch, editable, cmd):
    clone = tmp_path / "clone"
    (clone / ".git").mkdir(parents=True)
    monkeypatch.setattr(up, "pip_source", lambda: (clone, editable))
    (tmp_path / "site" / "cloudsitrep").mkdir(parents=True)
    inst = up.detect_install(tmp_path / "site" / "cloudsitrep")
    assert inst.kind == "pip-checkout" and inst.source == clone and inst.pip == cmd
    assert inst.describe() == f"{cmd} from the git checkout {clone}"


def test_pip_source_reads_direct_url(monkeypatch, tmp_path):
    import importlib.metadata as md

    class Dist:
        def __init__(self, text):
            self.text = text

        def read_text(self, name):
            return self.text if name == "direct_url.json" else None
    url = (tmp_path / "clone").as_uri()
    monkeypatch.setattr(md, "distribution", lambda n: Dist(json.dumps({"url": url, "dir_info": {"editable": True}})))
    assert up.pip_source() == (tmp_path / "clone", True)
    monkeypatch.setattr(md, "distribution", lambda n: Dist(json.dumps({"url": "https://x/y.whl", "archive_info": {}})))
    assert up.pip_source() == (None, False)
    monkeypatch.setattr(md, "distribution", lambda n: Dist(None))
    assert up.pip_source() == (None, False)


# ---- release flow --------------------------------------------------------------------------------

class Release:
    """A fake 'GitHub' for the release-zip flow: serves a real small bundle zip."""

    def __init__(self, tmp_path, monkeypatch, *, verify_exit=0, digest_ok=True, version=NEW, members=None,
                 version_in_zip=None, immutable=True):
        self.urls = []
        files = {
            "cloudsitrep/launch.py": f"import sys; sys.exit({verify_exit})\n".encode(),
            "cloudsitrep/run.sh": b"#!/usr/bin/env bash\n",
            "cloudsitrep/cloudsitrep/__init__.py": f'__version__ = "{version_in_zip or version}"\n'.encode(),
            "cloudsitrep/SHA256SUMS": b"",
        }
        files.update(members or {})
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            for name, data in files.items():
                z.writestr(name, data)
        self.zip = buf.getvalue()
        digest = hashlib.sha256(self.zip if digest_ok else b"other").hexdigest()
        self.digests = (f"CloudSitrep {version}\ncloudsitrep-portable.zip SHA-256: {digest}\n"
                        f"SHA256SUMS digest (./run.sh verify): {'0' * 64}\n").encode()
        self.rel = up.Release(f"v{version}", version, "2026-12-20", f"https://github.com/x/releases/tag/v{version}",
                           immutable)
        monkeypatch.setattr(up, "download", self.download)
        monkeypatch.setattr(up, "fetch_latest", lambda: self.rel)

    def download(self, url, dest, max_bytes, say=None):
        self.urls.append(url)
        data = self.zip if url.endswith(".zip") else self.digests
        assert len(data) <= max_bytes
        Path(dest).write_bytes(data)


@pytest.fixture
def home(tmp_path):
    """An installed release bundle next to a settings folder that must never change."""
    root = _bundle(tmp_path / "home", version="0.24.0")
    (root / "keep.txt").write_text("old copy")
    out = tmp_path / "cloudsitrep-output"
    out.mkdir()
    (out / ".cloudsitrep-menu.json").write_text('{"profile": "x"}')
    return root, out


def _staged(root):
    return sorted(root.parent.glob(f"{root.name}.new-*"))


def _run(root, say, check_only=False, answer=True):
    asked = []

    def confirm(q):
        asked.append(q)
        return answer
    out = up.run_update(check_only, confirm, say, install=up.Install("release", root))
    return out, asked


def test_release_update_swaps_the_folder(tmp_path, monkeypatch, home):
    root, settings = home
    rel = Release(tmp_path, monkeypatch)
    lines = []
    out, asked = _run(root, lines.append)
    assert out.code == 0 and out.stop and asked == [f"Download and install {NEW}?"]
    assert rel.urls == [f"https://github.com/adamwzl/cloudsitrep/releases/download/v{NEW}/DIGESTS.txt",
                        f"https://github.com/adamwzl/cloudsitrep/releases/download/v{NEW}/cloudsitrep-portable.zip"]
    assert up.package_version(root / "cloudsitrep" / "__init__.py") == NEW           # new copy in place
    old = root.parent / "cloudsitrep.old"
    assert (old / "keep.txt").read_text() == "old copy" and not (root / "keep.txt").exists()
    assert not _staged(root)
    assert (settings / ".cloudsitrep-menu.json").read_text() == '{"profile": "x"}'   # settings untouched
    text = "\n".join(lines)
    assert f"Updated to {NEW}" in text and "old copy kept at" in text and "menu" in text and "gh release verify-asset" in text and "Sigstore" in text


def test_release_update_keeps_an_old_folder_that_is_not_its_own(tmp_path, monkeypatch, home):
    root, _ = home
    (root.parent / "cloudsitrep.old").mkdir()
    (root.parent / "cloudsitrep.old" / "stale").write_text("1")
    Release(tmp_path, monkeypatch)
    out, _ = _run(root, lambda s: None)
    assert out.code == 0 and (root.parent / "cloudsitrep.old" / "stale").read_text() == "1"
    assert (root.parent / "cloudsitrep.old-2" / "keep.txt").read_text() == "old copy"


def test_release_update_declined_changes_nothing(tmp_path, monkeypatch, home):
    root, _ = home
    rel = Release(tmp_path, monkeypatch)
    out, asked = _run(root, lambda s: None, answer=False)
    assert out.code == 0 and not out.stop and asked and rel.urls == []
    assert (root / "keep.txt").exists()


def test_windows_update_from_inside_the_folder_stops_before_downloading(tmp_path, monkeypatch, home):
    root, _ = home
    rel = Release(tmp_path, monkeypatch)
    (root / "docs").mkdir(exist_ok=True)
    for cwd in (root, root / "docs"):
        monkeypatch.setattr(up, "_started_inside", lambda r, c=cwd: _inside_as_windows(monkeypatch, c, r))
        lines = []
        out, asked = _run(root, lines.append)
        assert out.code == 4 and not out.stop and not asked and rel.urls == [] and not _staged(root)
        assert f'    cd "{root.parent}"' in lines and "    .\\cloudsitrep\\run.cmd update" in lines
    assert not _inside_as_windows(monkeypatch, root.parent, root)
    (root.parent / "cloudsitrep2").mkdir()
    assert not _inside_as_windows(monkeypatch, root.parent / "cloudsitrep2", root)      # a name that only starts the same


_REAL_INSIDE = up._started_inside


def _inside_as_windows(monkeypatch, cwd, root):
    """The real check with Windows' name and this current directory, on any platform."""
    with monkeypatch.context() as m:
        m.chdir(cwd)
        m.setattr(up, "os", type("os", (), {"name": "nt", "path": up.os.path, "getcwd": staticmethod(up.os.getcwd)}))
        return _REAL_INSIDE(root)


def test_check_only_never_downloads(tmp_path, monkeypatch, home):
    root, _ = home
    rel = Release(tmp_path, monkeypatch)
    lines = []
    out, asked = _run(root, lines.append, check_only=True)
    assert out.code == up.EXIT_AVAILABLE == 10 and not asked and rel.urls == []
    assert any("Latest release: 99.0.0 (published 2026-12-20)" in ln for ln in lines)
    assert any(ln.startswith("This copy: ") and "release zip" in ln for ln in lines)


def test_up_to_date_downloads_nothing(tmp_path, monkeypatch, home):
    from cloudsitrep import __version__
    root, _ = home
    rel = Release(tmp_path, monkeypatch, version=__version__)
    lines = []
    for check_only in (True, False):
        out, asked = _run(root, lines.append, check_only=check_only)
        assert out.code == 0 and not out.stop and not asked and rel.urls == []
    assert "You have the latest release." in lines


def test_digest_mismatch_changes_nothing(tmp_path, monkeypatch, home):
    root, settings = home
    Release(tmp_path, monkeypatch, digest_ok=False)
    lines = []
    out, _ = _run(root, lines.append)
    assert out.code == 4 and not out.stop
    assert "does not match" in "\n".join(lines)
    assert (root / "keep.txt").exists() and not (root.parent / "cloudsitrep.old").exists()
    assert not _staged(root)


def test_verify_failure_removes_the_staged_copy(tmp_path, monkeypatch, home):
    root, _ = home
    Release(tmp_path, monkeypatch, verify_exit=5)
    lines = []
    out, _ = _run(root, lines.append)
    assert out.code == 4 and "integrity check" in "\n".join(lines)
    assert (root / "keep.txt").exists() and not _staged(root)
    assert not (root.parent / "cloudsitrep.old").exists()


def test_wrong_version_inside_the_zip_is_refused(tmp_path, monkeypatch, home):
    root, _ = home
    Release(tmp_path, monkeypatch, version_in_zip="0.1.0")
    out, _ = _run(root, lambda s: None)
    assert out.code == 4 and (root / "keep.txt").exists()
    assert not _staged(root)


def test_unsafe_zip_is_refused_and_leaves_nothing(tmp_path, monkeypatch, home):
    root, _ = home
    Release(tmp_path, monkeypatch, members={"cloudsitrep/../escape.txt": b"x"})
    out, _ = _run(root, lambda s: None)
    assert out.code == 4 and (root / "keep.txt").exists()
    assert not (root.parent / "escape.txt").exists() and not _staged(root)


def test_swap_failure_rolls_back_and_keeps_the_verified_copy(tmp_path, monkeypatch, home):
    """Windows: the folder is in use, so the second rename (or the first) can fail."""
    import os
    root, _ = home
    Release(tmp_path, monkeypatch)
    real = os.rename
    calls = []

    def flaky(a, b):
        calls.append((Path(a).name, Path(b).name))
        if Path(a).name.startswith("cloudsitrep.new-"):
            raise PermissionError("in use")
        return real(a, b)
    monkeypatch.setattr(up.os, "rename", flaky)
    lines = []
    out, _ = _run(root, lines.append)
    assert out.code == 4 and out.stop
    assert (root / "keep.txt").exists()                                   # rolled back to the old copy
    assert (_staged(root)[0] / "launch.py").exists()   # verified copy left in place
    assert "close this window" in "\n".join(lines).lower() and not (root.parent / "cloudsitrep.old").exists()


def test_first_rename_failure_leaves_everything(tmp_path, monkeypatch, home):
    import os
    root, _ = home
    Release(tmp_path, monkeypatch)

    def locked(a, b):
        raise PermissionError("in use")
    monkeypatch.setattr(up.os, "rename", locked)
    out, _ = _run(root, lambda s: None)
    assert out.code == 4 and (root / "keep.txt").exists()
    assert _staged(root)[0].is_dir()
    assert os.path.isdir(root)


def test_network_error_prints_manual_steps(monkeypatch, home):
    root, _ = home

    def boom():
        raise up.NetworkError("URLError: Name or service not known")
    monkeypatch.setattr(up, "fetch_latest", boom)
    lines = []
    out, asked = _run(root, lines.append, check_only=True)
    text = "\n".join(lines)
    assert out.code == up.EXIT_FAILED == 4 and not out.stop and not asked
    assert "Could not reach GitHub" in text and "curl -fsSLO" in text and "sha256sum" in text and "DIGESTS.txt" in text
    assert "unzip" in text and "gh release verify-asset" in text
    lines.clear()
    out, _ = _run(root, lines.append)                                     # also without --check
    assert out.code == 4


def test_pip_install_only_reports(monkeypatch, tmp_path):
    monkeypatch.setattr(up, "fetch_latest", lambda: up.Release("v99.0.0", NEW, "2026-12-20", "https://x", True))
    lines = []
    out = up.run_update(True, None, lines.append, install=up.Install("pip", tmp_path))
    assert out.code == 10 and any("pip install -U" in ln for ln in lines)


def test_cli_update_check_exit_codes(monkeypatch, capsys, home):
    root, _ = home
    monkeypatch.setattr(up, "detect_install", lambda *a: up.Install("release", root))
    monkeypatch.setattr(up, "fetch_latest", lambda: up.Release("v99.0.0", NEW, "2026-12-20", "https://x", True))
    assert main(["update", "--check"]) == 10
    assry = capsys.readouterr().out
    assert "Latest release: 99.0.0" in assry

    def boom():
        raise up.NetworkError("no route")
    monkeypatch.setattr(up, "fetch_latest", boom)
    assert main(["update", "--check"]) == 4
    # without --check and with no answer available (closed stdin) nothing is changed
    monkeypatch.setattr(up, "fetch_latest", lambda: up.Release("v99.0.0", NEW, "2026-12-20", "https://x", True))
    monkeypatch.setattr("builtins.input", lambda p="": (_ for _ in ()).throw(EOFError()))
    assert main(["update"]) == 0 and (root / "SHA256SUMS").exists()


def _api(monkeypatch, **extra):
    body = {"tag_name": f"v{NEW}", "published_at": "2026-12-20T00:00:00Z", **extra}
    monkeypatch.setattr(up, "http_get", lambda url, n, accept="*/*": json.dumps(body).encode())


def test_fetch_latest_records_immutable_only_when_exactly_true(monkeypatch):
    _api(monkeypatch, immutable=True)
    assert up.fetch_latest().immutable is True
    for bad in (False, "true", 1, None):
        _api(monkeypatch, immutable=bad)
        assert up.fetch_latest().immutable is False
    _api(monkeypatch)                                           # field missing
    assert up.fetch_latest().immutable is False


@pytest.mark.parametrize("flag", [False, None, "true"])
def test_mutable_release_is_refused_before_any_download(tmp_path, monkeypatch, home, flag):
    root, _ = home
    fake = Release(tmp_path, monkeypatch)
    _api(monkeypatch, **({} if flag is None else {"immutable": flag}))
    monkeypatch.setattr(up, "fetch_latest", REAL_FETCH)
    lines = []
    out, asked = _run(root, lines.append)
    text = "\n".join(lines)
    assert out.code == 4 and not out.stop and not asked and fake.urls == []
    assert "does not mark release v99.0.0 immutable" in text and "gh release verify v99.0.0" in text
    assert "OFFLINE-UPDATE.md" in text and (root / "keep.txt").exists() and not _staged(root)


def test_install_release_itself_refuses_a_mutable_release(tmp_path, monkeypatch, home):
    root, _ = home
    fake = Release(tmp_path, monkeypatch, immutable=False)
    out = up.install_release(up.Install("release", root), fake.rel, lambda s: None)
    assert out.code == 4 and fake.urls == [] and (root / "keep.txt").exists()


def test_check_only_notes_a_mutable_release(tmp_path, monkeypatch, home):
    root, _ = home
    Release(tmp_path, monkeypatch, immutable=False)
    lines = []
    out, _ = _run(root, lines.append, check_only=True)
    assert out.code == 10 and "would be refused" in "\n".join(lines)


def test_staging_folder_is_unpredictable_and_symlinks_are_not_followed(tmp_path, monkeypatch, home):
    root, _ = home
    Release(tmp_path, monkeypatch)
    victim = tmp_path / "victim"
    victim.mkdir()
    (victim / "precious").write_text("1")
    try:
        (root.parent / f"cloudsitrep.new-{NEW}").symlink_to(victim, target_is_directory=True)
        (root.parent / "cloudsitrep.old").symlink_to(victim, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks not available")
    out, _ = _run(root, lambda s: None)
    assert out.code == 0 and (victim / "precious").read_text() == "1" and not (victim / "launch.py").exists()


def test_rmtree_on_a_link_only_unlinks_it(tmp_path, monkeypatch):
    """Same as below without needing symlink rights (Windows)."""
    d = tmp_path / "d"
    d.mkdir()
    (d / "f").write_text("1")
    unlinked = []
    monkeypatch.setattr(up.os.path, "islink", lambda p: str(p) == str(d))
    monkeypatch.setattr(up.os, "unlink", unlinked.append)
    up._rmtree(d)
    assert unlinked == [d] and (d / "f").exists()


def test_rmtree_unlinks_a_symlink_and_leaves_its_target(tmp_path):
    target = tmp_path / "t"
    target.mkdir()
    (target / "f").write_text("1")
    link = tmp_path / "l"
    try:
        link.symlink_to(target, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks not available")
    up._rmtree(link)
    assert not link.exists() and not link.is_symlink() and (target / "f").exists()
    d = tmp_path / "d"
    (d / "sub").mkdir(parents=True)
    (d / "sub" / "inner").symlink_to(target, target_is_directory=True)
    up._rmtree(d)
    assert not d.exists() and (target / "f").exists()


# ---- git flow ------------------------------------------------------------------------------------

class FakeGit:
    def __init__(self, monkeypatch, *, behind=3, ahead=0, dirty=False, upstream="origin/main", fetch_rc=0):
        self.calls, self.rebuilds = [], []
        self.behind, self.ahead, self.dirty, self.upstream, self.fetch_rc = behind, ahead, dirty, upstream, fetch_rc
        monkeypatch.setattr(up, "_git", self.git)
        monkeypatch.setattr(up, "_have_git", lambda: True)
        monkeypatch.setattr(up, "_rebuild", lambda src, dest: self.rebuilds.append((src, dest)) or 0)

    def git(self, src, *args, timeout=0):
        self.calls.append(args)
        a = args
        if a[0] == "fetch":
            return self.fetch_rc, "" if self.fetch_rc == 0 else "fatal: unable to access"
        if a[:3] == ("rev-parse", "--abbrev-ref", "HEAD"):
            return 0, "main\n"
        if a[:2] == ("rev-parse", "--short"):
            return 0, "abc1234\n"
        if a[0] == "status":
            return 0, " M cloudsitrep/cli.py\n" if self.dirty else ""
        if a[:3] == ("rev-parse", "--abbrev-ref", "@{u}"):
            return (0, self.upstream + "\n") if self.upstream else (128, "fatal: no upstream")
        if a == ("rev-parse", "@{u}"):
            return 0, "f" * 40 + "\n"
        if a[0] == "rev-list":
            return 0, f"{self.ahead}\t{self.behind}\n"
        if a[0] == "log":
            return 0, "".join(f"c{i:06d} commit {i}\n" for i in range(min(self.behind, 10)))
        if a[0] == "show":
            return 0, '__version__ = "99.0.0"\n'
        if a[0] == "merge":
            return 0, "Fast-forward\n"
        raise AssertionError(a)

    @property
    def pulled(self):
        return [c for c in self.calls if c[0] == "merge"]


def _git_run(monkeypatch, tmp_path, kind="git-bundle", check_only=False, answer=True, pip="", **kw):
    monkeypatch.setattr(up, "fetch_latest", lambda: up.Release("v99.0.0", NEW, "2026-12-20", "https://x", True))
    fg = FakeGit(monkeypatch, **kw)
    root = _bundle(tmp_path / "h", version="0.24.0")
    src = tmp_path / "src"
    src.mkdir(exist_ok=True)
    inst = up.Install(kind, root if kind == "git-bundle" else src, src, "main", "abc1234", pip=pip)
    lines, asked = [], []
    out = up.run_update(check_only, lambda q: asked.append(q) or answer, lines.append, install=inst)
    return out, fg, lines, asked, root, src


def test_git_bundle_behind_pulls_and_rebuilds(monkeypatch, tmp_path):
    out, fg, lines, asked, root, src = _git_run(monkeypatch, tmp_path)
    assert out.code == 0 and out.stop
    assert asked == [f"Pull these 3 commits and rebuild {root}?"]
    assert fg.pulled == [("merge", "--ff-only", "f" * 40)] and fg.rebuilds == [(src, root)]
    assert ("fetch", "--tags", "--quiet") in fg.calls
    text = "\n".join(lines)
    assert "3 new commits on origin/main, version 99.0.0" in text and "c000000 commit 0" in text
    assert "Start the menu again" in text and "menu" in text


def test_git_bundle_check_only_changes_nothing(monkeypatch, tmp_path):
    out, fg, lines, asked, root, src = _git_run(monkeypatch, tmp_path, check_only=True)
    assert out.code == 10 and not asked and not fg.pulled and not fg.rebuilds


def test_git_up_to_date(monkeypatch, tmp_path):
    out, fg, lines, asked, *_ = _git_run(monkeypatch, tmp_path, behind=0)
    assert out.code == 0 and not out.stop and not asked and not fg.pulled
    assert any("Up to date with origin/main" in ln for ln in lines)


def test_git_dirty_tree_is_not_pulled(monkeypatch, tmp_path):
    out, fg, lines, asked, *_ = _git_run(monkeypatch, tmp_path, dirty=True)
    assert out.code == 0 and not out.stop and not asked and not fg.pulled and not fg.rebuilds
    assert "uncommitted changes" in "\n".join(lines)


def test_git_diverged_or_no_upstream_is_not_pulled(monkeypatch, tmp_path):
    out, fg, lines, asked, *_ = _git_run(monkeypatch, tmp_path, ahead=2)
    assert not fg.pulled and not asked and "diverged" in "\n".join(lines)
    out, fg, lines, asked, *_ = _git_run(monkeypatch, tmp_path / "b", upstream="")
    assert not fg.pulled and not asked and "no upstream" in "\n".join(lines)


def test_git_declined_changes_nothing(monkeypatch, tmp_path):
    out, fg, lines, asked, *_ = _git_run(monkeypatch, tmp_path, answer=False)
    assert asked and out.code == 0 and not out.stop and not fg.pulled and not fg.rebuilds


def test_git_checkout_pulls_without_rebuild(monkeypatch, tmp_path):
    out, fg, lines, asked, root, src = _git_run(monkeypatch, tmp_path, kind="git-checkout")
    assert asked == ["Pull these 3 commits?"] and fg.pulled and not fg.rebuilds and out.stop
    assert "If you also installed it with pip install ., run that again" in "\n".join(lines)


@pytest.mark.parametrize("cmd", ["pip install .", "pip install -e ."])
def test_pip_install_from_a_clone_pulls_then_says_to_reinstall(monkeypatch, tmp_path, cmd):
    out, fg, lines, asked, root, src = _git_run(monkeypatch, tmp_path, kind="pip-checkout", pip=cmd)
    assert asked == ["Pull these 3 commits?"] and fg.pulled and not fg.rebuilds and out.stop and out.code == 0
    assert f"Now install it again so pip picks up the new code:  cd {src} && {cmd}" in "\n".join(lines)


def test_git_fetch_failure_and_no_git(monkeypatch, tmp_path):
    out, fg, lines, asked, *_ = _git_run(monkeypatch, tmp_path, fetch_rc=1)
    assert out.code == 4 and not fg.pulled
    monkeypatch.setattr(up, "_have_git", lambda: False)
    lines.clear()
    out = up.run_update(False, None, lines.append, install=up.Install("git-checkout", tmp_path, tmp_path))
    assert out.code == 4 and "git was not found" in "\n".join(lines)


def test_git_mode_works_when_github_api_is_unreachable(monkeypatch, tmp_path):
    def boom():
        raise up.NetworkError("no route")
    out, fg, lines, asked, *_ = _git_run(monkeypatch, tmp_path, behind=0)
    monkeypatch.setattr(up, "fetch_latest", boom)
    lines.clear()
    out = up.run_update(True, None, lines.append, install=up.Install("git-checkout", tmp_path, tmp_path))
    assert out.code == 0 and any("Checking the git remote instead" in ln for ln in lines)


# ---- the menu ------------------------------------------------------------------------------------

@pytest.fixture
def menu_env(tmp_path, monkeypatch):
    for v in ("CLOUDSITREP_FIPS", "CLOUDSITREP_ORGANIZATION", "CLOUDSITREP_MARKING", "CLOUDSITREP_OUTPUT",
              "CLOUDSITREP_BOUNDARY", "AWS_PROFILE"):
        monkeypatch.delenv(v, raising=False)
    monkeypatch.setenv("AWS_CONFIG_FILE", str(tmp_path / "no-config"))
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(tmp_path / "no-credentials"))
    monkeypatch.setenv("CLOUDSITREP_OUTPUT_ROOT", str(tmp_path / "root"))
    return tmp_path


def test_menu_option_7_b_returns_to_the_main_menu(monkeypatch, capsys, menu_env, home):
    root, _ = home
    rel = Release(menu_env, monkeypatch)
    monkeypatch.setattr(up, "detect_install", lambda *a: up.Install("release", root))
    answers = iter(["7", "b", "q"])
    prompts = []
    monkeypatch.setattr("builtins.input", lambda p="": prompts.append(p) or next(answers))
    assert main(["menu"]) == 0
    out = capsys.readouterr().out
    assert "7. Check for updates" in out and "Example: once a month" in out
    assert out.count("What do you want to do?") == 2              # back at the main menu after b
    assert "Download and install 99.0.0? (Y/n)" in prompts[1] and rel.urls == []
    assert (root / "keep.txt").exists()


def test_menu_option_7_up_to_date_goes_back_to_the_menu(monkeypatch, capsys, menu_env, home):
    from cloudsitrep import __version__
    root, _ = home
    Release(menu_env, monkeypatch, version=__version__)
    monkeypatch.setattr(up, "detect_install", lambda *a: up.Install("release", root))
    answers = iter(["7", "q"])
    monkeypatch.setattr("builtins.input", lambda p="": next(answers))
    assert main(["menu"]) == 0
    out = capsys.readouterr().out
    assert "You have the latest release." in out and out.count("What do you want to do?") == 2


def test_menu_option_7_update_ends_the_menu(monkeypatch, capsys, menu_env, home):
    root, _ = home
    Release(menu_env, monkeypatch)
    monkeypatch.setattr(up, "detect_install", lambda *a: up.Install("release", root))
    answers = iter(["7", ""])                                   # Enter = yes; no further prompt may be asked
    monkeypatch.setattr("builtins.input", lambda p="": next(answers))
    assert main(["menu"]) == 0
    assert "Updated to 99.0.0" in capsys.readouterr().out
    assert up.package_version(root / "cloudsitrep" / "__init__.py") == NEW


def test_menu_rejects_9(monkeypatch, capsys, menu_env):
    answers = iter(["9", "q"])
    monkeypatch.setattr("builtins.input", lambda p="": next(answers))
    assert main(["menu"]) == 0 and "Choose 1-8 or q." in capsys.readouterr().out


# ---- make_bundle ---------------------------------------------------------------------------------

def test_make_bundle_writes_build_info_only_with_source(tmp_path, monkeypatch):
    spec = importlib.util.spec_from_file_location("make_bundle_t", ROOT / "tools" / "make_bundle.py")
    mb = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mb)
    monkeypatch.setattr(mb, "VENDOR", [])                       # no pip, no network
    mb.main(tmp_path / "rel")
    assert not (tmp_path / "rel" / "cloudsitrep" / "build-info.json").exists()
    mb.main(tmp_path / "git", ROOT)
    bundle = tmp_path / "git" / "cloudsitrep"
    info = json.loads((bundle / "build-info.json").read_text())
    assert info["built_from"] == "git" and info["source"] == str(ROOT.resolve()) and "branch" in info and "commit" in info
    sums = (bundle / "SHA256SUMS").read_text()
    assert "  build-info.json\n" in sums                         # integrity-protected
    assert "build-info.json" not in (tmp_path / "rel" / "cloudsitrep" / "SHA256SUMS").read_text()
    # the launcher accepts the bundle, and a tampered build-info.json is caught
    import subprocess
    import sys

    def verify():
        return subprocess.run([sys.executable, "-I", "-B", "-X", "utf8", str(bundle / "launch.py"), "verify"],
                              capture_output=True, text=True, timeout=120)
    assert verify().returncode == 0
    (bundle / "build-info.json").write_text('{"built_from": "git", "source": "/elsewhere"}')
    r = verify()
    assert r.returncode == 5 and "modified: build-info.json" in r.stderr


def test_from_git_passes_the_source():
    text = (ROOT / "tools" / "from-git.sh").read_text()
    assert '--source "$SRC"' in text


def test_make_bundle_git_info_without_git(tmp_path, monkeypatch):
    """CI's container has no git: the build still records the checkout, with branch and commit blank."""
    spec = importlib.util.spec_from_file_location("make_bundle_nogit", ROOT / "tools" / "make_bundle.py")
    mb = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mb)

    def no_git(*a, **k):
        raise FileNotFoundError(2, "No such file or directory", "git")
    monkeypatch.setattr(mb.subprocess, "run", no_git)
    info = mb.git_info(tmp_path)
    assert info == {"built_from": "git", "source": str(tmp_path.resolve()), "branch": "", "commit": ""}


# ---- TLS: Python 3.13's strict flag is cleared, nothing else ----------------------------------

def test_tls_context_clears_only_the_strict_flag():
    import ssl
    ctx = up.tls_context()
    assert not ctx.verify_flags & getattr(ssl, "VERIFY_X509_STRICT", 0)
    assert ctx.verify_mode == ssl.CERT_REQUIRED
    assert ctx.check_hostname is True


def test_open_uses_the_tls_context(monkeypatch):
    import ssl
    import urllib.request
    seen = {}
    real = urllib.request.build_opener

    def capture(*handlers):
        seen["https"] = [h for h in handlers if isinstance(h, urllib.request.HTTPSHandler)]
        opener = real(*handlers)
        monkeypatch.setattr(opener, "open", lambda req, timeout=None: "resp")
        return opener

    monkeypatch.setattr(urllib.request, "build_opener", capture)
    assert up._open("https://api.github.com/repos/x/y", "*/*") == "resp"
    (handler,) = seen["https"]
    assert not handler._context.verify_flags & getattr(ssl, "VERIFY_X509_STRICT", 0)
    assert handler._context.verify_mode == ssl.CERT_REQUIRED


def test_certificate_failure_explains_https_inspection(monkeypatch):
    import ssl
    import urllib.error
    import urllib.request
    real = urllib.request.build_opener

    def failing(*handlers):
        opener = real(*handlers)

        def boom(req, timeout=None):
            raise urllib.error.URLError(ssl.SSLCertVerificationError(1, "certificate verify failed"))
        monkeypatch.setattr(opener, "open", boom)
        return opener

    monkeypatch.setattr(urllib.request, "build_opener", failing)
    with pytest.raises(up.NetworkError) as e:
        up._open("https://api.github.com/repos/x/y", "*/*")
    assert "SSLCertVerificationError" in str(e.value)
    assert "inspects HTTPS" in str(e.value)
