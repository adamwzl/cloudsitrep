"""A bundle built from git between releases says so in its version (it reported the last release before)."""
import json

import cloudsitrep
from cloudsitrep import __version__, version_label


def _fake_bundle(tmp_path, monkeypatch, info):
    pkg = tmp_path / "cloudsitrep"
    pkg.mkdir()
    if info is not None:
        (tmp_path / "build-info.json").write_text(info if isinstance(info, str) else json.dumps(info))
    monkeypatch.setattr(cloudsitrep, "__file__", str(pkg / "__init__.py"))


def test_release_bundle_shows_the_plain_version(tmp_path, monkeypatch):
    _fake_bundle(tmp_path, monkeypatch, None)
    assert version_label() == __version__


def test_git_bundle_shows_the_commit(tmp_path, monkeypatch):
    _fake_bundle(tmp_path, monkeypatch, {"built_from": "git", "source": "/x", "branch": "main", "commit": "dcfe44b"})
    assert version_label() == f"{__version__}+git.dcfe44b"


def test_git_bundle_without_a_commit_still_says_git(tmp_path, monkeypatch):
    _fake_bundle(tmp_path, monkeypatch, {"built_from": "git", "commit": ""})
    assert version_label() == f"{__version__}+git"


def test_bad_build_info_is_ignored(tmp_path, monkeypatch):
    _fake_bundle(tmp_path, monkeypatch, "not json")
    assert version_label() == __version__


def test_odd_commit_text_is_not_shown(tmp_path, monkeypatch):
    _fake_bundle(tmp_path, monkeypatch, {"built_from": "git", "commit": "abc 1234"})
    assert version_label() == f"{__version__}+git"


def test_version_option_uses_the_label(tmp_path, monkeypatch, capsys):
    import pytest
    from cloudsitrep.cli import main
    _fake_bundle(tmp_path, monkeypatch, {"built_from": "git", "commit": "dcfe44b"})
    with pytest.raises(SystemExit):
        main(["--version"])
    assert f"{__version__}+git.dcfe44b" in capsys.readouterr().out
