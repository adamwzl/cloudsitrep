"""`./run.sh` with no arguments: the menu at a terminal, a full scan without one (cron, a scheduled task)."""
import importlib.util
import sys
from pathlib import Path

import pytest


@pytest.fixture
def launch(monkeypatch, tmp_path):
    spec = importlib.util.spec_from_file_location("launch_default", Path(__file__).resolve().parent.parent / "launch.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    old_prefix = sys.pycache_prefix
    import os
    old_umask = os.umask(0o022)
    os.umask(old_umask)
    monkeypatch.setattr(sys, "path", list(sys.path))      # main() rewrites the import path
    monkeypatch.setattr(mod, "private_bytecode_cache", lambda: None)
    monkeypatch.setattr(mod, "verify", lambda verbose=False: 0)
    monkeypatch.setattr(mod, "import_path", lambda: [])
    monkeypatch.setenv("CLOUDSITREP_OUTPUT_ROOT", str(tmp_path))
    calls = []
    import cloudsitrep.cli as cli
    monkeypatch.setattr(cli, "main", lambda argv: calls.append(list(argv)) or 0)
    mod.calls = calls
    yield mod
    sys.pycache_prefix = old_prefix
    os.umask(old_umask)                                    # main() sets 077


class _Tty:
    def __init__(self, tty):
        self.tty = tty

    def isatty(self):
        return self.tty


def _ends(monkeypatch, tty):
    monkeypatch.setattr(sys, "stdin", _Tty(tty))
    monkeypatch.setattr(sys, "stdout", _Tty(tty))


def test_no_arguments_at_a_terminal_opens_the_menu(launch, monkeypatch):
    _ends(monkeypatch, True)
    assert launch.main([]) == 0
    assert launch.calls == [["menu"]]


def test_no_arguments_without_a_terminal_runs_a_full_scan(launch, monkeypatch):
    _ends(monkeypatch, False)
    assert launch.main([]) == 0
    (argv,) = launch.calls
    assert argv[0] == "scan" and "xlsx,html,csv" in argv


def test_scan_and_options_still_scan_at_a_terminal(launch, monkeypatch):
    _ends(monkeypatch, True)
    launch.main(["scan"])
    launch.main(["-s", "patching"])
    assert [c[0] for c in launch.calls] == ["scan", "scan"]
    assert "patching" in launch.calls[1]


def test_interactive_needs_both_ends(monkeypatch, launch):
    monkeypatch.setattr(sys, "stdin", _Tty(True))
    monkeypatch.setattr(sys, "stdout", _Tty(False))
    assert launch.interactive() is False
