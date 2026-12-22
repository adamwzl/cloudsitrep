#!/usr/bin/env python3
"""Rewrite the files in policies/ from the collectors' declared actions (`cloudsitrep policy`).

    python3 tools/make_policies.py [OUT_DIR]
"""
import contextlib
import io
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from cloudsitrep.cli import main  # noqa: E402

FILES = {
    "cloudsitrep-readonly.json": [],
    "cloudsitrep-readonly-1.json": ["--part", "1"],
    "cloudsitrep-readonly-2.json": ["--part", "2"],
    "cloudsitrep-hub.json": ["--hub"],
    "cloudsitrep-member-role.cfn.json": ["--member-role-template"],
}


def write(out: Path) -> None:
    out.mkdir(parents=True, exist_ok=True)
    for name, args in FILES.items():
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            main(["policy", *args])
        (out / name).write_text(buf.getvalue(), encoding="utf-8")


if __name__ == "__main__":
    write(Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "policies")
