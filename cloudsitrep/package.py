"""Package all of a scan's exports into ONE zip, with separate folders:

    <name> - AWS Situation Report - <D Mon YYYY>.zip   (the day the scan started, UTC)
      Report/              the report workbook, CSV folder, JSON
      Scan Errors/         only when something could not be read
      Data/                the scan's raw data, for `combine` (CLOUDSITREP_SCANDATA=off leaves it out)
      Combine All Reports/ step-by-step guide to combining several accounts' zips (only with Data/)
"""
from __future__ import annotations

import os
import zipfile
from pathlib import Path

FOLDERS = ("Report", "Scan Errors", "Data", "Combine All Reports")


def folder_for(name: str) -> str:
    if " - Scan Errors" in name:
        return "Scan Errors"
    if " - Scan Data" in name:
        return "Data"
    if name == "How to Combine All Reports.txt":
        return "Combine All Reports"
    return "Report"


def zip_name(inventory_base: str) -> str:
    """'<name> - AWS Situation Report - 17 Dec 2026' -> '<name> - AWS Situation Report - 17 Dec 2026.zip'."""
    return inventory_base + ".zip"


def package(outputs: list[Path], dest_dir: Path, inventory_base: str) -> Path:
    """Zip the given output files/folders into dest_dir; never overwrites an earlier zip."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    target = dest_dir / zip_name(inventory_base)
    n = 2
    while target.exists():
        target = dest_dir / f"{target.stem.rsplit(' (', 1)[0]} ({n}).zip"
        n += 1
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh, zipfile.ZipFile(fh, "w", zipfile.ZIP_DEFLATED) as z:
        for out in sorted(Path(p) for p in outputs):
            folder = folder_for(out.name)
            files = sorted(f for f in out.rglob("*") if f.is_file()) if out.is_dir() else [out]
            for f in files:
                z.write(f, f"{folder}/{f.relative_to(out.parent).as_posix()}")
    return target


def contents(zip_path: Path) -> list[tuple[str, str]]:
    """(folder, top-level item) pairs, for printing what the download holds."""
    seen: dict[str, set] = {}
    for name in zipfile.ZipFile(zip_path).namelist():
        parts = name.split("/")
        if len(parts) > 1:
            seen.setdefault(parts[0], set()).add(parts[1])
    return [(f, item) for f in FOLDERS for item in sorted(seen.get(f, ()))]
