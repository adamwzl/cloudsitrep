"""Package all of a scan's exports into ONE zip, with separate folders:

    <name> - AWS Reports - <Mon YYYY>.zip
      Asset Inventory/     inventory workbook, Integrated Inventory Workbook, CSV folder, JSON
      Security Evidence/   NIST 800-53 Security Evidence workbook
      Scan Errors/         only when something could not be read

The folders keep security results apart from the inventory, so each can be shared on its own.
"""
from __future__ import annotations

import os
import zipfile
from pathlib import Path

FOLDERS = ("Asset Inventory", "Security Evidence", "Scan Errors")


def folder_for(name: str) -> str:
    if " - Scan Errors" in name:
        return "Scan Errors"
    if "NIST 800-53 Security Evidence" in name:
        return "Security Evidence"
    return "Asset Inventory"


def zip_name(inventory_base: str) -> str:
    """'<name> - AWS Asset Inventory - Dec 2026' -> '<name> - AWS Reports - Dec 2026.zip'."""
    return inventory_base.replace("AWS Asset Inventory", "AWS Reports", 1) + ".zip"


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
