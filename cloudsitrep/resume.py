"""Resume a scan that was cut off (an AWS CloudShell session that timed out, a closed laptop, Ctrl+C).

CloudShell ends a session after 20-30 minutes without keyboard input (10 in GovCloud) and stops the
processes in it; only the home folder survives. So every task (one collector in one region) that
finishes is saved at once, compressed, under <output>/.cloudsitrep-resume/<account>-<selection>/.
Rerunning the same scan (same account, partition, FIPS mode, services and regions) skips the tasks already done
if they finished within 12 hours (CLOUDSITREP_RESUME_HOURS; each task is judged by its own time). Once the reports are written the checkpoint
is deleted. `--no-resume` (or CLOUDSITREP_RESUME=off) starts over.

Files are owner-only (they hold the same inventory the report does) and nothing leaves the machine.
"""
from __future__ import annotations

import gzip
import hashlib
import json
import os
import shutil
import sys
import threading
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

DIRNAME = ".cloudsitrep-resume"


def _default(o):
    if isinstance(o, datetime):
        return {"$dt": o.isoformat()}
    if isinstance(o, date):
        return {"$d": o.isoformat()}
    if isinstance(o, (set, frozenset, tuple)):
        return list(o)
    return str(o)


def _hook(d):
    if len(d) == 1:
        if "$dt" in d:
            return datetime.fromisoformat(d["$dt"])
        if "$d" in d:
            return date.fromisoformat(d["$d"])
    return d


def enabled() -> bool:
    return os.environ.get("CLOUDSITREP_RESUME", "on").lower() not in ("off", "0", "no", "false")


def max_age_hours() -> float:
    try:
        return float(os.environ.get("CLOUDSITREP_RESUME_HOURS", "12"))
    except ValueError:
        return 12.0


class Checkpoint:
    def __init__(self, root: Path, account: str, partition: str, fips, collectors, regions, scope=None,
                 no_cost=False):
        sel = json.dumps({"p": partition, "f": bool(fips), "c": sorted(c.key for c in collectors),
                          "r": sorted(regions), **({"s": sorted(scope)} if scope else {}),
                          **({"nc": True} if no_cost else {})}, sort_keys=True)    # never share with a full scan
        self.account = account
        self._global = {c.key for c in collectors if getattr(c, "is_global", False)}
        self._lock = threading.Lock()
        self._closed = False       # set by clear(): a worker that finishes late must not write again
        self.dir = Path(root).expanduser() / DIRNAME / f"{account}-{hashlib.sha256(sel.encode()).hexdigest()[:12]}"

    @staticmethod
    def _name(key: str, region: str) -> str:
        return f"{key}__{region}.json.gz"

    def _read(self, path: Path, key: str, region: str) -> tuple[dict, datetime]:
        """One task file, checked like any other input: ValueError when it can't be trusted."""
        from .scandata import _SEVERITIES, MAX_BYTES, _check_types, check_structure
        with gzip.open(path, "rb") as fh:
            raw = fh.read(MAX_BYTES + 1)
        if len(raw) > MAX_BYTES:
            raise ValueError("too large")
        check_structure(raw, path.name)
        data = json.loads(raw.decode("utf-8"), object_hook=_hook)
        rows, problems = data["rows"], data["problems"]
        for part in (rows, problems):
            if not isinstance(part, list) or not all(isinstance(x, dict) for x in part):
                raise ValueError("not a list of records")
        for p in problems:           # replayed into the report's errors
            if not (isinstance(p.get("Code"), str) and isinstance(p.get("Message"), str)
                    and p.get("Severity", "partial") in _SEVERITIES):
                raise ValueError("a problem record without its code, message or severity")

        def bad(column, _value):
            raise ValueError(f"bad {column}")
        for row in rows:
            _check_types(row, bad, key)
            if row.get("Account") not in (None, "", self.account):
                raise ValueError("a row of another account")
            if key not in self._global and row.get("Region") not in (None, "", region):
                raise ValueError("a row of another Region")
        collected = None
        if data.get("collected"):
            collected = datetime.fromisoformat(data["collected"])
            if collected.tzinfo is None:
                collected = collected.replace(tzinfo=timezone.utc)
        if collected is None:                       # a file from before this field: use its mtime
            collected = datetime.fromtimestamp(path.stat().st_mtime, timezone.utc)
        if collected > datetime.now(timezone.utc) + timedelta(minutes=5):
            raise ValueError("dated in the future")
        return data, collected

    def load(self) -> dict[tuple[str, str], tuple[list, list, datetime]]:
        """Finished tasks from an earlier, interrupted run of the same scan, with when each was collected.

        Age is judged per task file (its own "collected" time), not by the folder: a chain of interrupted
        runs must not keep old data alive. Files past the limit are deleted; {} if none are usable."""
        if not self.dir.is_dir():
            return {}
        limit = max_age_hours() * 3600
        now = datetime.now(timezone.utc)
        done = {}
        for f in self.dir.glob("*.json.gz"):
            key, _, region = f.name[:-len(".json.gz")].partition("__")
            try:
                data, collected = self._read(f, key, region)
                if (now - collected).total_seconds() > limit:
                    f.unlink(missing_ok=True)
                    continue
                done[(key, region)] = (data["rows"], data["problems"], collected)
            except Exception as exc:  # noqa: BLE001 - OSError, EOFError, zlib.error, ValueError, ScanDataError...
                print(f"  note: not resuming {key} {region}: its saved file can't be used "
                      f"({type(exc).__name__}); reading it again", file=sys.stderr)
                continue
        if not done:
            self._remove()                                  # nothing usable left: drop the folder
        return done

    def save(self, key: str, region: str, rows: list, problems: list) -> None:
        with self._lock:
            if not self._closed:
                self._save(key, region, rows, problems)

    def _save(self, key: str, region: str, rows: list, problems: list) -> None:
        old = os.umask(0o077)
        try:
            self.dir.mkdir(parents=True, exist_ok=True)
            tmp = self.dir / (self._name(key, region) + ".tmp")
            with gzip.open(tmp, "wt", encoding="utf-8", compresslevel=5) as fh:
                json.dump({"rows": rows, "problems": problems,
                           "collected": datetime.now(timezone.utc).isoformat()}, fh, default=_default)
            os.replace(tmp, self.dir / self._name(key, region))     # atomic: never a half file
        except OSError:
            pass                                            # a full disk must not stop the scan itself
        finally:
            os.umask(old)

    def clear(self) -> None:
        with self._lock:
            self._closed = True
            self._remove()

    def _remove(self) -> None:
        shutil.rmtree(self.dir, ignore_errors=True)
        try:
            self.dir.parent.rmdir()                      # only when no other scan is waiting to resume
        except OSError:
            pass
