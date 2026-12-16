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
from datetime import date, datetime, timezone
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
    def __init__(self, root: Path, account: str, partition: str, fips, collectors, regions):
        sel = json.dumps({"p": partition, "f": bool(fips), "c": sorted(c.key for c in collectors),
                          "r": sorted(regions)}, sort_keys=True)
        self.dir = Path(root).expanduser() / DIRNAME / f"{account}-{hashlib.sha256(sel.encode()).hexdigest()[:12]}"

    @staticmethod
    def _name(key: str, region: str) -> str:
        return f"{key}__{region}.json.gz"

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
                with gzip.open(f, "rt", encoding="utf-8") as fh:
                    data = json.load(fh, object_hook=_hook)
                collected = None
                if data.get("collected"):
                    collected = datetime.fromisoformat(data["collected"])
                    if collected.tzinfo is None:
                        collected = collected.replace(tzinfo=timezone.utc)
                if collected is None:                       # a file from before this field: use its mtime
                    collected = datetime.fromtimestamp(f.stat().st_mtime, timezone.utc)
                if (now - collected).total_seconds() > limit:
                    f.unlink(missing_ok=True)
                    continue
                done[(key, region)] = (data["rows"], data["problems"], collected)
            except (OSError, ValueError, KeyError, AttributeError):
                continue                                    # a half-written file: run that task again
        if not done:
            self.clear()                                    # nothing usable left: drop the folder
        return done

    def save(self, key: str, region: str, rows: list, problems: list) -> None:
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
        shutil.rmtree(self.dir, ignore_errors=True)
        try:
            self.dir.parent.rmdir()                      # only when no other scan is waiting to resume
        except OSError:
            pass
