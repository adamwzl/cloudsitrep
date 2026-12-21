"""CloudSitrep (formerly CloudCensus): read-only AWS operations sitrep with Patch Manager status, Commercial and GovCloud."""
__version__ = "0.35.0"


def version_label() -> str:
    """The version to show people: __version__, or "0.28.0+git.abc1234" for a bundle built from a git
    checkout between releases (tools/from-git.sh records the commit in build-info.json), so a report from
    such a build can't pass for the release. Comparisons (update) use __version__."""
    import json
    from pathlib import Path
    try:
        info = json.loads((Path(__file__).resolve().parent.parent / "build-info.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return __version__
    commit = str(info.get("commit") or "") if isinstance(info, dict) and info.get("built_from") == "git" else ""
    if commit and commit.isalnum():
        return f"{__version__}+git.{commit}"
    return __version__ + ("+git" if isinstance(info, dict) and info.get("built_from") == "git" else "")


def _legacy_env() -> None:
    """Settings from the CloudCensus days (CLOUDCENSUS_*) still apply unless the new name is set."""
    import os
    for key, value in list(os.environ.items()):
        if key.startswith("CLOUDCENSUS_"):
            os.environ.setdefault("CLOUDSITREP_" + key[len("CLOUDCENSUS_"):], value)


_legacy_env()
