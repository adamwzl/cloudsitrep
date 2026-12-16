"""CloudSitrep (formerly CloudCensus): read-only AWS operations sitrep with Patch Manager status, Commercial and GovCloud."""
__version__ = "0.16.0"


def _legacy_env() -> None:
    """Settings from the CloudCensus days (CLOUDCENSUS_*) still apply unless the new name is set."""
    import os
    for key, value in list(os.environ.items()):
        if key.startswith("CLOUDCENSUS_"):
            os.environ.setdefault("CLOUDSITREP_" + key[len("CLOUDCENSUS_"):], value)


_legacy_env()
