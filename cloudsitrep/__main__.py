import os
import sys


def _drop_current_folder() -> None:
    """`python -m` puts the folder you run it from first on the import path, so a boto3.py or openpyxl.py
    lying there would be imported. Remove it (and '') before anything that imports boto3 is loaded, but keep
    the folder this package itself was loaded from."""
    own = os.path.normcase(os.path.realpath(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
    cwd = os.path.normcase(os.path.realpath(os.getcwd()))
    if cwd == own:
        cwd = ""
    sys.path[:] = [p for p in sys.path
                   if p not in ("", ".") and not (cwd and os.path.normcase(os.path.realpath(p)) == cwd)]


_drop_current_folder()

from .cli import main  # noqa: E402 - after the path cleanup, on purpose

if __name__ == "__main__":
    sys.exit(main())
