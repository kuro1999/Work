"""Compatibility for direct file invocation. Package imports never call this."""
from pathlib import Path
import sys


def script_package():
    directory = Path(__file__).resolve().parent
    sys.path[0] = str(directory.parent)
    return directory.name
