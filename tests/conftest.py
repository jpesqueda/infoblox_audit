import importlib.util
import os
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

# INFOBLOX_AUDIT_FILE lets the suite run against another copy of the tool,
# e.g. an older release, to check that a test really catches a regression.
_target = Path(os.environ.get("INFOBLOX_AUDIT_FILE", HERE.parent / "infoblox_audit.py"))
_spec = importlib.util.spec_from_file_location("infoblox_audit", _target)
ia = importlib.util.module_from_spec(_spec)
sys.modules["infoblox_audit"] = ia
_spec.loader.exec_module(ia)

from fake_wapi import FakeGrid  # noqa: E402


@pytest.fixture
def grid():
    return FakeGrid()


def make_wapi(grid):
    w = ia.Wapi("https://gm.example.test", "user", "secret", "2.12")
    w.s = grid          # every HTTP GET goes to the fake Grid
    return w


def make_collector(grid, limit=None, verbose=False):
    return ia.Collector(make_wapi(grid), limit=limit or ia.DEFAULT_LIMIT, verbose=verbose)


def run_search(grid, *argv):
    """Run the search command as the CLI would and return (result, collector)."""
    args = ia.fill_common(ia.build_parser().parse_args(["search", "--no-progress", *argv]))
    c = make_collector(grid, limit=args.limit, verbose=args.verbose)
    return ia.cmd_search(c, args), c


def hits(result):
    return result.summary["_hits"]
