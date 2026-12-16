import copy
import datetime as dt
import json
from pathlib import Path

import pytest

from fleetaudit import fleet
from fleetaudit.policy import Policy

ROOT = Path(__file__).resolve().parents[1]
SNAPS = ROOT / "tests" / "fixtures" / "snapshots"
NOW = dt.datetime(2026, 12, 15, 12, 0, tzinfo=dt.UTC)


@pytest.fixture(scope="session")
def policy():
    return Policy.load(ROOT / "policy")


@pytest.fixture(scope="session")
def _snapshots():
    return fleet.load_snapshots(SNAPS)


@pytest.fixture
def snapshots(_snapshots):
    return copy.deepcopy(_snapshots)


@pytest.fixture
def state():
    return json.loads((ROOT / "tests" / "fixtures" / "state.json").read_text())


def by_host(snapshots, short):
    return next(s for s in snapshots if s["host"].startswith(short))
