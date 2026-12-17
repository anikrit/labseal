"""Shared fixtures.

`scenario` builds a fresh lab (Root CA, Lab CA, TSA, alice, bob, supervisor)
in a temporary directory for each test, using the FAST_INSECURE scrypt cost
so the suite runs in seconds. Each test therefore starts from a known-good
state and cannot be affected by another test's tampering.
"""

import pytest

from labseal.scenario import build_scenario


@pytest.fixture
def scenario(tmp_path):
    return build_scenario(tmp_path / "lab")
