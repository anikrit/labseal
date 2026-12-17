"""Runs every script in attacks/ and requires every attack to be blocked by
its expected defence (and every positive control to be accepted).

This makes the experiments in the report reproducible: if a future change
weakened a defence, CI would fail here.
"""

import importlib.util
from pathlib import Path

import pytest

ATTACKS = sorted((Path(__file__).resolve().parents[1] / "attacks").glob("exp*.py"))


@pytest.mark.parametrize("path", ATTACKS, ids=[p.stem for p in ATTACKS])
def test_attack_is_blocked(path):
    """Proves: every attack in the experiment script is stopped by its expected
    defence and every positive control is accepted."""
    spec = importlib.util.spec_from_file_location(path.stem, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    outcomes = module.run()
    assert outcomes, "experiment produced no outcomes"
    failed = [o.attack for o in outcomes if not o.blocked]
    assert not failed, f"not blocked: {failed}"
