"""Integrity, authenticity and ordering tests for notebook entries (notebook.py)."""

import copy

from labseal.encoding import sha256_hex
from labseal.errors import Reason
from labseal.notebook import Notebook, genesis_hash


def fill(s):
    s.write(s.alice, "Entry zero", "t0")
    s.write(s.bob, "Entry one", "t1")
    s.write(s.alice, "Entry two", "t2")


def test_valid_notebook_verifies(scenario):
    """Proves: the positive case - honest entries by different users all verify,
    and each carries a trusted TSA time."""
    fill(scenario)
    r = scenario.verify()
    assert r.ok
    assert [e.author for e in r.entries] == ["alice", "bob", "alice"]
    assert all(e.trusted_time is not None for e in r.entries)


def test_first_entry_links_to_genesis(scenario):
    """Proves: the chain is anchored to this notebook's id."""
    fill(scenario)
    assert scenario.notebook.entries[0]["body"]["prev_hash"] == \
        genesis_hash(scenario.notebook.notebook_id)


def test_reload_from_disk_still_verifies(scenario):
    """Proves: the on-disk JSONL format round-trips without breaking signatures."""
    fill(scenario)
    nb = Notebook(scenario.notebook.path)
    assert len(nb.entries) == 3
    assert scenario.verify(nb.entries).ok


def test_content_change_detected(scenario):
    """Proves: integrity - any change to content is detected."""
    fill(scenario)
    t = scenario.tampered_copy()
    t[1]["content"] = "Entry one (edited)"
    assert Reason.CONTENT_MODIFIED in scenario.verify(t).entries[1].reasons()


def test_title_change_breaks_signature(scenario):
    """Proves: metadata in the body (title, author, time) is covered by the signature too."""
    fill(scenario)
    t = scenario.tampered_copy()
    t[0]["body"]["title"] = "different title"
    reasons = scenario.verify(t).reasons()
    assert Reason.BAD_SIGNATURE in reasons
    assert Reason.ENTRY_HASH_MISMATCH in reasons


def test_deletion_detected(scenario):
    """Proves: removing an entry breaks the hash chain."""
    fill(scenario)
    t = scenario.tampered_copy()
    del t[1]
    assert Reason.HASH_CHAIN_BROKEN in scenario.verify(t).reasons()


def test_reorder_detected(scenario):
    """Proves: entries cannot be reordered."""
    fill(scenario)
    t = scenario.tampered_copy()
    t[0], t[2] = t[2], t[0]
    assert Reason.HASH_CHAIN_BROKEN in scenario.verify(t).reasons()


def test_edit_cascades_to_next_link(scenario):
    """Proves: editing entry k (even re-hashing it) is visible at entry k+1."""
    fill(scenario)
    t = scenario.tampered_copy()
    t[0]["content"] = "x"
    t[0]["body"]["content"]["sha256"] = sha256_hex(b"x")
    r = scenario.verify(t)
    assert Reason.HASH_CHAIN_BROKEN in r.entries[1].reasons()


def test_malformed_entry_reported_not_crash(scenario):
    """Proves: garbage input yields a clean MALFORMED result, not an exception."""
    fill(scenario)
    t = scenario.tampered_copy()
    t[2] = {"body": "nonsense"}
    assert Reason.MALFORMED in scenario.verify(t).entries[2].reasons()


def test_supervisor_countersign_valid(scenario):
    """Proves: the supervisor can witness an entry."""
    fill(scenario)
    scenario.notebook.countersign(scenario.supervisor, scenario.tsa, 1)
    assert scenario.verify().ok


def test_researcher_cannot_countersign(scenario):
    """Proves: role-based authorisation from the certificate."""
    fill(scenario)
    scenario.notebook.countersign(scenario.bob, scenario.tsa, 0)
    assert Reason.ROLE_NOT_ALLOWED in scenario.verify().entries[3].reasons()


def test_cannot_countersign_own_entry(scenario):
    """Proves: separation of duties - a supervisor cannot witness their own work."""
    s = scenario
    s.write(s.supervisor, "Supervisor's own experiment", "own")
    s.notebook.countersign(s.supervisor, s.tsa, 0)
    assert Reason.ROLE_NOT_ALLOWED in s.verify().entries[1].reasons()


def test_countersign_must_reference_real_entry(scenario):
    """Proves: a countersignature must point at an existing earlier entry."""
    s = scenario
    fill(s)
    s.write(s.supervisor, "ok", "cs", kind="countersign", countersigns="00" * 32)
    assert Reason.MALFORMED in s.verify().entries[3].reasons()


def test_missing_timestamp_rejected(scenario):
    """Proves: entries without a trusted time are refused (policy)."""
    fill(scenario)
    t = copy.deepcopy(scenario.notebook.entries)
    t[0]["timestamp"] = None
    assert Reason.TIMESTAMP_MISSING in scenario.verify(t).entries[0].reasons()
