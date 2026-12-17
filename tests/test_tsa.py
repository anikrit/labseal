"""Timestamp Authority tests (tsa.py)."""

from datetime import timedelta

import pytest

from labseal.errors import Reason, VerificationError
from labseal.identity import build_csr, generate_signing_key
from labseal.pki import PROFILE_TSA, ROLE_RESEARCHER
from labseal.scenario import PASSPHRASES
from labseal.tsa import TimestampAuthority, verify_timestamp

DIGEST = "ab" * 32


def test_valid_token(scenario):
    """Proves: a genuine token yields the TSA's time."""
    token = scenario.tsa.stamp(DIGEST)
    t = verify_timestamp(token, DIGEST, scenario.lab.validator(), now=scenario.clock())
    assert t == scenario.clock()


def test_token_for_other_data_rejected(scenario):
    """Proves: a token cannot be moved onto different data."""
    token = scenario.tsa.stamp(DIGEST)
    with pytest.raises(VerificationError) as exc:
        verify_timestamp(token, "cd" * 32, scenario.lab.validator(), now=scenario.clock())
    assert exc.value.reason == Reason.TIMESTAMP_INVALID


def test_edited_time_rejected(scenario):
    """Proves: the time inside a token is covered by the TSA signature (no back-dating)."""
    token = scenario.tsa.stamp(DIGEST)
    token["body"]["gen_time"] = (scenario.clock() - timedelta(days=365)).isoformat()
    with pytest.raises(VerificationError) as exc:
        verify_timestamp(token, DIGEST, scenario.lab.validator(), now=scenario.clock())
    assert exc.value.reason == Reason.TIMESTAMP_INVALID


def test_user_cannot_act_as_tsa(scenario):
    """Proves: only a certificate with the timeStamping EKU and role tsa is accepted."""
    s = scenario
    fake = TimestampAuthority(s.alice.key, s.alice.cert, s.alice.chain, clock=s.clock)
    with pytest.raises(VerificationError) as exc:
        verify_timestamp(fake.stamp(DIGEST), DIGEST, s.lab.validator(), now=s.clock())
    assert exc.value.reason == Reason.TIMESTAMP_INVALID


def test_tsa_profile_with_wrong_role_rejected(scenario):
    """Proves: even a TSA-profile certificate needs the CA-assigned 'tsa' role."""
    s = scenario
    labca = s.lab.load_ca("labca", PASSPHRASES["labca"])
    key = generate_signing_key()
    cert = labca.issue(build_csr(key, "sneaky"), profile=PROFILE_TSA, role=ROLE_RESEARCHER,
                       now=s.clock())
    s.lab._save_ca("labca", labca, PASSPHRASES["labca"], now=s.clock(), write_key=False)
    fake = TimestampAuthority(key, cert, [s.lab.ca_cert("labca")], clock=s.clock)
    with pytest.raises(VerificationError) as exc:
        verify_timestamp(fake.stamp(DIGEST), DIGEST, s.lab.validator(), now=s.clock())
    assert exc.value.reason == Reason.TIMESTAMP_INVALID


def test_missing_token(scenario):
    """Proves: absence of a time stamp is reported explicitly."""
    with pytest.raises(VerificationError) as exc:
        verify_timestamp(None, DIGEST, scenario.lab.validator())
    assert exc.value.reason == Reason.TIMESTAMP_MISSING
