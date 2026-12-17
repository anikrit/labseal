"""Challenge-response authentication tests (auth.py)."""

from datetime import timedelta

import pytest

from labseal.auth import new_challenge, respond, verify_response
from labseal.errors import Reason, VerificationError
from labseal.identity import Signer, generate_signing_key
from labseal.scenario import PASSPHRASES


def attempt(s, response, challenge, now=None):
    with pytest.raises(VerificationError) as exc:
        verify_response(response, challenge, s.lab.validator(), now=now or s.clock())
    return exc.value.reason


def test_login_success(scenario):
    """Proves: holding the private key + a valid certificate authenticates the user and role."""
    ch = new_challenge("portal", now=scenario.clock())
    cn, role = verify_response(respond(ch, scenario.supervisor), ch,
                               scenario.lab.validator(), now=scenario.clock())
    assert (cn, role) == ("supervisor", "supervisor")


def test_certificate_alone_is_not_enough(scenario):
    """Proves: presenting someone's (public) certificate without their key fails."""
    ch = new_challenge("portal", now=scenario.clock())
    fake = Signer(generate_signing_key(), scenario.alice.cert, scenario.alice.chain)
    assert attempt(scenario, respond(ch, fake), ch) == Reason.BAD_SIGNATURE


def test_replay_rejected(scenario):
    """Proves: an old captured response cannot answer a new challenge."""
    old = respond(new_challenge("portal", now=scenario.clock()), scenario.alice)
    assert attempt(scenario, old, new_challenge("portal", now=scenario.clock())) \
        == Reason.CHALLENGE_MISMATCH


def test_expired_challenge_rejected(scenario):
    """Proves: responses must be fresh (2-minute window)."""
    ch = new_challenge("portal", now=scenario.clock())
    r = respond(ch, scenario.alice)
    assert attempt(scenario, r, ch, now=scenario.clock() + timedelta(minutes=5)) \
        == Reason.CHALLENGE_EXPIRED


def test_revoked_user_cannot_log_in(scenario):
    """Proves: revocation takes effect for authentication immediately."""
    s = scenario
    s.lab.revoke_user("alice", PASSPHRASES["labca"], now=s.clock())
    ch = new_challenge("portal", now=s.clock())
    assert attempt(s, respond(ch, s.alice), ch) == Reason.CERT_REVOKED
