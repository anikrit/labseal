"""Confidentiality tests for hybrid encryption (hybrid.py)."""

import base64
import copy
import os

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding

from labseal.errors import Reason, VerificationError
from labseal.hybrid import decrypt


def env_for(s, data, to=("bob", "supervisor")):
    return s.lab.encrypt_for(data, s.alice, list(to), now=s.clock())


def test_every_recipient_can_decrypt(scenario):
    """Proves: one ciphertext, many recipients - each unwraps the same data key."""
    env = env_for(scenario, b"confidential")
    for name in ("bob", "supervisor"):
        assert decrypt(env, scenario.recipient(name)) == b"confidential"


def test_non_recipient_cannot_decrypt(scenario):
    """Proves: confidentiality - Alice did not include herself here, so even she cannot read it."""
    env = env_for(scenario, b"x", to=("bob",))
    with pytest.raises(VerificationError) as exc:
        decrypt(env, scenario.recipient("alice"))
    assert exc.value.reason == Reason.NOT_A_RECIPIENT


def test_ciphertext_tampering_detected(scenario):
    """Proves: AES-GCM gives integrity, not just secrecy."""
    env = env_for(scenario, b"result: 12.5 mg")
    ct = bytearray(base64.b64decode(env["ciphertext"]))
    ct[-1] ^= 1
    env["ciphertext"] = base64.b64encode(bytes(ct)).decode()
    with pytest.raises(VerificationError) as exc:
        decrypt(env, scenario.recipient("bob"))
    assert exc.value.reason == Reason.DECRYPTION_FAILED


def test_header_is_authenticated(scenario):
    """Proves: the header (recipients, sender) is GCM associated data - removing a
    recipient from the list makes decryption fail for everyone."""
    env = env_for(scenario, b"data")
    t = copy.deepcopy(env)
    t["header"]["recipients"] = [r for r in t["header"]["recipients"] if r["cn"] == "bob"]
    with pytest.raises(VerificationError) as exc:
        decrypt(t, scenario.recipient("bob"))
    assert exc.value.reason == Reason.DECRYPTION_FAILED


def test_sender_binding(scenario):
    """Proves: the recipient can confirm who created the envelope."""
    env = env_for(scenario, b"data")
    with pytest.raises(VerificationError) as exc:
        decrypt(env, scenario.recipient("bob"), expected_sender=scenario.bob.fingerprint)
    assert exc.value.reason == Reason.AUTHOR_MISMATCH


def test_fresh_key_and_nonce_each_time(scenario):
    """Proves: encrypting the same data twice gives unrelated ciphertexts
    (random data key + nonce), so equal plaintexts cannot be spotted."""
    a, b = env_for(scenario, b"same"), env_for(scenario, b"same")
    assert a["ciphertext"] != b["ciphertext"]
    assert a["header"]["nonce"] != b["header"]["nonce"]


def test_large_payload(scenario):
    """Proves: hybrid encryption handles data far larger than RSA can (5 MiB here)."""
    data = os.urandom(5 * 1024 * 1024)
    assert decrypt(env_for(scenario, data, to=("bob",)), scenario.recipient("bob")) == data


def test_rsa_alone_cannot_encrypt_large_data(scenario):
    """Proves WHY we use hybrid encryption: RSA-3072-OAEP-SHA256 is limited to
    318 bytes per operation."""
    pub = scenario.lab.user_cert("bob", "enc").public_key()
    oaep = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
    pub.encrypt(b"x" * 318, oaep)  # fits
    with pytest.raises(ValueError):
        pub.encrypt(b"x" * 319, oaep)


def test_encrypted_entry_verifies_without_decrypting(scenario):
    """Proves: an auditor can check integrity/authorship of encrypted entries
    without being able to read them."""
    s = scenario
    s.write(s.alice, env_for(s, b"secret"), "enc")
    assert s.verify().ok
