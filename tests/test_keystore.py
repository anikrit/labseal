"""Security tests for passphrase-protected key storage (keystore.py)."""

import json
import os
import stat
import sys

import pytest

from labseal.encoding import public_key_fingerprint
from labseal.errors import KeystoreError
from labseal.identity import generate_encryption_key, generate_signing_key
from labseal.keystore import FAST_INSECURE_PARAMS as FAST
from labseal.keystore import change_passphrase, load_private_key, save_private_key

PW = "a-long-test-passphrase"


@pytest.fixture
def stored(tmp_path):
    key = generate_signing_key()
    path = tmp_path / "k.enc"
    save_private_key(path, key, PW, label="test", params=FAST)
    return key, path


def test_roundtrip_returns_same_key(stored):
    """Proves: the right passphrase recovers exactly the original key."""
    key, path = stored
    loaded = load_private_key(path, PW)
    assert public_key_fingerprint(loaded.public_key()) == public_key_fingerprint(key.public_key())


def test_rsa_keys_roundtrip_too(tmp_path):
    """Proves: the keystore is algorithm-agnostic (PKCS#8 inside)."""
    key = generate_encryption_key()
    save_private_key(tmp_path / "r.enc", key, PW, label="rsa", params=FAST)
    assert load_private_key(tmp_path / "r.enc", PW).key_size == 3072


def test_file_contains_no_plaintext_key(stored):
    """Proves: the key is NOT stored as an ordinary plaintext file (brief requirement)."""
    _, path = stored
    text = path.read_text()
    assert "PRIVATE KEY" not in text
    record = json.loads(text)
    assert record["header"]["kdf"]["name"] == "scrypt"
    assert record["header"]["cipher"] == "AES-256-GCM"


def test_wrong_passphrase_rejected(stored):
    """Proves: a stolen keystore is useless without the passphrase."""
    with pytest.raises(KeystoreError, match="wrong passphrase"):
        load_private_key(stored[1], "not-the-right-passphrase")


def test_short_passphrase_refused(tmp_path):
    """Proves: trivially guessable passphrases are refused at creation."""
    with pytest.raises(KeystoreError, match="at least"):
        save_private_key(tmp_path / "k", generate_signing_key(), "short", label="x", params=FAST)


def test_tampered_ciphertext_detected(stored):
    """Proves: AES-GCM authentication detects modification of the encrypted key."""
    path = stored[1]
    record = json.loads(path.read_text())
    ct = bytearray(record["ciphertext"].encode())
    ct[5] = ord("A") if ct[5] != ord("A") else ord("B")
    record["ciphertext"] = ct.decode()
    path.write_text(json.dumps(record))
    with pytest.raises(KeystoreError):
        load_private_key(path, PW)


def test_downgrading_kdf_cost_detected(stored):
    """Proves: the header is bound as GCM associated data, so an attacker
    cannot lower the scrypt cost to make brute force cheaper."""
    path = stored[1]
    record = json.loads(path.read_text())
    record["header"]["kdf"]["n"] = 2
    path.write_text(json.dumps(record))
    with pytest.raises(KeystoreError):
        load_private_key(path, PW)


def test_absurd_kdf_cost_refused(stored):
    """Proves: a malicious file cannot make us allocate huge memory (DoS)."""
    path = stored[1]
    record = json.loads(path.read_text())
    record["header"]["kdf"]["n"] = 2**30
    path.write_text(json.dumps(record))
    with pytest.raises(KeystoreError, match="unsafe"):
        load_private_key(path, PW)


def test_same_key_same_passphrase_gives_different_files(tmp_path):
    """Proves: random salt + nonce per file, so files reveal nothing about
    equal keys/passphrases and precomputed tables do not help."""
    key = generate_signing_key()
    save_private_key(tmp_path / "a", key, PW, label="x", params=FAST)
    save_private_key(tmp_path / "b", key, PW, label="x", params=FAST)
    a, b = json.loads((tmp_path / "a").read_text()), json.loads((tmp_path / "b").read_text())
    assert a["header"]["kdf"]["salt"] != b["header"]["kdf"]["salt"]
    assert a["ciphertext"] != b["ciphertext"]


@pytest.mark.skipif(sys.platform.startswith("win"), reason="POSIX permissions")
def test_file_permissions_owner_only(stored):
    """Proves: other local users cannot read the keystore file (mode 0600)."""
    mode = stat.S_IMODE(os.stat(stored[1]).st_mode)
    assert mode == 0o600


def test_change_passphrase(stored):
    """Proves: passphrase rotation works and the old passphrase stops working."""
    _, path = stored
    change_passphrase(path, PW, "a-brand-new-passphrase", params=FAST)
    load_private_key(path, "a-brand-new-passphrase")
    with pytest.raises(KeystoreError):
        load_private_key(path, PW)
