"""Passphrase-protected private-key storage.

The brief says keys must not be stored as ordinary plaintext files. A
plaintext key file is fully compromised by anyone who can read it once
(a stolen laptop, a backup, a mis-set file permission, a git commit).

How a LabSeal keystore file protects a key
------------------------------------------
1. The passphrase is stretched into a 256-bit key-encryption key (KEK) with
   **scrypt** (N=2^17, r=8, p=1 by default, the OWASP recommendation).
   scrypt is deliberately slow *and memory-hard* (~128 MiB per guess), so an
   attacker who steals the file cannot cheaply try billions of passphrases on
   GPUs/ASICs. A fresh random 16-byte salt per file means precomputed tables
   are useless and two files with the same passphrase look unrelated.
2. The private key (PKCS#8 DER) is encrypted with **AES-256-GCM** under that
   KEK with a fresh random 96-bit nonce. GCM is *authenticated* encryption:
   any change to the ciphertext, or to the header, makes decryption fail
   instead of silently producing a corrupted key.
3. The JSON header (KDF parameters, salt, label, public-key hash) is passed as
   GCM *associated data*, so an attacker cannot e.g. lower the scrypt cost or
   swap the label without detection.
4. The file is written with mode 0600 (owner read/write only) and replaced
   atomically, so a crash never leaves a half-written key.

Limitations (worth mentioning in a viva): Python cannot reliably wipe secrets
from memory, and a keylogger on the user's machine would capture the
passphrase. A production system would put CA keys in an HSM or smart card.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from .encoding import b64d, b64e, canonical_json, public_key_fingerprint
from .errors import KeystoreError

FORMAT = "labseal-keystore-v1"
MIN_PASSPHRASE_LEN = 12


@dataclass(frozen=True)
class ScryptParams:
    """scrypt cost parameters. n = CPU/memory cost (power of 2), r = block
    size, p = parallelism. Memory used ~= 128 * n * r bytes."""

    n: int = 2**17
    r: int = 8
    p: int = 1


DEFAULT_PARAMS = ScryptParams()
# Tests and demos create dozens of keys; this cheaper setting keeps them fast.
# NEVER use it for real keys.
FAST_INSECURE_PARAMS = ScryptParams(n=2**12, r=8, p=1)

# Upper bound accepted when *loading*: stops a malicious keystore file from
# requesting absurd memory (a denial-of-service against the user).
_MAX_N = 2**20


def _derive_kek(passphrase: str, salt: bytes, params: ScryptParams) -> bytes:
    kdf = Scrypt(salt=salt, length=32, n=params.n, r=params.r, p=params.p)
    return kdf.derive(passphrase.encode("utf-8"))


def _write_private_file(path: Path, data: bytes) -> None:
    """Atomically write `data` to `path` with permissions 0600."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, path)
    try:
        os.chmod(path, 0o600)
    except OSError:  # pragma: no cover - e.g. some Windows filesystems
        pass


def encrypt_private_key(key, passphrase: str, *, label: str,
                        params: ScryptParams = DEFAULT_PARAMS) -> dict:
    """Return the keystore record (a JSON-able dict) for `key`."""
    if len(passphrase) < MIN_PASSPHRASE_LEN:
        raise KeystoreError(
            f"passphrase must be at least {MIN_PASSPHRASE_LEN} characters"
        )
    der = key.private_bytes(
        serialization.Encoding.DER,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),  # we encrypt it ourselves below
    )
    salt = os.urandom(16)
    nonce = os.urandom(12)  # 96-bit nonce: the size GCM is designed for
    header = {
        "format": FORMAT,
        "label": label,
        "kdf": {"name": "scrypt", "n": params.n, "r": params.r, "p": params.p,
                "salt": b64e(salt)},
        "cipher": "AES-256-GCM",
        "nonce": b64e(nonce),
        # lets us confirm after decryption that we unlocked the *right* key
        "public_key_sha256": public_key_fingerprint(key.public_key()),
    }
    kek = _derive_kek(passphrase, salt, params)
    ciphertext = AESGCM(kek).encrypt(nonce, der, canonical_json(header))
    return {"header": header, "ciphertext": b64e(ciphertext)}


def decrypt_private_key(record: dict, passphrase: str):
    """Unlock a keystore record. Raises KeystoreError on any problem."""
    try:
        header = record["header"]
        if header.get("format") != FORMAT:
            raise KeystoreError("unknown keystore format")
        kdf = header["kdf"]
        if kdf["name"] != "scrypt" or not (2 <= kdf["n"] <= _MAX_N):
            raise KeystoreError("unsupported or unsafe KDF parameters")
        params = ScryptParams(n=int(kdf["n"]), r=int(kdf["r"]), p=int(kdf["p"]))
        salt, nonce = b64d(kdf["salt"]), b64d(header["nonce"])
        ciphertext = b64d(record["ciphertext"])
    except (KeyError, TypeError, ValueError) as exc:
        raise KeystoreError(f"malformed keystore: {exc}") from exc

    kek = _derive_kek(passphrase, salt, params)
    try:
        der = AESGCM(kek).decrypt(nonce, ciphertext, canonical_json(header))
    except InvalidTag:
        # Deliberately one message for both cases: we must not tell an
        # attacker whether the passphrase or the file was wrong.
        raise KeystoreError("wrong passphrase or keystore has been tampered with") from None
    key = serialization.load_der_private_key(der, password=None)
    if public_key_fingerprint(key.public_key()) != header["public_key_sha256"]:
        raise KeystoreError("keystore public-key hash mismatch")
    return key


def save_private_key(path: Path | str, key, passphrase: str, *, label: str,
                     params: ScryptParams = DEFAULT_PARAMS) -> None:
    record = encrypt_private_key(key, passphrase, label=label, params=params)
    _write_private_file(Path(path), json.dumps(record, indent=2).encode("utf-8"))


def load_private_key(path: Path | str, passphrase: str):
    path = Path(path)
    try:
        record = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise KeystoreError(f"no keystore at {path}") from None
    except json.JSONDecodeError as exc:
        raise KeystoreError(f"keystore {path} is not valid JSON") from exc
    return decrypt_private_key(record, passphrase)


def change_passphrase(path: Path | str, old: str, new: str, *,
                      params: ScryptParams = DEFAULT_PARAMS) -> None:
    """Re-encrypt a keystore under a new passphrase (new salt and nonce)."""
    path = Path(path)
    record = json.loads(path.read_text(encoding="utf-8"))
    key = decrypt_private_key(record, old)
    save_private_key(path, key, new, label=record["header"]["label"], params=params)
