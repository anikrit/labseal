"""Hybrid encryption: AES-256-GCM for the data, RSA-OAEP to wrap the key.

Why hybrid and not "just RSA"?
------------------------------
* Size: RSA-3072 with OAEP-SHA256 can encrypt at most 384 - 2*32 - 2 = 318
  bytes per operation. A lab notebook entry, image or data file is far
  bigger; chopping it into RSA blocks would be slow and has no integrity
  across blocks.
* Speed: RSA private-key operations are thousands of times slower per byte
  than AES (which has hardware support, AES-NI).
* Many recipients: with hybrid encryption the bulk data is encrypted ONCE
  under a random data-encryption key (DEK); only the 32-byte DEK is wrapped
  separately for each recipient's RSA key.
* Integrity: AES-GCM is authenticated - a single flipped bit makes decryption
  fail - while textbook/blocked RSA gives no integrity for the whole message.

Envelope layout (JSON)
----------------------
    header = {
      v, alg: "AES-256-GCM", wrap: "RSA-OAEP-SHA256", nonce,
      sender: <fingerprint of the sender's signing certificate>,
      recipients: [ {cn, cert_sha256, wrapped_key}, ... ]
    }
    ciphertext = AES-256-GCM(DEK, nonce, plaintext, AAD = canonical(header))

The whole header is GCM associated data, so the recipient list and the
sender field cannot be altered without decryption failing. Binding `sender`
stops "envelope theft": Mallory cannot copy Alice's encrypted entry into a
notebook entry signed by himself, because the verifier sees that the signer
is not the sender bound inside the envelope.

Before encrypting, the sender VALIDATES each recipient's certificate. That is
what defeats a man-in-the-middle who substitutes his own public key for
Bob's: the forged certificate does not chain to our root, so we refuse to
encrypt to it.
"""

from __future__ import annotations

import os
from datetime import datetime

from cryptography import x509
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .encoding import b64d, b64e, canonical_json, cert_fingerprint
from .errors import Reason, VerificationError
from .identity import Recipient
from .pki import PROFILE_ENCRYPTION, get_common_name
from .verifier import CertificateValidator

ALG = "AES-256-GCM"
WRAP = "RSA-OAEP-SHA256"


def _oaep() -> padding.OAEP:
    # OAEP (not the old PKCS#1 v1.5 padding) is IND-CCA2 secure and immune to
    # Bleichenbacher's padding-oracle attack.
    return padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()),
                        algorithm=hashes.SHA256(), label=None)


def encrypt(plaintext: bytes, *, recipients: list[x509.Certificate],
            sender_fingerprint: str, validator: CertificateValidator,
            now: datetime | None = None) -> dict:
    """Encrypt `plaintext` so that only the given recipients can read it."""
    if not recipients:
        raise ValueError("at least one recipient is required")

    for cert in recipients:
        result = validator.validate(cert, now=now, purpose=PROFILE_ENCRYPTION)
        if not result.ok:
            raise VerificationError(
                result.reason,
                f"refusing to encrypt to {get_common_name(cert)!r}: {result.detail}")

    dek = AESGCM.generate_key(bit_length=256)   # fresh random key per message
    nonce = os.urandom(12)                      # never reused with this key
    header = {
        "v": 1, "alg": ALG, "wrap": WRAP, "nonce": b64e(nonce),
        "sender": sender_fingerprint,
        "recipients": [
            {"cn": get_common_name(c), "cert_sha256": cert_fingerprint(c),
             "wrapped_key": b64e(c.public_key().encrypt(dek, _oaep()))}
            for c in recipients
        ],
    }
    ciphertext = AESGCM(dek).encrypt(nonce, plaintext, canonical_json(header))
    return {"header": header, "ciphertext": b64e(ciphertext)}


def decrypt(envelope: dict, recipient: Recipient, *,
            expected_sender: str | None = None) -> bytes:
    """Decrypt an envelope with `recipient`'s RSA private key."""
    try:
        header = envelope["header"]
        nonce = b64d(header["nonce"])
        ciphertext = b64d(envelope["ciphertext"])
        entries = header["recipients"]
    except (KeyError, TypeError, ValueError) as exc:
        raise VerificationError(Reason.MALFORMED, f"bad envelope: {exc}") from exc

    if header.get("alg") != ALG or header.get("wrap") != WRAP:
        raise VerificationError(Reason.MALFORMED, "unsupported algorithms")
    if expected_sender is not None and header.get("sender") != expected_sender:
        raise VerificationError(Reason.AUTHOR_MISMATCH,
                                "envelope was not created by the claimed sender")

    mine = next((r for r in entries if r.get("cert_sha256") == recipient.fingerprint), None)
    if mine is None:
        raise VerificationError(Reason.NOT_A_RECIPIENT,
                                "this message was not encrypted for you")
    try:
        dek = recipient.key.decrypt(b64d(mine["wrapped_key"]), _oaep())
        return AESGCM(dek).decrypt(nonce, ciphertext, canonical_json(header))
    except (ValueError, InvalidTag):
        # Same error for "wrong key" and "tampered data": no oracle for attackers.
        raise VerificationError(Reason.DECRYPTION_FAILED,
                                "decryption failed (wrong key or tampered ciphertext)") from None
