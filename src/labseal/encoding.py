"""Small, dependency-free helpers shared by every module.

Why canonical JSON matters
--------------------------
A signature is computed over *bytes*, but our records are Python dicts. If the
signer and the verifier serialised the same dict differently (different key
order, different whitespace) the signature would fail even though nothing was
tampered with. `canonical_json` fixes one exact byte representation:
keys sorted, no insignificant whitespace, UTF-8. Both sides call it, so the
same logical record always produces the same bytes and the same hash.
"""

from __future__ import annotations

import base64
import hashlib
import json
from datetime import datetime, timezone
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import serialization


def canonical_json(obj: Any) -> bytes:
    """Deterministic JSON encoding used for everything that is hashed or signed."""
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode("utf-8")


def b64e(data: bytes) -> str:
    """Bytes -> standard base64 text (for storing binary values in JSON)."""
    return base64.b64encode(data).decode("ascii")


def b64d(text: str) -> bytes:
    """Base64 text -> bytes. `validate=True` rejects non-base64 characters."""
    return base64.b64decode(text.encode("ascii"), validate=True)


def sha256_hex(data: bytes) -> str:
    """SHA-256 digest as lowercase hex. SHA-256 is collision resistant (no
    practical attack finds two inputs with the same digest), which is what
    lets a 32-byte digest stand in for a whole document."""
    return hashlib.sha256(data).hexdigest()


def utcnow() -> datetime:
    """Current UTC time, truncated to whole seconds (X.509 stores seconds)."""
    return datetime.now(timezone.utc).replace(microsecond=0)


def to_iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat()


def from_iso(text: str) -> datetime:
    dt = datetime.fromisoformat(text)
    if dt.tzinfo is None:  # never accept ambiguous local times
        raise ValueError(f"timestamp without timezone: {text!r}")
    return dt.astimezone(timezone.utc)


# --- certificate helpers ---------------------------------------------------

def cert_fingerprint(cert: x509.Certificate) -> str:
    """SHA-256 over the certificate's DER bytes. This uniquely names one exact
    certificate (two certs for the same person have different fingerprints)."""
    return sha256_hex(cert.public_bytes(serialization.Encoding.DER))


def cert_to_pem(cert: x509.Certificate) -> str:
    return cert.public_bytes(serialization.Encoding.PEM).decode("ascii")


def cert_from_pem(text: str) -> x509.Certificate:
    return x509.load_pem_x509_certificate(text.encode("ascii"))


def public_key_fingerprint(public_key) -> str:
    """SHA-256 over the SubjectPublicKeyInfo DER encoding of a public key."""
    der = public_key.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return sha256_hex(der)
