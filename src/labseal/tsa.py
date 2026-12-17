"""A simple Timestamp Authority (TSA).

Problem it solves: an entry's author can write any date they like into the
entry ("claimed_time"), so the author's clock proves nothing - and a dishonest
researcher could back-date a result to win a priority dispute. A TSA is an
independent party with its own certificate (EKU = timeStamping) that signs
the statement "I saw digest D at time T".

We time-stamp the SHA-256 of the entry's *signature*. That proves the
signature already existed at T, which in turn lets the verifier judge the
signer's certificate at T: an entry signed before the certificate expired, or
before an administrative revocation, stays valid afterwards.

This is a deliberately simplified analogue of RFC 3161 (which uses ASN.1/CMS).
The security idea is the same; the encoding is our canonical JSON.
"""

from __future__ import annotations

import os
from collections.abc import Callable
from datetime import datetime, timezone

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ed25519

from .encoding import (
    b64d,
    b64e,
    canonical_json,
    cert_fingerprint,
    cert_from_pem,
    cert_to_pem,
    from_iso,
    to_iso,
)
from .errors import Reason, VerificationError
from .pki import PROFILE_TSA, ROLE_TSA
from .verifier import CertificateValidator

# Domain-separation prefix: a TSA signature can never be confused with (or
# replayed as) a notebook-entry or login signature, which use other prefixes.
TSA_DOMAIN = b"LabSeal-timestamp-v1\x00"


class TimestampAuthority:
    def __init__(self, key: ed25519.Ed25519PrivateKey, cert: x509.Certificate,
                 chain: list[x509.Certificate] | None = None,
                 clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc)):
        self.key = key
        self.cert = cert
        self.chain = chain or []
        # Microsecond precision (unlike certificates); injectable so tests
        # can simulate time passing.
        self.clock = clock

    def stamp(self, digest_hex: str) -> dict:
        body = {
            "v": 1,
            "digest_alg": "sha256",
            "digest": digest_hex,
            "gen_time": to_iso(self.clock()),
            "serial": os.urandom(16).hex(),   # unique token id
            "tsa_cert_sha256": cert_fingerprint(self.cert),
        }
        signature = self.key.sign(TSA_DOMAIN + canonical_json(body))
        return {
            "body": body,
            "signature": b64e(signature),
            "tsa_chain": [cert_to_pem(self.cert)] + [cert_to_pem(c) for c in self.chain],
        }


def verify_timestamp(token: dict, expected_digest: str,
                     validator: CertificateValidator, *,
                     now: datetime | None = None) -> datetime:
    """Return the trusted time in `token`, or raise VerificationError."""
    if not token:
        raise VerificationError(Reason.TIMESTAMP_MISSING, "entry has no time stamp")
    try:
        body = token["body"]
        signature = b64d(token["signature"])
        chain = [cert_from_pem(p) for p in token["tsa_chain"]]
        gen_time = from_iso(body["gen_time"])
    except (KeyError, TypeError, ValueError) as exc:
        raise VerificationError(Reason.TIMESTAMP_INVALID, f"malformed token: {exc}") from exc

    if body.get("digest_alg") != "sha256" or body.get("digest") != expected_digest:
        raise VerificationError(Reason.TIMESTAMP_INVALID,
                                "time stamp is for different data")
    tsa_cert = chain[0]
    if body.get("tsa_cert_sha256") != cert_fingerprint(tsa_cert):
        raise VerificationError(Reason.TIMESTAMP_INVALID, "TSA certificate mismatch")

    result = validator.validate(tsa_cert, extra_intermediates=chain[1:], at=gen_time,
                                now=now, purpose=PROFILE_TSA, allowed_roles={ROLE_TSA})
    if not result.ok:
        if result.reason in (Reason.CRL_STALE, Reason.CRL_MISSING):
            # Not a bad stamp: we simply lack fresh revocation data. Report it
            # as such so the operator knows to fetch a new CRL.
            raise VerificationError(result.reason, f"TSA certificate: {result.detail}")
        raise VerificationError(Reason.TIMESTAMP_INVALID,
                                f"TSA certificate rejected: {result.reason.value}: {result.detail}")
    try:
        tsa_cert.public_key().verify(signature, TSA_DOMAIN + canonical_json(body))
    except (InvalidSignature, TypeError, ValueError):
        raise VerificationError(Reason.TIMESTAMP_INVALID, "TSA signature does not verify") from None
    return gen_time
