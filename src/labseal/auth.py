"""Challenge-response authentication: "prove you are Alice".

A certificate is public - anyone can copy Alice's certificate. Presenting it
proves nothing. To authenticate, a user must prove they hold the matching
PRIVATE key, without revealing it:

 1. The verifier sends a fresh random challenge (32-byte nonce + audience +
    issue time).
 2. The user signs it with their signing key and returns the signature plus
    their certificate chain.
 3. The verifier checks the challenge is the one it just issued and is
    recent (no replay of an old response), validates the certificate chain
    (trusted, unexpired, unrevoked) and verifies the signature.

The "LabSeal-auth-v1" prefix gives domain separation: a login signature can
never be replayed as a notebook-entry signature or vice versa.
"""

from __future__ import annotations

import hmac
import os
from datetime import datetime, timedelta

from cryptography.exceptions import InvalidSignature

from .encoding import (
    b64d,
    b64e,
    canonical_json,
    cert_from_pem,
    cert_to_pem,
    from_iso,
    to_iso,
    utcnow,
)
from .errors import Reason, VerificationError
from .identity import Signer
from .pki import PROFILE_SIGNING, USER_ROLES, get_common_name, get_role
from .verifier import CertificateValidator

AUTH_DOMAIN = b"LabSeal-auth-v1\x00"
CHALLENGE_LIFETIME = timedelta(minutes=2)


def new_challenge(audience: str, *, now: datetime | None = None) -> dict:
    return {"nonce": os.urandom(32).hex(), "audience": audience,
            "issued_at": to_iso(now or utcnow())}


def respond(challenge: dict, signer: Signer) -> dict:
    return {
        "challenge": challenge,
        "signature": b64e(signer.key.sign(AUTH_DOMAIN + canonical_json(challenge))),
        "chain": [cert_to_pem(signer.cert)] + [cert_to_pem(c) for c in signer.chain],
    }


def verify_response(response: dict, expected: dict, validator: CertificateValidator,
                    *, now: datetime | None = None) -> tuple[str, str]:
    """Return (common_name, role) of the authenticated user or raise."""
    now = now or utcnow()
    try:
        challenge = response["challenge"]
        signature = b64d(response["signature"])
        chain = [cert_from_pem(p) for p in response["chain"]]
    except (KeyError, TypeError, ValueError) as exc:
        raise VerificationError(Reason.MALFORMED, str(exc)) from exc

    # constant-time comparison of the nonce we issued vs. the one answered
    if not hmac.compare_digest(canonical_json(challenge), canonical_json(expected)):
        raise VerificationError(Reason.CHALLENGE_MISMATCH,
                                "response is for a different challenge (replay?)")
    if now - from_iso(expected["issued_at"]) > CHALLENGE_LIFETIME:
        raise VerificationError(Reason.CHALLENGE_EXPIRED, "challenge too old")

    result = validator.validate(chain[0], extra_intermediates=chain[1:], now=now,
                                purpose=PROFILE_SIGNING, allowed_roles=set(USER_ROLES))
    if not result.ok:
        raise VerificationError(result.reason, result.detail)
    try:
        chain[0].public_key().verify(signature, AUTH_DOMAIN + canonical_json(challenge))
    except (InvalidSignature, TypeError, ValueError):
        raise VerificationError(Reason.BAD_SIGNATURE,
                                "signature invalid: caller does not hold the private key") from None
    return get_common_name(chain[0]), get_role(chain[0])
