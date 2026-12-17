"""Exceptions and the machine-readable reasons a verification can fail.

Every rejection carries a `Reason` so tests (and the CLI) can say *why* a
signature or certificate was refused, not just that it was refused. In the
security tests we assert the exact Reason, which proves the right defence
caught the attack (e.g. a revoked certificate must fail with CERT_REVOKED,
not with some accidental error).
"""

from __future__ import annotations

from enum import Enum


class Reason(str, Enum):
    OK = "ok"
    # --- structure ---
    MALFORMED = "malformed"                        # record missing fields / not parseable
    # --- integrity ---
    CONTENT_MODIFIED = "content_modified"          # content no longer matches signed hash
    ENTRY_HASH_MISMATCH = "entry_hash_mismatch"    # stored entry_hash != hash(body)
    HASH_CHAIN_BROKEN = "hash_chain_broken"        # prev_hash/index do not link up
    BAD_SIGNATURE = "bad_signature"                # signature does not verify
    # --- identity / certificates ---
    AUTHOR_MISMATCH = "author_mismatch"            # claimed author != certificate used
    UNTRUSTED_ROOT = "untrusted_root"              # no path to our trust anchor
    CERT_SIGNATURE_INVALID = "cert_signature_invalid"  # cert claims an issuer that did not sign it
    CHAIN_TOO_LONG = "chain_too_long"
    CERT_EXPIRED = "cert_expired"
    CERT_NOT_YET_VALID = "cert_not_yet_valid"
    CERT_REVOKED = "cert_revoked"
    CRL_MISSING = "crl_missing"
    CRL_INVALID = "crl_invalid"
    CRL_STALE = "crl_stale"
    NOT_A_CA = "not_a_ca"
    PATH_LEN_EXCEEDED = "path_len_exceeded"
    WRONG_KEY_USAGE = "wrong_key_usage"            # e.g. encryption cert used to sign
    ROLE_NOT_ALLOWED = "role_not_allowed"          # e.g. researcher tries to countersign
    # --- time stamping ---
    TIMESTAMP_MISSING = "timestamp_missing"
    TIMESTAMP_INVALID = "timestamp_invalid"
    # --- confidentiality ---
    NOT_A_RECIPIENT = "not_a_recipient"
    DECRYPTION_FAILED = "decryption_failed"
    # --- authentication ---
    CHALLENGE_MISMATCH = "challenge_mismatch"
    CHALLENGE_EXPIRED = "challenge_expired"


class LabSealError(Exception):
    """Base class for all LabSeal errors."""


class KeystoreError(LabSealError):
    """Raised when a private key cannot be stored or unlocked."""


class VerificationError(LabSealError):
    """Raised when a security check fails. `reason` says which check."""

    def __init__(self, reason: Reason, detail: str = ""):
        self.reason = reason
        self.detail = detail
        super().__init__(f"{reason.value}: {detail}" if detail else reason.value)
