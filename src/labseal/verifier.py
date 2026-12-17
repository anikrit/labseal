"""Certificate path validation: the heart of "should I trust this key?".

A signature only proves that *some* private key signed the data. The
certificate tells us *whose* key it is - but only if we can trust the
certificate. `CertificateValidator.validate` answers that by checking, in
order:

 1. Path building - starting at the leaf, find the certificate that issued
    it (matching name AND a valid signature), repeat until we reach a
    certificate in our trust store. A chain ending anywhere else -> the
    certificate belongs to an untrusted authority (Experiment 4).
 2. Validity period - every certificate in the chain must be valid at the
    relevant time (the trusted signing time from the TSA when available).
 3. CA constraints - every issuer must be marked CA (BasicConstraints),
    allowed to sign certificates (KeyUsage keyCertSign) and must respect its
    pathLen limit. This stops an ordinary user from acting as a CA.
 4. Revocation - each non-root certificate is looked up in a CRL signed by
    its issuer. The CRL itself must be authentic and fresh (next_update not
    passed). No CRL -> fail closed (Experiment 3).
 5. Purpose - the leaf must carry the KeyUsage/EKU for what we use it for
    (signing vs encryption vs time-stamping).
 6. Role - the CA-attested role (OU) must be one allowed for the action.

Revocation and time
-------------------
If a key was revoked because it was *compromised*, we cannot know when the
attacker got it, so we reject every signature made with it, even old ones.
If it was revoked for an administrative reason (rotation = "superseded",
someone left = "affiliation_changed"...), signatures that a trusted time stamp
proves were made *before* the revocation date remain valid. That is why
notebook entries are time-stamped: years of honest work are not invalidated
when a researcher leaves the lab.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.x509.oid import ExtendedKeyUsageOID

from .encoding import cert_fingerprint, utcnow
from .errors import Reason
from .pki import PROFILE_ENCRYPTION, PROFILE_SIGNING, PROFILE_TSA, get_common_name, get_role

MAX_CHAIN_LENGTH = 5
CLOCK_SKEW = timedelta(minutes=5)

# Revocation reasons after which *no* signature by the key can be trusted.
_COMPROMISE_REASONS = {
    x509.ReasonFlags.key_compromise,
    x509.ReasonFlags.ca_compromise,
    x509.ReasonFlags.unspecified,   # unknown reason -> assume the worst
}


@dataclass
class ValidationResult:
    ok: bool
    reason: Reason
    detail: str = ""
    chain: list[x509.Certificate] = field(default_factory=list)

    @property
    def leaf(self) -> x509.Certificate | None:
        return self.chain[0] if self.chain else None


@dataclass
class TrustStore:
    """What a verifier trusts and knows.

    roots          the trust anchors (distributed out-of-band, e.g. in the repo)
    intermediates  known CA certificates that may help build a path; they are
                   NOT trusted by themselves - they must chain to a root
    crls           current revocation lists
    """

    roots: list[x509.Certificate]
    intermediates: list[x509.Certificate] = field(default_factory=list)
    crls: list[x509.CertificateRevocationList] = field(default_factory=list)

    def root_fingerprints(self) -> set[str]:
        return {cert_fingerprint(c) for c in self.roots}


def _verify_issued_by(cert: x509.Certificate, issuer: x509.Certificate) -> bool:
    try:
        cert.verify_directly_issued_by(issuer)
        return True
    except (ValueError, TypeError, InvalidSignature):
        return False


def _ext(cert, ext_class):
    try:
        return cert.extensions.get_extension_for_class(ext_class).value
    except x509.ExtensionNotFound:
        return None


class CertificateValidator:
    def __init__(self, trust: TrustStore):
        self.trust = trust

    # ------------------------------------------------------------- public API
    def validate(self, leaf: x509.Certificate, *,
                 extra_intermediates: list[x509.Certificate] = (),
                 at: datetime | None = None, now: datetime | None = None,
                 purpose: str = PROFILE_SIGNING,
                 allowed_roles: set[str] | None = None) -> ValidationResult:
        """Validate `leaf` for `purpose`.

        at   the moment the key was used (trusted signing time); validity
             periods and non-compromise revocations are judged at this time.
        now  the moment of verification; used for CRL freshness.
        """
        now = now or utcnow()
        at = at or now

        chain, failure = self._build_path(leaf, list(extra_intermediates))
        if failure:
            return failure

        for position, cert in enumerate(chain):
            r = self._check_validity(cert, at)
            if r:
                return ValidationResult(False, *r, chain=chain)
            if position > 0:
                r = self._check_ca(cert, position)
                if r:
                    return ValidationResult(False, *r, chain=chain)

        # Revocation: every certificate except the root, against its issuer's CRL.
        for cert, issuer in zip(chain, chain[1:], strict=False):
            r = self._check_revocation(cert, issuer, at, now)
            if r:
                return ValidationResult(False, *r, chain=chain)

        r = self._check_purpose(leaf, purpose)
        if r:
            return ValidationResult(False, *r, chain=chain)

        role = get_role(leaf)
        if allowed_roles is not None and role not in allowed_roles:
            return ValidationResult(
                False, Reason.ROLE_NOT_ALLOWED,
                f"{get_common_name(leaf)!r} has role {role!r}; "
                f"this action needs one of {sorted(allowed_roles)}", chain)

        return ValidationResult(True, Reason.OK, "certificate chain valid", chain)

    # ------------------------------------------------------------- internals
    def _build_path(self, leaf, extra):
        roots = self.trust.roots
        root_fprs = self.trust.root_fingerprints()
        pool = list(extra) + list(self.trust.intermediates) + list(roots)
        chain = [leaf]
        current = leaf
        for _ in range(MAX_CHAIN_LENGTH):
            if cert_fingerprint(current) in root_fprs:
                return chain, None
            candidates = [c for c in pool if c.subject == current.issuer
                          and cert_fingerprint(c) != cert_fingerprint(current)]
            issuer = next((c for c in candidates if _verify_issued_by(current, c)), None)
            if issuer is None:
                who = current.subject.rfc4514_string()
                if current.issuer == current.subject:
                    return chain, ValidationResult(
                        False, Reason.UNTRUSTED_ROOT,
                        f"chain ends at self-signed {who!r}, which is not a trusted root",
                        chain)
                if candidates:
                    # Something with the right NAME exists, but it did not sign
                    # this certificate: a forged / look-alike issuer.
                    return chain, ValidationResult(
                        False, Reason.CERT_SIGNATURE_INVALID,
                        f"{who!r} claims issuer {current.issuer.rfc4514_string()!r} "
                        "but that CA's signature does not verify (spoofed issuer?)",
                        chain)
                return chain, ValidationResult(
                    False, Reason.UNTRUSTED_ROOT,
                    f"no trusted issuer found for {who!r} "
                    f"(issuer {current.issuer.rfc4514_string()!r} unknown)", chain)
            chain.append(issuer)
            current = issuer
        return chain, ValidationResult(False, Reason.CHAIN_TOO_LONG,
                                       "certificate chain too long", chain)

    @staticmethod
    def _check_validity(cert, at):
        name = get_common_name(cert)
        if at < cert.not_valid_before_utc:
            return Reason.CERT_NOT_YET_VALID, (
                f"{name!r} not valid until {cert.not_valid_before_utc.isoformat()}")
        if at > cert.not_valid_after_utc:
            return Reason.CERT_EXPIRED, (
                f"{name!r} expired at {cert.not_valid_after_utc.isoformat()} "
                f"(checked at {at.isoformat()})")
        return None

    @staticmethod
    def _check_ca(cert, position):
        """`position` = index in the chain; position-1 CAs sit below it."""
        name = get_common_name(cert)
        bc = _ext(cert, x509.BasicConstraints)
        if bc is None or not bc.ca:
            return Reason.NOT_A_CA, f"{name!r} issued a certificate but is not a CA"
        ku = _ext(cert, x509.KeyUsage)
        if ku is None or not ku.key_cert_sign:
            return Reason.NOT_A_CA, f"{name!r} is not allowed to sign certificates"
        intermediates_below = position - 1
        if bc.path_length is not None and intermediates_below > bc.path_length:
            return Reason.PATH_LEN_EXCEEDED, f"{name!r} pathLen={bc.path_length} exceeded"
        return None

    def _check_revocation(self, cert, issuer, at, now):
        name = get_common_name(cert)
        same_issuer = [c for c in self.trust.crls if c.issuer == issuer.subject]
        if not same_issuer:
            return Reason.CRL_MISSING, (
                f"no CRL from {get_common_name(issuer)!r}; refusing to assume "
                "the certificate is not revoked")
        authentic = [c for c in same_issuer if c.is_signature_valid(issuer.public_key())]
        if not authentic:
            return Reason.CRL_INVALID, (
                f"CRL claiming to be from {get_common_name(issuer)!r} has a bad signature")
        crl = max(authentic, key=lambda c: c.last_update_utc)
        if crl.next_update_utc is None or crl.next_update_utc < now:
            return Reason.CRL_STALE, (
                f"newest CRL from {get_common_name(issuer)!r} expired; fetch a fresh one")
        if crl.last_update_utc > now + CLOCK_SKEW:
            return Reason.CRL_INVALID, "CRL is dated in the future"

        entry = crl.get_revoked_certificate_by_serial_number(cert.serial_number)
        if entry is None:
            return None
        reason_ext = _ext(entry, x509.CRLReason)
        reason = reason_ext.reason if reason_ext else x509.ReasonFlags.unspecified
        revoked_at = entry.revocation_date_utc
        if reason in _COMPROMISE_REASONS:
            return Reason.CERT_REVOKED, (
                f"{name!r} was revoked ({reason.value}) at {revoked_at.isoformat()}; "
                "all signatures with this key are rejected")
        if at >= revoked_at:
            return Reason.CERT_REVOKED, (
                f"{name!r} was revoked ({reason.value}) at {revoked_at.isoformat()}, "
                f"before it was used at {at.isoformat()}")
        return None  # used before an administrative revocation: still valid

    @staticmethod
    def _check_purpose(leaf, purpose):
        name = get_common_name(leaf)
        bc = _ext(leaf, x509.BasicConstraints)
        if bc is not None and bc.ca:
            return Reason.WRONG_KEY_USAGE, f"{name!r} is a CA certificate, not an end-entity"
        ku = _ext(leaf, x509.KeyUsage)
        eku = _ext(leaf, x509.ExtendedKeyUsage)
        has_tsa_eku = eku is not None and ExtendedKeyUsageOID.TIME_STAMPING in eku
        if purpose == PROFILE_SIGNING:
            ok = ku is not None and ku.digital_signature and not has_tsa_eku
        elif purpose == PROFILE_ENCRYPTION:
            ok = ku is not None and ku.key_encipherment
        elif purpose == PROFILE_TSA:
            ok = ku is not None and ku.digital_signature and has_tsa_eku
        else:
            return Reason.WRONG_KEY_USAGE, f"unknown purpose {purpose!r}"
        if not ok:
            return Reason.WRONG_KEY_USAGE, f"{name!r} certificate is not issued for {purpose}"
        return None
