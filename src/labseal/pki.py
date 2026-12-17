"""Certificate authorities, certificate profiles and revocation lists.

Trust hierarchy
---------------

    LabSeal Root CA          (self-signed, ECDSA P-384, 10 years, kept offline)
         |  pathLen = 1
    LabSeal Lab CA           (intermediate, ECDSA P-384, 5 years, day-to-day issuing)
         |  pathLen = 0  (may issue only end-entity certificates)
    +----+-----------+--------------+-----------------+
    alice (signing)  alice (encryption)  supervisor ...  LabSeal TSA

Why two CA levels? The root key is the most valuable secret in the system:
if it leaks, every certificate is worthless. Keeping it offline and using it
only to certify the Lab CA (and to sign the Lab CA's revocation status) means
a compromise of the everyday Lab CA can be repaired by revoking it from the
root, without re-distributing a new trust anchor to every user.

Identity binding. The certificate *subject* is O=<lab>, OU=<role>, CN=<user>.
Because the CA signs the whole certificate, the role in OU is attested by the
CA, not chosen by the user; the verifier relies on it for authorisation
(only a supervisor may countersign, only the TSA may issue time stamps).

Proof of possession. Users generate keys themselves and send a Certificate
Signing Request (CSR). The CSR is signed with the private key, so by checking
the CSR signature the CA knows the requester really holds the private key
for the public key being certified; the private key never leaves the user.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from .encoding import cert_fingerprint, from_iso, to_iso, utcnow
from .errors import LabSealError

DEFAULT_ORG = "LabSeal Demo Lab"

# Roles are written in the certificate's OU field.
ROLE_RESEARCHER = "researcher"
ROLE_SUPERVISOR = "supervisor"
ROLE_TSA = "tsa"
ROLE_CA = "ca"
USER_ROLES = (ROLE_RESEARCHER, ROLE_SUPERVISOR)

# Certificate profiles: what a certificate is allowed to be used for.
PROFILE_CA = "ca"
PROFILE_SIGNING = "signing"
PROFILE_ENCRYPTION = "encryption"
PROFILE_TSA = "tsa"

# Map our revocation reason names onto the X.509 ones.
REVOCATION_REASONS = {
    "key_compromise": x509.ReasonFlags.key_compromise,
    "ca_compromise": x509.ReasonFlags.ca_compromise,
    "superseded": x509.ReasonFlags.superseded,           # key rotation
    "affiliation_changed": x509.ReasonFlags.affiliation_changed,
    "cessation_of_operation": x509.ReasonFlags.cessation_of_operation,
    "privilege_withdrawn": x509.ReasonFlags.privilege_withdrawn,
    "unspecified": x509.ReasonFlags.unspecified,
}


def make_name(common_name: str, role: str | None = None,
              org: str = DEFAULT_ORG) -> x509.Name:
    attrs = [x509.NameAttribute(NameOID.ORGANIZATION_NAME, org)]
    if role:
        attrs.append(x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, role))
    attrs.append(x509.NameAttribute(NameOID.COMMON_NAME, common_name))
    return x509.Name(attrs)


def _name_attr(name: x509.Name, oid) -> str | None:
    values = name.get_attributes_for_oid(oid)
    return values[0].value if values else None


def get_common_name(cert: x509.Certificate) -> str | None:
    return _name_attr(cert.subject, NameOID.COMMON_NAME)


def get_role(cert: x509.Certificate) -> str | None:
    return _name_attr(cert.subject, NameOID.ORGANIZATIONAL_UNIT_NAME)


def _key_usage(**enabled: bool) -> x509.KeyUsage:
    """KeyUsage needs all nine flags spelled out; default them to False."""
    flags = dict(digital_signature=False, content_commitment=False,
                 key_encipherment=False, data_encipherment=False,
                 key_agreement=False, key_cert_sign=False, crl_sign=False,
                 encipher_only=False, decipher_only=False)
    flags.update(enabled)
    return x509.KeyUsage(**flags)


def _add_profile_extensions(builder: x509.CertificateBuilder, profile: str,
                            path_length: int | None) -> x509.CertificateBuilder:
    if profile == PROFILE_CA:
        builder = builder.add_extension(
            x509.BasicConstraints(ca=True, path_length=path_length), critical=True)
        builder = builder.add_extension(
            _key_usage(key_cert_sign=True, crl_sign=True), critical=True)
        return builder

    # Every end-entity certificate says "I am NOT a CA" so it can never be
    # used to issue further certificates.
    builder = builder.add_extension(
        x509.BasicConstraints(ca=False, path_length=None), critical=True)
    if profile == PROFILE_SIGNING:
        # content_commitment (a.k.a. nonRepudiation) marks the key as one
        # used to commit to content - the accountability property.
        builder = builder.add_extension(
            _key_usage(digital_signature=True, content_commitment=True), critical=True)
    elif profile == PROFILE_ENCRYPTION:
        builder = builder.add_extension(
            _key_usage(key_encipherment=True), critical=True)
    elif profile == PROFILE_TSA:
        builder = builder.add_extension(
            _key_usage(digital_signature=True, content_commitment=True), critical=True)
        # RFC 3161 requires a TSA cert to carry exactly this critical EKU.
        builder = builder.add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.TIME_STAMPING]), critical=True)
    else:
        raise LabSealError(f"unknown certificate profile {profile!r}")
    return builder


@dataclass
class IssuedRecord:
    serial: int
    common_name: str
    role: str | None
    profile: str
    fingerprint: str
    not_after: datetime


@dataclass
class RevokedRecord:
    serial: int
    revoked_at: datetime
    reason: str


@dataclass
class CertificateAuthority:
    """A CA = its private key + its certificate + a database of what it issued
    and revoked. The database is what lets it publish an accurate CRL."""

    key: ec.EllipticCurvePrivateKey
    cert: x509.Certificate
    issued: dict[int, IssuedRecord] = field(default_factory=dict)
    revoked: dict[int, RevokedRecord] = field(default_factory=dict)

    # ---------------------------------------------------------------- create
    @classmethod
    def create_root(cls, common_name: str = "LabSeal Root CA", *,
                    org: str = DEFAULT_ORG, valid_days: int = 3650,
                    now: datetime | None = None) -> CertificateAuthority:
        """Create a self-signed root (the trust anchor)."""
        now = now or utcnow()
        key = ec.generate_private_key(ec.SECP384R1())
        name = make_name(common_name, ROLE_CA, org)
        builder = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)  # self-signed: issuer == subject
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(days=valid_days))
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()),
                           critical=False)
        )
        builder = _add_profile_extensions(builder, PROFILE_CA, path_length=1)
        cert = builder.sign(key, hashes.SHA384())
        return cls(key=key, cert=cert)

    def create_subordinate(self, common_name: str = "LabSeal Lab CA", *,
                           valid_days: int = 1825, now: datetime | None = None
                           ) -> CertificateAuthority:
        """Create an intermediate CA certified by this CA (via a CSR)."""
        key = ec.generate_private_key(ec.SECP384R1())
        csr = (x509.CertificateSigningRequestBuilder()
               .subject_name(make_name(common_name))
               .sign(key, hashes.SHA384()))
        cert = self.issue(csr, profile=PROFILE_CA, role=ROLE_CA,
                          valid_days=valid_days, now=now, path_length=0)
        return CertificateAuthority(key=key, cert=cert)

    # ----------------------------------------------------------------- issue
    def issue(self, csr: x509.CertificateSigningRequest, *, profile: str,
              role: str | None, valid_days: int = 365,
              now: datetime | None = None, path_length: int | None = None
              ) -> x509.Certificate:
        """Issue a certificate for a CSR.

        The CA decides the role and the profile - those come from the CA's own
        registration decision, NOT from anything the requester wrote in the CSR.
        Only the common name and the public key are taken from the CSR.
        """
        if not csr.is_signature_valid:
            # Proof-of-possession failed: requester does not hold the key.
            raise LabSealError("CSR signature invalid (no proof of key possession)")
        cn_attrs = csr.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        if not cn_attrs:
            raise LabSealError("CSR has no common name")
        common_name = cn_attrs[0].value
        org = _name_attr(self.cert.subject, NameOID.ORGANIZATION_NAME) or DEFAULT_ORG

        now = now or utcnow()
        not_after = now + timedelta(days=valid_days)
        # A certificate must never outlive the CA that issued it.
        not_after = min(not_after, self.cert.not_valid_after_utc)

        builder = (
            x509.CertificateBuilder()
            .subject_name(make_name(common_name, role, org))
            .issuer_name(self.cert.subject)
            .public_key(csr.public_key())
            # 159-bit random serial: unpredictable, so an attacker cannot
            # pre-compute a colliding certificate (cf. the 2008 MD5 CA attack).
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5))  # allow small clock skew
            .not_valid_after(not_after)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(csr.public_key()),
                           critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(
                self.key.public_key()), critical=False)
        )
        builder = _add_profile_extensions(builder, profile, path_length)
        cert = builder.sign(self.key, hashes.SHA384())
        self.issued[cert.serial_number] = IssuedRecord(
            serial=cert.serial_number, common_name=common_name, role=role,
            profile=profile, fingerprint=cert_fingerprint(cert),
            not_after=cert.not_valid_after_utc)
        return cert

    # ---------------------------------------------------------------- revoke
    def revoke(self, serial: int, reason: str = "key_compromise",
               when: datetime | None = None) -> None:
        if reason not in REVOCATION_REASONS:
            raise LabSealError(f"unknown revocation reason {reason!r}")
        if serial not in self.issued:
            raise LabSealError(f"serial {serial:x} was not issued by this CA")
        when = when or datetime.now(timezone.utc)
        if when.microsecond:
            # CRLs store whole seconds. Round UP so that a signature the TSA
            # stamped earlier in the same second is not wrongly treated as made
            # after an administrative revocation. (For key compromise the
            # date does not matter: every signature is rejected anyway.)
            when = when.replace(microsecond=0) + timedelta(seconds=1)
        self.revoked[serial] = RevokedRecord(serial, when, reason)

    def generate_crl(self, *, now: datetime | None = None,
                     next_update_days: int = 7) -> x509.CertificateRevocationList:
        """Publish a signed list of revoked serial numbers.

        next_update bounds how long a CRL may be trusted: a verifier refuses a
        CRL past its next_update, so an attacker cannot keep replaying an old
        CRL from before their certificate was revoked.
        """
        now = now or utcnow()
        builder = (
            x509.CertificateRevocationListBuilder()
            .issuer_name(self.cert.subject)
            .last_update(now)
            .next_update(now + timedelta(days=next_update_days))
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(
                self.key.public_key()), critical=False)
            .add_extension(x509.CRLNumber(int(now.timestamp())), critical=False)
        )
        for rec in self.revoked.values():
            revoked = (
                x509.RevokedCertificateBuilder()
                .serial_number(rec.serial)
                .revocation_date(rec.revoked_at)
                .add_extension(x509.CRLReason(REVOCATION_REASONS[rec.reason]),
                               critical=False)
                .build()
            )
            builder = builder.add_revoked_certificate(revoked)
        return builder.sign(self.key, hashes.SHA384())

    # ------------------------------------------------------------- persist
    def db_to_json(self) -> dict:
        return {
            "issued": [
                {"serial": f"{r.serial:x}", "common_name": r.common_name,
                 "role": r.role, "profile": r.profile, "fingerprint": r.fingerprint,
                 "not_after": to_iso(r.not_after)}
                for r in self.issued.values()
            ],
            "revoked": [
                {"serial": f"{r.serial:x}", "revoked_at": to_iso(r.revoked_at),
                 "reason": r.reason}
                for r in self.revoked.values()
            ],
        }

    def load_db(self, data: dict) -> None:
        self.issued = {
            int(d["serial"], 16): IssuedRecord(
                int(d["serial"], 16), d["common_name"], d["role"], d["profile"],
                d["fingerprint"], from_iso(d["not_after"]))
            for d in data.get("issued", [])
        }
        self.revoked = {
            int(d["serial"], 16): RevokedRecord(
                int(d["serial"], 16), from_iso(d["revoked_at"]), d["reason"])
            for d in data.get("revoked", [])
        }
