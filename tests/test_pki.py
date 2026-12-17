"""Tests for certificate issuance and the CA hierarchy (pki.py)."""

from datetime import timedelta

import pytest
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from labseal.errors import LabSealError
from labseal.identity import build_csr, generate_encryption_key, generate_signing_key
from labseal.pki import (
    PROFILE_ENCRYPTION,
    PROFILE_SIGNING,
    ROLE_RESEARCHER,
    CertificateAuthority,
    get_role,
    make_name,
)
from labseal.scenario import PASSPHRASES


@pytest.fixture(scope="module")
def cas():
    root = CertificateAuthority.create_root()
    return root, root.create_subordinate()


def ext(cert, cls):
    return cert.extensions.get_extension_for_class(cls).value


def test_root_is_self_signed_ca(cas):
    """Proves: the trust anchor is a self-signed CA allowed one CA level below it."""
    root, _ = cas
    assert root.cert.issuer == root.cert.subject
    root.cert.verify_directly_issued_by(root.cert)
    bc = ext(root.cert, x509.BasicConstraints)
    assert bc.ca and bc.path_length == 1


def test_lab_ca_signed_by_root_and_limited(cas):
    """Proves: the Lab CA is certified by the root and may only issue end-entity certs."""
    root, labca = cas
    labca.cert.verify_directly_issued_by(root.cert)
    assert ext(labca.cert, x509.BasicConstraints).path_length == 0
    assert ext(labca.cert, x509.KeyUsage).key_cert_sign


def test_signing_and_encryption_profiles_are_separated(cas):
    """Proves: key separation - signing certs cannot encrypt, encryption certs cannot sign."""
    _, labca = cas
    s = labca.issue(build_csr(generate_signing_key(), "x"), profile=PROFILE_SIGNING,
                    role=ROLE_RESEARCHER)
    e = labca.issue(build_csr(generate_encryption_key(), "x"), profile=PROFILE_ENCRYPTION,
                    role=ROLE_RESEARCHER)
    ks, ke = ext(s, x509.KeyUsage), ext(e, x509.KeyUsage)
    assert ks.digital_signature and ks.content_commitment and not ks.key_encipherment
    assert ke.key_encipherment and not ke.digital_signature
    assert not ext(s, x509.BasicConstraints).ca


def test_identity_bound_in_subject(cas):
    """Proves: the certificate binds the public key to a name AND a CA-chosen role."""
    _, labca = cas
    key = generate_signing_key()
    cert = labca.issue(build_csr(key, "carol"), profile=PROFILE_SIGNING, role=ROLE_RESEARCHER)
    assert cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value == "carol"
    assert get_role(cert) == ROLE_RESEARCHER
    assert cert.public_key().public_bytes_raw() == key.public_key().public_bytes_raw()


def test_role_comes_from_ca_not_from_csr(cas):
    """Proves: a requester cannot grant themselves the supervisor role by writing it in the CSR."""
    _, labca = cas
    key = generate_signing_key()
    csr = (x509.CertificateSigningRequestBuilder()
           .subject_name(make_name("eve", "supervisor")).sign(key, None))
    cert = labca.issue(csr, profile=PROFILE_SIGNING, role=ROLE_RESEARCHER)
    assert get_role(cert) == ROLE_RESEARCHER


def test_csr_with_invalid_signature_refused(cas):
    """Proves: proof of possession - a CSR not signed by the matching private key is refused."""
    _, labca = cas
    der = bytearray(build_csr(generate_encryption_key(), "x").public_bytes(Encoding.DER))
    der[-5] ^= 0xFF  # corrupt the signature at the end of the CSR
    bad = x509.load_der_x509_csr(bytes(der))
    with pytest.raises(LabSealError, match="proof of key possession"):
        labca.issue(bad, profile=PROFILE_ENCRYPTION, role=ROLE_RESEARCHER)


def test_cert_cannot_outlive_issuer(cas):
    """Proves: an issued certificate's notAfter is capped at the CA's own notAfter."""
    _, labca = cas
    cert = labca.issue(build_csr(generate_signing_key(), "x"), profile=PROFILE_SIGNING,
                       role=ROLE_RESEARCHER, valid_days=100000)
    assert cert.not_valid_after_utc <= labca.cert.not_valid_after_utc


def test_serial_numbers_are_random_and_unique(cas):
    """Proves: serials are unpredictable (>= 64 bits of randomness per CA/B Forum rules)."""
    _, labca = cas
    serials = {labca.issue(build_csr(generate_signing_key(), "x"), profile=PROFILE_SIGNING,
                           role=ROLE_RESEARCHER).serial_number for _ in range(5)}
    assert len(serials) == 5 and all(s.bit_length() > 64 for s in serials)


def test_tsa_cert_has_critical_timestamping_eku(scenario):
    """Proves: the TSA certificate is marked for time-stamping only (RFC 3161 rule)."""
    tsa = scenario.tsa
    eku = tsa.cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage)
    assert eku.critical and list(eku.value) == [ExtendedKeyUsageOID.TIME_STAMPING]


def test_crl_lists_revoked_serial_with_reason(scenario):
    """Proves: revocation is published in a CA-signed CRL with a reason code."""
    lab = scenario.lab
    serial = lab.user_cert("bob").serial_number
    lab.revoke_user("bob", PASSPHRASES["labca"], reason="key_compromise")
    crl = lab.trust_store().crls[1]
    entry = crl.get_revoked_certificate_by_serial_number(serial)
    assert entry is not None
    assert entry.extensions.get_extension_for_class(x509.CRLReason).value.reason == \
        x509.ReasonFlags.key_compromise
    assert crl.is_signature_valid(lab.ca_cert("labca").public_key())
    assert crl.next_update_utc - crl.last_update_utc == timedelta(days=7)


def test_cannot_revoke_unknown_serial(cas):
    """Proves: the CA only revokes certificates it actually issued."""
    _, labca = cas
    with pytest.raises(LabSealError):
        labca.revoke(12345)
