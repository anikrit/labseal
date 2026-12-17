"""Certificate validation tests (verifier.py).

Each test builds one specific bad certificate situation and asserts the
EXACT Reason returned, proving the intended check (not some accidental
error) is what rejects it.
"""

from datetime import timedelta

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from labseal.errors import Reason
from labseal.identity import build_csr, generate_signing_key
from labseal.pki import (
    PROFILE_CA,
    PROFILE_SIGNING,
    ROLE_CA,
    ROLE_RESEARCHER,
    CertificateAuthority,
    make_name,
)
from labseal.scenario import PASSPHRASES
from labseal.verifier import CertificateValidator


def validate(s, cert, **kw):
    kw.setdefault("now", s.clock())
    return s.lab.validator().validate(cert, **kw)


def test_valid_user_certificate(scenario):
    """Proves: a properly issued, unexpired, unrevoked cert validates, with
    the full chain leaf -> Lab CA -> Root."""
    r = validate(scenario, scenario.alice.cert)
    assert r.ok and r.reason == Reason.OK
    assert len(r.chain) == 3


def test_expired_certificate(scenario):
    """Proves: certificates are rejected after notAfter (expiry detection)."""
    cert = scenario.alice.cert
    r = validate(scenario, cert, at=cert.not_valid_after_utc + timedelta(seconds=1))
    assert r.reason == Reason.CERT_EXPIRED


def test_not_yet_valid_certificate(scenario):
    """Proves: certificates are rejected before notBefore."""
    cert = scenario.alice.cert
    r = validate(scenario, cert, at=cert.not_valid_before_utc - timedelta(days=1))
    assert r.reason == Reason.CERT_NOT_YET_VALID


def test_key_compromise_revokes_even_past_use(scenario):
    """Proves: after keyCompromise, even signatures made BEFORE revocation are rejected."""
    s = scenario
    before = s.clock()
    s.clock.advance(hours=1)
    s.lab.revoke_user("alice", PASSPHRASES["labca"], reason="key_compromise", now=s.clock())
    assert validate(s, s.alice.cert, at=before).reason == Reason.CERT_REVOKED


def test_superseded_allows_past_use_only(scenario):
    """Proves: administrative revocation keeps earlier (time-stamped) use valid
    but rejects use after the revocation date."""
    s = scenario
    before = s.clock()
    s.clock.advance(hours=1)
    s.lab.revoke_user("alice", PASSPHRASES["labca"], reason="superseded", now=s.clock())
    assert validate(s, s.alice.cert, at=before).ok
    assert validate(s, s.alice.cert, at=s.clock() + timedelta(minutes=1)).reason \
        == Reason.CERT_REVOKED


def test_untrusted_root(scenario):
    """Proves: a cert from a different CA hierarchy (even with identical names) is rejected."""
    rogue = CertificateAuthority.create_root("LabSeal Root CA")
    cert = rogue.issue(build_csr(generate_signing_key(), "alice"), profile=PROFILE_SIGNING,
                       role=ROLE_RESEARCHER)
    r = validate(scenario, cert, extra_intermediates=[rogue.cert])
    assert r.reason == Reason.UNTRUSTED_ROOT


def test_spoofed_issuer_name(scenario):
    """Proves: matching the issuer NAME is not enough; the issuer's signature must verify."""
    rogue = CertificateAuthority.create_root("LabSeal Root CA").create_subordinate("LabSeal Lab CA")
    cert = rogue.issue(build_csr(generate_signing_key(), "alice"), profile=PROFILE_SIGNING,
                       role=ROLE_RESEARCHER)
    r = validate(scenario, cert)  # rogue intermediate NOT supplied
    assert r.reason == Reason.CERT_SIGNATURE_INVALID


def test_crl_missing_fails_closed(scenario):
    """Proves: with no revocation information the verifier refuses rather
    than assuming 'not revoked' (fail closed)."""
    store = scenario.lab.trust_store()
    store.crls = [c for c in store.crls if "Lab CA" not in c.issuer.rfc4514_string()]
    r = CertificateValidator(store).validate(scenario.alice.cert, now=scenario.clock())
    assert r.reason == Reason.CRL_MISSING


def test_stale_crl_rejected(scenario):
    """Proves: an expired CRL (possibly replayed by an attacker) is not accepted."""
    r = validate(scenario, scenario.alice.cert, now=scenario.clock() + timedelta(days=8))
    assert r.reason == Reason.CRL_STALE


def test_forged_crl_rejected(scenario):
    """Proves: a CRL is only trusted if signed by the certificate's issuer."""
    s = scenario
    store = s.lab.trust_store()
    fake_key = ec.generate_private_key(ec.SECP384R1())
    fake = (x509.CertificateRevocationListBuilder()
            .issuer_name(s.lab.ca_cert("labca").subject)
            .last_update(s.clock()).next_update(s.clock() + timedelta(days=7))
            .sign(fake_key, hashes.SHA384()))
    store.crls = [c for c in store.crls if "Lab CA" not in c.issuer.rfc4514_string()] + [fake]
    r = CertificateValidator(store).validate(s.alice.cert, now=s.clock())
    assert r.reason == Reason.CRL_INVALID


def test_end_entity_cannot_act_as_ca(scenario):
    """Proves: Alice cannot use her (non-CA) certificate to issue a cert for someone else."""
    s = scenario
    victim_key = generate_signing_key()
    cert = (x509.CertificateBuilder()
            .subject_name(make_name("fake-bob", ROLE_RESEARCHER))
            .issuer_name(s.alice.cert.subject)
            .public_key(victim_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(s.clock() - timedelta(days=1))
            .not_valid_after(s.clock() + timedelta(days=30))
            .add_extension(x509.KeyUsage(True, True, False, False, False, False, False,
                                         False, False), critical=True)
            .sign(s.alice.key, None))
    r = validate(s, cert, extra_intermediates=[s.alice.cert, s.alice.chain[0]])
    assert r.reason == Reason.NOT_A_CA


def test_path_length_constraint(scenario):
    """Proves: the Lab CA (pathLen=0) cannot create further sub-CAs."""
    s = scenario
    labca = s.lab.load_ca("labca", PASSPHRASES["labca"])
    sub_key = ec.generate_private_key(ec.SECP384R1())
    csr = x509.CertificateSigningRequestBuilder().subject_name(make_name("Sub CA")) \
        .sign(sub_key, hashes.SHA384())
    sub_cert = labca.issue(csr, profile=PROFILE_CA, role=ROLE_CA, path_length=0)
    sub = CertificateAuthority(key=sub_key, cert=sub_cert)
    leaf = sub.issue(build_csr(generate_signing_key(), "x"), profile=PROFILE_SIGNING,
                     role=ROLE_RESEARCHER)
    # give the verifier a CRL for the sub CA so only the path-length rule can fail
    store = s.lab.trust_store()
    store.crls.append(sub.generate_crl())
    r = CertificateValidator(store).validate(leaf, extra_intermediates=[sub_cert], now=s.clock())
    assert r.reason == Reason.PATH_LEN_EXCEEDED


def test_encryption_cert_cannot_sign(scenario):
    """Proves: KeyUsage is enforced - an encryption certificate is not accepted for signing."""
    r = validate(scenario, scenario.lab.user_cert("alice", "enc"), purpose="signing")
    assert r.reason == Reason.WRONG_KEY_USAGE


def test_signing_cert_cannot_be_tsa(scenario):
    """Proves: a user cannot pose as the Timestamp Authority (EKU timeStamping required)."""
    r = validate(scenario, scenario.alice.cert, purpose="tsa")
    assert r.reason == Reason.WRONG_KEY_USAGE


def test_role_enforced(scenario):
    """Proves: authorisation uses the CA-attested role."""
    r = validate(scenario, scenario.alice.cert, allowed_roles={"supervisor"})
    assert r.reason == Reason.ROLE_NOT_ALLOWED
    assert validate(scenario, scenario.supervisor.cert, allowed_roles={"supervisor"}).ok


def test_ca_cert_cannot_sign_entries(scenario):
    """Proves: a CA certificate is not accepted as an end-entity signing certificate."""
    r = validate(scenario, scenario.lab.ca_cert("labca"))
    assert r.reason == Reason.WRONG_KEY_USAGE


@pytest.mark.parametrize("which", ["labca"])
def test_revoking_intermediate_kills_all_children(scenario, which):
    """Proves: if the Lab CA is compromised, the root revokes it and every
    certificate it issued stops validating."""
    s = scenario
    root = s.lab.load_ca("root", PASSPHRASES["root"])
    root.revoke(s.lab.ca_cert(which).serial_number, "ca_compromise", s.clock())
    s.lab._save_ca("root", root, PASSPHRASES["root"], now=s.clock(), crl_days=180,
                   write_key=False)
    assert validate(s, s.alice.cert).reason == Reason.CERT_REVOKED
