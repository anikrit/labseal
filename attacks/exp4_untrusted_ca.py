"""Experiment 4 - a certificate from an untrusted authority.

Story: Mallory cannot get a certificate from our Lab CA, so he creates his
OWN CA hierarchy and gives it the same names ("LabSeal Root CA",
"LabSeal Lab CA"). With it he issues himself a certificate that says
CN=alice, OU=supervisor and signs an entry with it. To a human the
certificate looks perfect.

Defence: trust is decided by the root's *key*, not its *name*. Path building
requires each issuer's signature to verify; Mallory's chain ends at a
self-signed root whose fingerprint is not in our trust store
(UNTRUSTED_ROOT). If he only ships his intermediate, its signature does not
verify under our real root (CERT_SIGNATURE_INVALID).

The same check defeats a man-in-the-middle on key distribution: if Mallory
hands Alice a fake "bob" encryption certificate, Alice's client refuses to
encrypt to it, so Mallory cannot read the data.
"""

import datetime

from cryptography import x509

from labseal.errors import Reason, VerificationError
from labseal.hybrid import encrypt
from labseal.identity import Signer, build_csr, generate_encryption_key, generate_signing_key
from labseal.notebook import create_entry
from labseal.pki import (
    PROFILE_ENCRYPTION,
    PROFILE_SIGNING,
    ROLE_RESEARCHER,
    ROLE_SUPERVISOR,
    CertificateAuthority,
    make_name,
)
from labseal.scenario import banner, build_scenario, check, show


def run():
    banner("EXPERIMENT 4: certificate from an untrusted CA")
    s = build_scenario()
    s.write(s.alice, "Assay plate 4 read at 450 nm.", "Assay")
    outcomes = []

    # Mallory's look-alike CA hierarchy
    rogue_root = CertificateAuthority.create_root("LabSeal Root CA")
    rogue_labca = rogue_root.create_subordinate("LabSeal Lab CA")
    m_key = generate_signing_key()
    fake_alice = rogue_labca.issue(build_csr(m_key, "alice"), profile=PROFILE_SIGNING,
                                   role=ROLE_SUPERVISOR)
    print(f"  Mallory's forged cert subject: {fake_alice.subject.rfc4514_string()}")
    print(f"  ... issued by: {fake_alice.issuer.rfc4514_string()} (same name as ours!)")

    def forged_entry(chain):
        signer = Signer(key=m_key, cert=fake_alice, chain=chain)
        return create_entry(notebook_id=s.notebook.notebook_id, index=1,
                            prev_hash=s.notebook.head_hash(), signer=signer, tsa=s.tsa,
                            content="Approved for publication. - alice", title="Approval",
                            claimed_time=s.clock())

    # (a) ships the full rogue chain (intermediate + rogue root)
    r = s.verify(s.tampered_copy() + [forged_entry([rogue_labca.cert, rogue_root.cert])])
    show(r, "full rogue chain")
    outcomes.append(check("cert chains to Mallory's own root", r, Reason.UNTRUSTED_ROOT))

    # (b) ships only the rogue intermediate
    r = s.verify(s.tampered_copy() + [forged_entry([rogue_labca.cert])])
    show(r, "rogue intermediate only")
    outcomes.append(check("rogue intermediate posing as our Lab CA", r,
                          Reason.CERT_SIGNATURE_INVALID))

    # (c) a plain self-signed certificate
    now = datetime.datetime.now(datetime.timezone.utc)
    name = make_name("alice", ROLE_RESEARCHER)
    self_signed = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
                   .public_key(m_key.public_key()).serial_number(x509.random_serial_number())
                   .not_valid_before(now - datetime.timedelta(days=1))
                   .not_valid_after(now + datetime.timedelta(days=30))
                   .add_extension(x509.KeyUsage(True, True, False, False, False, False,
                                                False, False, False), critical=True)
                   .sign(m_key, None))
    res = s.lab.validator().validate(self_signed, now=s.clock())
    outcomes.append(check("self-signed certificate", {res.reason}, Reason.UNTRUSTED_ROOT))

    # (d) MITM: Mallory substitutes his own encryption cert for Bob's
    m_enc = generate_encryption_key()
    fake_bob = rogue_labca.issue(build_csr(m_enc, "bob"), profile=PROFILE_ENCRYPTION,
                                 role=ROLE_RESEARCHER)
    try:
        encrypt(b"unpublished sequence data", recipients=[fake_bob],
                sender_fingerprint=s.alice.fingerprint, validator=s.lab.validator(),
                now=s.clock())
        outcomes.append(check("MITM key substitution (fake 'bob' cert)", set(),
                              Reason.CERT_SIGNATURE_INVALID))
    except VerificationError as exc:
        outcomes.append(check("MITM key substitution (fake 'bob' cert)", exc,
                              Reason.CERT_SIGNATURE_INVALID))
    return outcomes


if __name__ == "__main__":
    run()
