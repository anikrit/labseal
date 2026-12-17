"""Extra attack 7 - expired certificates, back-dating and a fake time stamp.

 (a) Alice's certificate (30-day lifetime) has expired; she signs anyway.
     The TSA time is after notAfter -> CERT_EXPIRED. Her entry from day 1,
     time-stamped while the certificate was valid, is STILL accepted (that is
     the point of trusted time stamps).
 (b) Fail-closed revocation: if the Lab CA's CRL has passed its next_update
     (e.g. an attacker blocks CRL updates so a revocation is never seen) the
     verifier refuses to decide -> CRL_STALE.
 (c) Back-dating: Alice writes claimed_time two years in the past to claim
     priority. Her claimed time is not trusted; the TSA time is used and the
     mismatch is reported as a warning.
 (d) Mallory forges a time stamp with his own "TSA" key to back-date an
     entry -> TIMESTAMP_INVALID (the TSA certificate does not chain to our
     root / lacks the timeStamping EKU).
"""

from datetime import timedelta

from labseal.errors import Reason
from labseal.identity import build_csr, generate_signing_key
from labseal.pki import PROFILE_TSA, ROLE_TSA, CertificateAuthority
from labseal.scenario import PASSPHRASES, banner, build_scenario, check, show
from labseal.tsa import TimestampAuthority


def run():
    banner("EXTRA ATTACK 7: expiry, stale CRLs, back-dating, fake time stamps")
    s = build_scenario(user_valid_days=30)
    outcomes = []
    s.write(s.alice, "Day 1 observation.", "Day 1")

    s.clock.advance(days=31)
    r = s.verify()
    show(r, "31 days later, CRL not refreshed")
    outcomes.append(check("verify with an out-of-date CRL", r, Reason.CRL_STALE))

    s.lab.publish_crl("labca", PASSPHRASES["labca"], now=s.clock())
    s.write(s.alice, "Signed after my certificate expired.", "Day 31")
    r = s.verify()
    show(r, "after expiry (fresh CRL)")
    outcomes.append(check("sign with an expired certificate", r, Reason.CERT_EXPIRED))
    outcomes.append(check("day-1 entry still valid after expiry (control)",
                          r.entries[0].reasons() or {Reason.OK}, Reason.OK))

    s2 = build_scenario()
    s2.notebook.append(s2.alice, s2.tsa, "I discovered compound B first!",
                       title="Priority claim", claimed_time=s2.clock() - timedelta(days=730))
    r = s2.verify()
    print(f"  back-dated entry: ok={r.ok}; trusted time {r.entries[0].trusted_time}; "
          f"warnings: {r.entries[0].warnings}")
    outcomes.append(check("back-dated claimed_time is flagged, TSA time used",
                          {Reason.OK} if r.entries[0].warnings else set(), Reason.OK))

    rogue = CertificateAuthority.create_root("LabSeal Root CA")
    rkey = generate_signing_key()
    rcert = rogue.issue(build_csr(rkey, "LabSeal TSA"), profile=PROFILE_TSA, role=ROLE_TSA)
    fake_tsa = TimestampAuthority(rkey, rcert, chain=[rogue.cert],
                                  clock=lambda: s2.clock() - timedelta(days=730))
    s2.notebook.append(s2.bob, fake_tsa, "Bob: I discovered it two years ago.",
                       title="Fake priority", claimed_time=s2.clock() - timedelta(days=730))
    r = s2.verify()
    show(r, "entry with Mallory-made time stamp")
    outcomes.append(check("forged time stamp from a rogue TSA", r, Reason.TIMESTAMP_INVALID))
    return outcomes


if __name__ == "__main__":
    run()
