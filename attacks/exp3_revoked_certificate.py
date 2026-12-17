"""Experiment 3 - a certificate is revoked.

Story A (compromise): Bob's laptop is stolen. Bob reports it; the Lab CA
revokes his certificates with reason keyCompromise and publishes a new CRL.
The thief (Mallory) now has Bob's private key and writes an entry as Bob.

Defence: the verifier fetches the CRL (signed by the Lab CA and fresh), finds
Bob's serial number and rejects the entry (CERT_REVOKED). Because we cannot
know when the key was stolen, keyCompromise invalidates ALL of Bob's
signatures - the conservative choice. Bob is then re-enrolled with new keys.

Story B (administrative, for contrast): Alice rotates her keys routinely.
Her old certificate is revoked as "superseded". Entries the TSA proves she
signed BEFORE the rotation stay valid; anything signed with the old key
AFTER the rotation is rejected.

Also shown: a revoked user can no longer log in (challenge-response), and the
sender refuses to encrypt data to a revoked encryption certificate.
"""

from labseal.auth import new_challenge, respond, verify_response
from labseal.errors import Reason, VerificationError
from labseal.scenario import PASSPHRASES, banner, build_scenario, check, show


def run():
    banner("EXPERIMENT 3: revoked certificates")
    s = build_scenario()
    outcomes = []
    s.write(s.bob, "Cell line HEK-293 passage 12 seeded.", "Culture log")
    s.write(s.alice, "Western blot of samples 1-6.", "Blot")
    show(s.verify(), "before any revocation")

    # --- A: key compromise ------------------------------------------------
    s.clock.advance(hours=1)
    print("\n  Bob reports his laptop stolen -> Lab CA revokes him (keyCompromise)")
    s.lab.revoke_user("bob", PASSPHRASES["labca"], reason="key_compromise", now=s.clock())
    s.clock.advance(hours=1)
    stolen_bob = s.bob  # Mallory holds Bob's stolen key + cert
    s.write(stolen_bob, "Results look fake; retract Alice's paper.", "Mallory as Bob")
    r = s.verify()
    show(r, "after revocation")
    outcomes.append(check("thief signs with Bob's revoked key", r, Reason.CERT_REVOKED))
    bad = {e.index for e in r.entries if not e.ok}
    print(f"  Entries now rejected: {sorted(bad)} (all of Bob's, old and new)")

    try:
        ch = new_challenge("lab-portal", now=s.clock())
        verify_response(respond(ch, stolen_bob), ch, s.lab.validator(), now=s.clock())
        outcomes.append(check("log in with revoked cert", set(), Reason.CERT_REVOKED))
    except VerificationError as exc:
        outcomes.append(check("log in with revoked cert", exc, Reason.CERT_REVOKED))
    try:
        s.lab.encrypt_for(b"draft paper", s.alice, ["bob"], now=s.clock())
        outcomes.append(check("encrypt to revoked cert", set(), Reason.CERT_REVOKED))
    except VerificationError as exc:
        outcomes.append(check("encrypt to revoked cert", exc, Reason.CERT_REVOKED))

    # --- B: routine rotation (superseded) ---------------------------------
    s2 = build_scenario()
    s2.write(s2.alice, "Entry signed with Alice's first key.", "Before rotation")
    old_alice = s2.alice
    s2.clock.advance(days=1)
    print("\n  Alice rotates her keys (old certificate -> superseded)")
    s2.lab.rotate_user("alice", PASSPHRASES["alice"], PASSPHRASES["labca"], now=s2.clock())
    s2.clock.advance(hours=1)
    s2.write(s2.lab.signer("alice", PASSPHRASES["alice"]), "Signed with new key.", "After")
    r = s2.verify()
    show(r, "after rotation")
    outcomes.append(check("old entries survive rotation (should be valid)",
                          r.reasons() or {Reason.OK}, Reason.OK))
    s2.write(old_alice, "Signed with the OLD key after rotation.", "Stale key")
    r = s2.verify()
    show(r, "old key used after rotation")
    outcomes.append(check("old key used after rotation", r, Reason.CERT_REVOKED))
    return outcomes


if __name__ == "__main__":
    run()
