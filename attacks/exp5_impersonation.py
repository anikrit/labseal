"""Experiment 5 - an unauthorised user attempts to impersonate another identity.

Four impersonation routes and the defence that stops each:

 (a) Mallory (no certificate) copies Alice's PUBLIC certificate into an entry
     he signs with his own key. -> The signature does not verify under the
     public key in Alice's certificate (BAD_SIGNATURE). A certificate is
     public; only the private key proves identity.
 (b) Bob, a legitimate insider, writes "author: alice" in the entry but must
     sign with his own key and certificate. -> The verifier compares the
     claimed author with the certificate that actually signed
     (AUTHOR_MISMATCH).
 (c) Bob (role researcher) tries to act as the supervisor and countersign
     Alice's entry. -> The CA-attested role in his certificate is not
     allowed to countersign (ROLE_NOT_ALLOWED).
 (d) Mallory tries to log in as Alice using her certificate, then by
     replaying a response Alice sent earlier. -> He cannot sign the fresh
     challenge (BAD_SIGNATURE) and the old response answers a different
     nonce (CHALLENGE_MISMATCH).
"""

from labseal.auth import new_challenge, respond, verify_response
from labseal.encoding import b64e, canonical_json, sha256_hex
from labseal.errors import Reason, VerificationError
from labseal.identity import Signer, generate_signing_key
from labseal.notebook import ENTRY_DOMAIN, create_entry, entry_hash
from labseal.scenario import banner, build_scenario, check, show


def run():
    banner("EXPERIMENT 5: impersonation")
    s = build_scenario()
    s.write(s.alice, "Sequenced clone 7: matches reference.", "Sequencing")
    outcomes = []

    # (a) outsider: Alice's real certificate, Mallory's key
    mallory_key = generate_signing_key()
    fake = Signer(key=mallory_key, cert=s.alice.cert, chain=s.alice.chain)
    e = create_entry(notebook_id=s.notebook.notebook_id, index=1,
                     prev_hash=s.notebook.head_hash(), signer=fake, tsa=s.tsa,
                     content="I, Alice, withdraw my sequencing result.", title="Withdrawal",
                     claimed_time=s.clock())
    r = s.verify(s.tampered_copy() + [e])
    show(r, "Mallory signs using Alice's certificate")
    outcomes.append(check("outsider reuses Alice's certificate", r, Reason.BAD_SIGNATURE))

    # (b) insider: Bob claims to be Alice
    e = create_entry(notebook_id=s.notebook.notebook_id, index=1,
                     prev_hash=s.notebook.head_hash(), signer=s.bob, tsa=s.tsa,
                     content="Alice: my clone 7 data was wrong.", title="Correction",
                     claimed_time=s.clock())
    e["body"]["author"] = dict(s.notebook.entries[0]["body"]["author"])  # alice's identity
    sig = s.bob.key.sign(ENTRY_DOMAIN + canonical_json(e["body"]))       # consistent sig
    e["signature"], e["entry_hash"] = b64e(sig), entry_hash(e["body"])
    e["timestamp"] = s.tsa.stamp(sha256_hex(sig))
    r = s.verify(s.tampered_copy() + [e])
    show(r, "Bob writes 'author: alice'")
    outcomes.append(check("insider claims another author", r, Reason.AUTHOR_MISMATCH))

    # (c) researcher pretends to be supervisor
    s.notebook.countersign(s.bob, s.tsa, 0)
    r = s.verify()
    show(r, "Bob countersigns")
    outcomes.append(check("researcher countersigns (privilege escalation)", r,
                          Reason.ROLE_NOT_ALLOWED))

    # (d) authentication
    validator = s.lab.validator()
    challenge = new_challenge("lab-portal", now=s.clock())
    forged = respond(challenge, fake)  # Mallory's key + Alice's cert
    try:
        verify_response(forged, challenge, validator, now=s.clock())
        outcomes.append(check("login as Alice without her key", set(), Reason.BAD_SIGNATURE))
    except VerificationError as exc:
        outcomes.append(check("login as Alice without her key", exc, Reason.BAD_SIGNATURE))
    old = respond(new_challenge("lab-portal", now=s.clock()), s.alice)  # sniffed earlier
    fresh = new_challenge("lab-portal", now=s.clock())
    try:
        verify_response(old, fresh, validator, now=s.clock())
        outcomes.append(check("replay Alice's old login", set(), Reason.CHALLENGE_MISMATCH))
    except VerificationError as exc:
        outcomes.append(check("replay Alice's old login", exc, Reason.CHALLENGE_MISMATCH))
    return outcomes


if __name__ == "__main__":
    run()
