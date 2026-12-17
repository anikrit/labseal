"""Experiment 2 - the signature is modified.

Story: an attacker corrupts or replaces the signature on Alice's entry, for
example to make a genuine entry look forged ("Alice never wrote that"), or to
attach someone else's valid signature.

Defence: Ed25519 verification of the exact body bytes fails for any changed
signature (BAD_SIGNATURE). Because the TSA time stamp is over SHA-256 of the
signature, the time stamp no longer matches either (TIMESTAMP_INVALID).
"""

import base64

from labseal.encoding import b64e, canonical_json
from labseal.errors import Reason
from labseal.notebook import ENTRY_DOMAIN
from labseal.scenario import banner, build_scenario, check, show


def run():
    banner("EXPERIMENT 2: modifying the signature")
    s = build_scenario()
    s.write(s.alice, "Gel electrophoresis: band at 55 kDa as predicted.", "Run 3")
    show(s.verify(), "original notebook")
    outcomes = []

    # (a) flip a single bit in the signature
    t = s.tampered_copy()
    sig = bytearray(base64.b64decode(t[0]["signature"]))
    sig[10] ^= 0x01
    t[0]["signature"] = b64e(bytes(sig))
    r = s.verify(t)
    show(r, "one bit flipped")
    outcomes.append(check("flip one bit of the signature", r, Reason.BAD_SIGNATURE))
    outcomes.append(check("time stamp no longer matches the signature", r,
                          Reason.TIMESTAMP_INVALID))

    # (b) replace with a VALID signature by Bob over the same body
    t = s.tampered_copy()
    t[0]["signature"] = b64e(s.bob.key.sign(ENTRY_DOMAIN + canonical_json(t[0]["body"])))
    r = s.verify(t)
    show(r, "Bob's signature swapped in")
    outcomes.append(check("swap in another user's valid signature", r, Reason.BAD_SIGNATURE))

    # (c) strip the signature completely
    t = s.tampered_copy()
    t[0]["signature"] = ""
    r = s.verify(t)
    show(r, "signature removed")
    outcomes.append(check("remove the signature", r, Reason.BAD_SIGNATURE))
    return outcomes


if __name__ == "__main__":
    run()
