"""Experiment 1 - the signed content is modified.

Story: Alice records a disappointing yield (42 %). Later, someone with write
access to the shared drive (Mallory, or a dishonest co-author) edits the
notebook file to say 92 %.

Defence: the signed body contains SHA-256(content). Changing the content
changes its hash, so it no longer matches the signed value (CONTENT_MODIFIED).
If the attacker ALSO rewrites the hash inside the body, the Ed25519 signature
over the body breaks (BAD_SIGNATURE) and the next entry's prev_hash no longer
links (HASH_CHAIN_BROKEN). Without Alice's private key there is no way to
produce a consistent, validly signed replacement.
"""

from labseal.encoding import sha256_hex
from labseal.errors import Reason
from labseal.scenario import banner, build_scenario, check, show


def run():
    banner("EXPERIMENT 1: modifying signed content")
    s = build_scenario()
    s.write(s.alice, "Protein X purification: yield 42 %. Contamination suspected.", "Run 17")
    s.write(s.bob, "Repeated run 17 conditions; yield 40 %.", "Run 18")
    show(s.verify(), "original notebook")
    outcomes = []

    # (a) naive edit of the text only
    t = s.tampered_copy()
    t[0]["content"] = "Protein X purification: yield 92 %. Excellent purity."
    r = s.verify(t)
    show(r, "content edited")
    outcomes.append(check("edit content only", r, Reason.CONTENT_MODIFIED))

    # (b) smarter: edit text AND recompute the content hash inside the body
    t = s.tampered_copy()
    new = "Protein X purification: yield 92 %. Excellent purity."
    t[0]["content"] = new
    t[0]["body"]["content"]["sha256"] = sha256_hex(new.encode())
    t[0]["body"]["content"]["size"] = len(new.encode())
    r = s.verify(t)
    show(r, "content + hash edited")
    outcomes.append(check("edit content and its hash -> signature breaks", r, Reason.BAD_SIGNATURE))
    outcomes.append(check("edit content and its hash -> next entry's link breaks", r,
                          Reason.HASH_CHAIN_BROKEN))
    return outcomes


if __name__ == "__main__":
    run()
