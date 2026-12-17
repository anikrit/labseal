"""Extra attack 6 - rewriting history: deleting, reordering, transplanting entries.

Every entry is individually signed, so an attacker cannot forge one - but
could they quietly DELETE an inconvenient entry, or REORDER entries to change
which result came first? Each body contains `index` and `prev_hash` (the hash
of the previous body) and both are covered by the signature, so the entries
form a hash chain. Removing, moving or inserting any entry breaks a link
(HASH_CHAIN_BROKEN). The genesis hash includes the notebook id, so entries
cannot be transplanted from another notebook either.

Known limitation (honest!): deleting entries from the END (truncation)
leaves a shorter but valid chain. Mitigations: the supervisor periodically
countersigns the head, or the head hash is published elsewhere (email,
a second server, a public ledger). See docs/threat-model.md.
"""

from labseal.errors import Reason
from labseal.scenario import banner, build_scenario, check, show


def run():
    banner("EXTRA ATTACK 6: deleting / reordering / transplanting entries")
    s = build_scenario()
    s.write(s.alice, "Hypothesis: compound A inhibits enzyme E.", "Hypothesis")
    s.write(s.alice, "Result: compound A has NO effect on E.", "Negative result")
    s.write(s.alice, "Result: compound B inhibits E strongly.", "Positive result")
    show(s.verify(), "original")
    outcomes = []

    t = s.tampered_copy()
    del t[1]  # hide the negative result
    r = s.verify(t)
    show(r, "middle entry deleted")
    outcomes.append(check("delete an inconvenient entry", r, Reason.HASH_CHAIN_BROKEN))

    t = s.tampered_copy()
    t[1], t[2] = t[2], t[1]
    r = s.verify(t)
    show(r, "entries swapped")
    outcomes.append(check("reorder entries", r, Reason.HASH_CHAIN_BROKEN))

    other = s.lab.notebook("other-study")
    other.append(s.bob, s.tsa, "Bob's unrelated entry.", title="Other", claimed_time=s.clock())
    t = s.tampered_copy() + other.entries
    r = s.verify(t)
    show(r, "entry from another notebook appended")
    outcomes.append(check("transplant entry from another notebook", r,
                          Reason.HASH_CHAIN_BROKEN))
    return outcomes


if __name__ == "__main__":
    run()
