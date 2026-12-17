"""A ready-made multi-user world for demos, attack scripts and tests.

Cast
----
  Root CA / Lab CA  the trust anchor and the issuing CA (legitimate)
  TSA               the lab's Timestamp Authority (legitimate)
  alice, bob        researchers (legitimate users)
  supervisor        the lab supervisor - the only role allowed to countersign
  mallory           a malicious outsider: has NO certificate from our CA,
                    but can generate keys, run his own CA, edit files on the
                    shared drive and intercept messages.

Time is simulated with `Clock` so scenarios like "sign, then revoke an hour
later, then verify next week" are reproducible and fast.
"""

from __future__ import annotations

import copy
import tempfile
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path

from .encoding import utcnow
from .identity import Recipient, Signer
from .keystore import FAST_INSECURE_PARAMS
from .lab import Lab
from .notebook import Notebook, NotebookReport, verify_notebook

PASSPHRASES = {
    "root": "root-offline-passphrase",
    "labca": "lab-ca-passphrase-2026",
    "tsa": "tsa-hsm-passphrase-2026",
    "alice": "alice-correct-horse",
    "bob": "bob-battery-staple-9",
    "supervisor": "supervisor-pass-2026",
}


class Clock:
    """A controllable clock: call it to read the time, `advance` to move on."""

    def __init__(self, start: datetime | None = None):
        self.now = start or utcnow()

    def __call__(self) -> datetime:
        return self.now

    def advance(self, **kwargs) -> datetime:
        self.now += timedelta(**kwargs)
        return self.now


@dataclass
class Scenario:
    lab: Lab
    clock: Clock
    notebook: Notebook
    signers: dict[str, Signer] = field(default_factory=dict)

    # convenience accessors
    @property
    def alice(self) -> Signer:
        return self.signers["alice"]

    @property
    def bob(self) -> Signer:
        return self.signers["bob"]

    @property
    def supervisor(self) -> Signer:
        return self.signers["supervisor"]

    @property
    def tsa(self):
        return self.lab.tsa(PASSPHRASES["tsa"], clock=self.clock)

    def recipient(self, name: str) -> Recipient:
        return self.lab.recipient(name, PASSPHRASES[name])

    def write(self, signer: Signer, content, title: str = "", **kw) -> dict:
        """Append an entry as `signer`, using the simulated clock."""
        return self.notebook.append(signer, self.tsa, content, title=title,
                                    claimed_time=self.clock(), **kw)

    def verify(self, entries: list[dict] | None = None) -> NotebookReport:
        """Verify (a possibly tampered copy of) the notebook as a fresh
        verifier would: trust anchor + current CRLs from disk."""
        entries = self.notebook.entries if entries is None else entries
        return verify_notebook(entries, self.notebook.notebook_id,
                               self.lab.validator(), now=self.clock())

    def tampered_copy(self) -> list[dict]:
        """A deep copy of the entries for an attacker to modify."""
        return copy.deepcopy(self.notebook.entries)


def build_scenario(path: Path | str | None = None, *, start: datetime | None = None,
                   user_valid_days: int = 365) -> Scenario:
    path = Path(path) if path else Path(tempfile.mkdtemp(prefix="labseal-")) / "lab"
    clock = Clock(start)
    lab = Lab.init(path, root_passphrase=PASSPHRASES["root"],
                   labca_passphrase=PASSPHRASES["labca"],
                   tsa_passphrase=PASSPHRASES["tsa"],
                   params=FAST_INSECURE_PARAMS, now=clock())
    for name, role in (("alice", "researcher"), ("bob", "researcher"),
                       ("supervisor", "supervisor")):
        lab.add_user(name, role, PASSPHRASES[name], PASSPHRASES["labca"],
                     valid_days=user_valid_days, now=clock())
    signers = {n: lab.signer(n, PASSPHRASES[n]) for n in ("alice", "bob", "supervisor")}
    return Scenario(lab=lab, clock=clock, notebook=lab.notebook("protein-study"),
                    signers=signers)


def banner(title: str) -> None:
    print("\n" + "=" * 72 + f"\n{title}\n" + "=" * 72)


def show(report: NotebookReport, label: str) -> None:
    """Pretty-print a verification report."""
    status = "ACCEPTED" if report.ok else "REJECTED"
    print(f"  -> verifier: {status}  ({label})")
    for e in report.entries:
        for reason, detail in e.failures:
            print(f"       entry #{e.index}: {reason.value} - {detail}")


@dataclass
class Outcome:
    """Result of one attack attempt: was it stopped by the expected defence?"""

    attack: str
    expected: object          # the Reason we expect the verifier to report
    observed: set             # the Reasons it actually reported

    @property
    def blocked(self) -> bool:
        return self.expected in self.observed


def check(attack: str, observed, expected) -> Outcome:
    """Record and print an attack outcome. `observed` may be a report, an
    exception carrying `.reason`, or a set of reasons."""
    if isinstance(observed, NotebookReport):
        observed = observed.reasons()
    elif hasattr(observed, "reason"):
        observed = {observed.reason}
    outcome = Outcome(attack, expected, set(observed))
    if expected.value == "ok":   # a positive control: legitimate use must succeed
        mark = "\u2714 ACCEPTED (control)" if outcome.blocked else "\u2718 WRONGLY REJECTED"
    else:
        mark = "\u2714 BLOCKED" if outcome.blocked else "\u2718 NOT BLOCKED"
    names = ", ".join(sorted(r.value for r in outcome.observed)) or "none"
    print(f"  {mark}: {attack}\n           expected {expected.value}; verifier reported: {names}")
    return outcome
