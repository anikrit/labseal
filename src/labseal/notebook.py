"""Signed, hash-chained, time-stamped lab-notebook entries.

Use case: in research labs, the lab notebook is legal evidence - for patent
priority ("we invented it first"), for research-misconduct investigations
and for regulated work (e.g. FDA 21 CFR Part 11 requires electronic records
to have secure, attributable signatures and audit trails). A paper notebook
is witnessed by a supervisor signing each page. LabSeal is the digital
equivalent:

 * the researcher's digital signature   -> who wrote it (authentication,
                                            non-repudiation)
 * a hash of the content in the body    -> any edit is detectable (integrity)
 * prev_hash linking to the previous    -> entries cannot be silently deleted,
   entry (a hash chain)                    inserted or reordered
 * a TSA time stamp                     -> when it was written (cannot back-date)
 * supervisor "countersign" entries     -> a witness, like signing a paper page
 * optional hybrid encryption           -> confidential results only named
                                            colleagues can read (confidentiality)

One entry, as stored (one JSON object per line of a .jsonl file):

    {
      "body": {                      <- everything here is SIGNED
        "v": 1, "notebook_id": "...", "index": 3,
        "prev_hash": "<entry_hash of entry 2>",
        "kind": "entry" | "countersign",
        "title": "...", "claimed_time": "...",
        "author":  {"cn": "alice", "role": "researcher", "cert_sha256": "..."},
        "content": {"type": "text" | "encrypted", "sha256": "...", "size": 123},
        "countersigns": "<entry_hash>" | null
      },
      "content": "the text" | {encrypted envelope},
      "signature": "<Ed25519 signature of body, base64>",
      "signer_chain": ["<author cert PEM>", "<Lab CA cert PEM>"],
      "timestamp": {TSA token over SHA-256(signature)},
      "entry_hash": "<SHA-256 of canonical(body)>"
    }

Why sign the *body* and keep the content outside it? The body carries the
content's hash, so the signature covers the content indirectly, and an
auditor can verify integrity of an encrypted entry without being able to
decrypt it.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path

from cryptography.exceptions import InvalidSignature

from .encoding import (
    b64d,
    b64e,
    canonical_json,
    cert_fingerprint,
    cert_from_pem,
    cert_to_pem,
    from_iso,
    sha256_hex,
    to_iso,
    utcnow,
)
from .errors import Reason, VerificationError
from .identity import Signer
from .pki import PROFILE_SIGNING, ROLE_RESEARCHER, ROLE_SUPERVISOR, get_common_name, get_role
from .tsa import TimestampAuthority, verify_timestamp
from .verifier import CertificateValidator

ENTRY_DOMAIN = b"LabSeal-entry-v1\x00"
KIND_ENTRY = "entry"
KIND_COUNTERSIGN = "countersign"

# Who may do what (authorisation is based on the CA-attested role).
ALLOWED_ROLES = {
    KIND_ENTRY: {ROLE_RESEARCHER, ROLE_SUPERVISOR},
    KIND_COUNTERSIGN: {ROLE_SUPERVISOR},
}

MAX_CLAIMED_TIME_SKEW = timedelta(minutes=10)


def genesis_hash(notebook_id: str) -> str:
    """prev_hash of entry 0. Including the notebook id means entries cannot be
    transplanted from one notebook into another."""
    return sha256_hex(b"LabSeal-genesis\x00" + notebook_id.encode("utf-8"))


def entry_hash(body: dict) -> str:
    return sha256_hex(canonical_json(body))


def content_digest(content) -> tuple[str, str, int]:
    """(type, sha256, size) of an entry's content (text or encrypted envelope)."""
    if isinstance(content, str):
        data = content.encode("utf-8")
        return "text", sha256_hex(data), len(data)
    data = canonical_json(content)
    return "encrypted", sha256_hex(data), len(data)


# --------------------------------------------------------------------- writing

def create_entry(*, notebook_id: str, index: int, prev_hash: str, signer: Signer,
                 tsa: TimestampAuthority, content, title: str = "",
                 kind: str = KIND_ENTRY, countersigns: str | None = None,
                 claimed_time: datetime | None = None) -> dict:
    ctype, csha, csize = content_digest(content)
    body = {
        "v": 1,
        "notebook_id": notebook_id,
        "index": index,
        "prev_hash": prev_hash,
        "kind": kind,
        "title": title,
        "claimed_time": to_iso(claimed_time or utcnow()),
        "author": {"cn": signer.common_name, "role": signer.role,
                   "cert_sha256": signer.fingerprint},
        "content": {"type": ctype, "sha256": csha, "size": csize},
        "countersigns": countersigns,
    }
    signature = signer.key.sign(ENTRY_DOMAIN + canonical_json(body))
    return {
        "body": body,
        "content": content,
        "signature": b64e(signature),
        "signer_chain": [cert_to_pem(signer.cert)] + [cert_to_pem(c) for c in signer.chain],
        # Time-stamp the signature: proves it existed at the TSA's time.
        "timestamp": tsa.stamp(sha256_hex(signature)),
        "entry_hash": entry_hash(body),
    }


class Notebook:
    """An append-only notebook backed by a JSON-lines file."""

    def __init__(self, path: Path | str, notebook_id: str | None = None):
        self.path = Path(path)
        self.notebook_id = notebook_id or self.path.stem
        self.entries: list[dict] = []
        if self.path.exists():
            self.entries = [json.loads(line) for line in
                            self.path.read_text(encoding="utf-8").splitlines() if line.strip()]

    def head_hash(self) -> str:
        if not self.entries:
            return genesis_hash(self.notebook_id)
        return entry_hash(self.entries[-1]["body"])

    def append(self, signer: Signer, tsa: TimestampAuthority, content, *,
               title: str = "", kind: str = KIND_ENTRY,
               countersigns: str | None = None,
               claimed_time: datetime | None = None) -> dict:
        entry = create_entry(notebook_id=self.notebook_id, index=len(self.entries),
                             prev_hash=self.head_hash(), signer=signer, tsa=tsa,
                             content=content, title=title, kind=kind,
                             countersigns=countersigns, claimed_time=claimed_time)
        self.entries.append(entry)
        self.save()
        return entry

    def countersign(self, supervisor: Signer, tsa: TimestampAuthority, index: int,
                    comment: str = "Witnessed and understood.") -> dict:
        target = self.entries[index]
        return self.append(supervisor, tsa, comment, kind=KIND_COUNTERSIGN,
                           title=f"Countersignature of entry {index}",
                           countersigns=entry_hash(target["body"]))

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_name(self.path.name + ".tmp")
        tmp.write_text("".join(json.dumps(e, sort_keys=True) + "\n" for e in self.entries),
                       encoding="utf-8")
        tmp.replace(self.path)


# -------------------------------------------------------------------- verifying

@dataclass
class EntryResult:
    index: int
    author: str = "?"
    role: str | None = None
    kind: str = "?"
    title: str = ""
    trusted_time: datetime | None = None
    failures: list[tuple[Reason, str]] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.failures

    def reasons(self) -> set[Reason]:
        return {r for r, _ in self.failures}


@dataclass
class NotebookReport:
    notebook_id: str
    entries: list[EntryResult]

    @property
    def ok(self) -> bool:
        return all(e.ok for e in self.entries)

    def reasons(self) -> set[Reason]:
        return set().union(*(e.reasons() for e in self.entries)) if self.entries else set()


def verify_entry(entry: dict, *, expected_index: int, expected_prev: str,
                 notebook_id: str, validator: CertificateValidator,
                 now: datetime | None = None,
                 known_hashes: dict[str, dict] | None = None) -> EntryResult:
    """Run every check on one entry; collect ALL failures (not just the first),
    so the report shows exactly what an attacker broke."""
    res = EntryResult(index=expected_index)

    def fail(reason: Reason, detail: str) -> None:
        res.failures.append((reason, detail))

    try:
        body = entry["body"]
        author = body["author"]
        signature = b64d(entry["signature"])
        chain = [cert_from_pem(p) for p in entry["signer_chain"]]
        res.author, res.role = author["cn"], author["role"]
        res.kind, res.title = body["kind"], body.get("title", "")
    except (KeyError, TypeError, ValueError) as exc:
        fail(Reason.MALFORMED, f"entry cannot be parsed: {exc}")
        return res

    # 1. Stored convenience hash must equal the real hash of the body.
    computed = entry_hash(body)
    if entry.get("entry_hash") != computed:
        fail(Reason.ENTRY_HASH_MISMATCH, "stored entry_hash does not match body")

    # 2. Hash chain: right notebook, right position, links to the previous entry.
    if body.get("notebook_id") != notebook_id:
        fail(Reason.HASH_CHAIN_BROKEN, f"entry belongs to notebook {body.get('notebook_id')!r}")
    if body.get("index") != expected_index:
        fail(Reason.HASH_CHAIN_BROKEN,
             f"index {body.get('index')} found at position {expected_index} (reordered/deleted?)")
    if body.get("prev_hash") != expected_prev:
        fail(Reason.HASH_CHAIN_BROKEN,
             "prev_hash does not match the previous entry (entry inserted, deleted or edited)")

    # 3. Content integrity: the stored content must match the signed hash.
    ctype, csha, _ = content_digest(entry.get("content", ""))
    if body["content"].get("sha256") != csha or body["content"].get("type") != ctype:
        fail(Reason.CONTENT_MODIFIED, "content does not match the signed SHA-256 digest")

    # 4. Identity: the claimed author must be the certificate that signed.
    leaf = chain[0]
    if author.get("cert_sha256") != cert_fingerprint(leaf) or \
            author.get("cn") != get_common_name(leaf) or author.get("role") != get_role(leaf):
        fail(Reason.AUTHOR_MISMATCH,
             f"entry claims author {author.get('cn')!r} but was signed with the "
             f"certificate of {get_common_name(leaf)!r}")
    if ctype == "encrypted":
        sender = entry["content"].get("header", {}).get("sender")
        if sender != author.get("cert_sha256"):
            fail(Reason.AUTHOR_MISMATCH,
                 "encrypted content was created by a different sender (copied envelope?)")

    # 5. Signature over the body, with the leaf certificate's public key.
    try:
        leaf.public_key().verify(signature, ENTRY_DOMAIN + canonical_json(body))
    except (InvalidSignature, TypeError, ValueError, AttributeError):
        fail(Reason.BAD_SIGNATURE, "digital signature does not verify")

    # 6. Trusted time from the TSA (over the signature bytes).
    at = None
    try:
        at = verify_timestamp(entry.get("timestamp"), sha256_hex(signature), validator, now=now)
        res.trusted_time = at
        claimed = from_iso(body["claimed_time"])
        if abs(claimed - at) > MAX_CLAIMED_TIME_SKEW:
            res.warnings.append(
                f"author's clock says {claimed.isoformat()} but TSA says {at.isoformat()}")
    except VerificationError as exc:
        fail(exc.reason, exc.detail)

    # 7. Certificate chain, expiry, revocation, purpose and role - judged at
    #    the trusted signing time (or now, if there is no valid time stamp).
    kind = body.get("kind")
    allowed = ALLOWED_ROLES.get(kind)
    if allowed is None:
        fail(Reason.MALFORMED, f"unknown entry kind {kind!r}")
        allowed = set()
    result = validator.validate(leaf, extra_intermediates=chain[1:], at=at, now=now,
                                purpose=PROFILE_SIGNING, allowed_roles=allowed)
    if not result.ok:
        fail(result.reason, result.detail)

    # 8. Countersignatures must point at an earlier entry by someone else.
    if kind == KIND_COUNTERSIGN:
        target = (known_hashes or {}).get(body.get("countersigns") or "")
        if target is None:
            fail(Reason.MALFORMED, "countersignature does not reference an earlier entry")
        elif target["author"]["cert_sha256"] == author.get("cert_sha256"):
            fail(Reason.ROLE_NOT_ALLOWED, "an author cannot countersign their own entry")
    return res


def verify_notebook(entries: list[dict], notebook_id: str,
                    validator: CertificateValidator, *,
                    now: datetime | None = None) -> NotebookReport:
    results = []
    prev = genesis_hash(notebook_id)
    known: dict[str, dict] = {}
    for position, entry in enumerate(entries):
        results.append(verify_entry(entry, expected_index=position, expected_prev=prev,
                                    notebook_id=notebook_id, validator=validator,
                                    now=now, known_hashes=known))
        body = entry.get("body") if isinstance(entry, dict) else None
        if isinstance(body, dict):
            # The NEXT entry must link to the hash of this body as it is NOW,
            # so editing entry k also breaks the link stored in entry k+1.
            prev = entry_hash(body)
            known[prev] = body
    return NotebookReport(notebook_id, results)
