# Notebook format and verification algorithm

A notebook is a UTF-8 **JSON-lines** file, `notebooks/<id>.jsonl`, with one entry per line.

## Entry

```json
{
  "body": {
    "v": 1,
    "notebook_id": "protein-study",
    "index": 0,
    "prev_hash": "<hex SHA-256>",
    "kind": "entry",
    "title": "Run 17",
    "claimed_time": "2026-12-17T16:11:31+00:00",
    "author": {"cn": "alice", "role": "researcher", "cert_sha256": "<hex>"},
    "content": {"type": "text", "sha256": "<hex>", "size": 24},
    "countersigns": null
  },
  "content": "Purification yield 42 %.",
  "signature": "<base64 Ed25519 signature>",
  "signer_chain": ["-----BEGIN CERTIFICATE----- (alice)", "-----BEGIN CERTIFICATE----- (Lab CA)"],
  "timestamp": {"body": {"digest": "<SHA-256 of signature>", "gen_time": "...", "...": "..."},
                "signature": "<TSA signature>", "tsa_chain": ["...", "..."]},
  "entry_hash": "<SHA-256 of canonical(body)>"
}
```

* **What is signed:** `b"LabSeal-entry-v1\x00" + canonical_json(body)`.
* **Content binding:** `body.content.sha256` is SHA-256 of the UTF-8 text, or
  of `canonical_json(envelope)` for encrypted entries. Changing the content
  changes this hash, and changing the hash breaks the signature.
* **Hash chain:** `prev_hash` of entry *i* = SHA-256(canonical(body of entry
  *i-1*)). For entry 0 it is `SHA-256("LabSeal-genesis\0" + notebook_id)`.
* **Time stamp:** the TSA signs SHA-256(signature bytes), so it proves the
  signature existed at `gen_time`.
* **Countersignature:** `kind = "countersign"` and `countersigns` = the
  `entry_hash` of the witnessed entry.
* **Encrypted content:** `content` is a hybrid envelope (see
  [crypto-design.md](crypto-design.md)) whose `header.sender` equals
  `author.cert_sha256`.

## Verification algorithm (`notebook.verify_entry`)

For each entry at position *p*, with *prev* the hash of the previous body as it is now:

| # | Check | Failure reason |
|---|---|---|
| 0 | Entry parses (body, signature, certificates) | `MALFORMED` |
| 1 | `entry_hash` == SHA-256(canonical(body)) | `ENTRY_HASH_MISMATCH` |
| 2 | `notebook_id` matches, `index` == *p*, `prev_hash` == *prev* | `HASH_CHAIN_BROKEN` |
| 3 | SHA-256(content) == `body.content.sha256` | `CONTENT_MODIFIED` |
| 4 | `author.cert_sha256/cn/role` == the signing certificate; envelope sender == author | `AUTHOR_MISMATCH` |
| 5 | Ed25519 signature verifies with the certificate's public key | `BAD_SIGNATURE` |
| 6 | TSA token: digest matches, TSA cert valid with EKU timeStamping and role `tsa`, TSA signature verifies | `TIMESTAMP_MISSING` / `TIMESTAMP_INVALID` / `CRL_*` |
| 7 | Signer certificate valid **at the TSA time**: path to trusted root, validity period, CA constraints, CRL, KeyUsage, role allowed for `kind` | `UNTRUSTED_ROOT`, `CERT_SIGNATURE_INVALID`, `CERT_EXPIRED`, `CERT_REVOKED`, `CRL_*`, `NOT_A_CA`, `PATH_LEN_EXCEEDED`, `WRONG_KEY_USAGE`, `ROLE_NOT_ALLOWED` |
| 8 | Countersign: target is an earlier entry and its author is not the countersigner | `MALFORMED` / `ROLE_NOT_ALLOWED` |

The verifier gathers **all** failures for each entry instead of stopping at
the first, so the report shows exactly what an attacker changed. A
difference of more than 10 minutes between `claimed_time` and the TSA time is
a **warning**, because the author's clock is not trusted.
