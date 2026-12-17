# Threat model and attack scenarios

## Assets
* **Integrity and authorship** of notebook entries: the evidence for patents,
  publications and misconduct investigations.
* **Confidentiality** of unpublished results in encrypted entries.
* **Private keys**: CA, TSA and user keys.
* **Correct time** of each entry, which matters in priority disputes.

## Adversaries
| Adversary | Capabilities |
|---|---|
| **Mallory (outsider)** | Generates keys, runs his own CA, reads and edits files on the shared drive, intercepts traffic, steals keystore files. Has no certificate from our CA. |
| **Dishonest insider** (e.g. Bob) | Holds a legitimate researcher certificate. Tries to claim others' work, escalate privileges, or rewrite history. |
| **Thief of a user's key** | Holds a real private key until it is revoked. |

## Security properties

| Property (brief) | Mechanism |
|---|---|
| Authentication | X.509 certificates chaining to the Lab root; challenge-response proof of key possession |
| Integrity | SHA-256 content hash inside the signed body; hash chain; AES-GCM tag |
| Confidentiality | Hybrid AES-256-GCM + RSA-OAEP envelopes; recipient certificates validated first |
| Accountability / non-repudiation | Ed25519 signatures with nonRepudiation KeyUsage; private key held only by the user (CSR model); TSA time; supervisor countersignatures |
| Key lifecycle | Encrypted keystores, expiry, rotation, CRL revocation, fail-closed checks |

## Attack -> defence -> evidence

| # | Attack | Defence | Expected reason | Script / test |
|---|---|---|---|---|
| E1 | Edit signed content | Content hash in signed body | `CONTENT_MODIFIED` | `attacks/exp1_*`, `test_content_change_detected` |
| E1b | Edit content and recompute its hash | Signature over body; next entry's `prev_hash` | `BAD_SIGNATURE`, `HASH_CHAIN_BROKEN` | `exp1`, `test_edit_cascades_to_next_link` |
| E2 | Flip a bit, swap or remove the signature | Ed25519 verification; TSA digest | `BAD_SIGNATURE`, `TIMESTAMP_INVALID` | `exp2` |
| E3 | Use a revoked (stolen) key | CRL check, fail-closed; keyCompromise rejects all use | `CERT_REVOKED` | `exp3`, `test_key_compromise_revokes_even_past_use` |
| E3b | Use a superseded key after rotation | Revocation date compared with TSA time | `CERT_REVOKED` | `exp3`, `test_superseded_allows_past_use_only` |
| E4 | Certificate from a look-alike rogue CA | Path building by signature to a pinned root | `UNTRUSTED_ROOT` / `CERT_SIGNATURE_INVALID` | `exp4`, `test_untrusted_root`, `test_spoofed_issuer_name` |
| E4d | MITM substitutes Bob's encryption key | Sender validates recipient certificate | `CERT_SIGNATURE_INVALID` | `exp4` |
| E5a | Outsider attaches Alice's certificate to his own signature | Signature must verify under the certificate's key | `BAD_SIGNATURE` | `exp5` |
| E5b | Insider writes "author: alice" | Claimed author must equal the signing certificate | `AUTHOR_MISMATCH` | `exp5` |
| E5c | Researcher countersigns (privilege escalation) | CA-attested role | `ROLE_NOT_ALLOWED` | `exp5`, `test_researcher_cannot_countersign` |
| E5d | Log in with a certificate but no key / replay a login | Fresh nonce + signature | `BAD_SIGNATURE`, `CHALLENGE_MISMATCH` | `exp5`, `test_auth.py` |
| X6 | Delete, reorder or transplant entries | Hash chain, index, genesis tied to notebook id | `HASH_CHAIN_BROKEN` | `exp6` |
| X7 | Sign after expiry | Validity checked at TSA time | `CERT_EXPIRED` | `exp7` |
| X7b | Block CRL updates | CRL `nextUpdate` enforced | `CRL_STALE` | `exp7`, `test_stale_crl_rejected` |
| X7c | Back-date an entry / forge a TSA token | TSA time is authoritative; TSA cert needs EKU + role + chain | warning / `TIMESTAMP_INVALID` | `exp7`, `test_tsa.py` |
| X8 | Steal a keystore and brute-force it | scrypt memory-hard KDF, 12+ char passphrase | `DECRYPTION_FAILED` | `exp8`, `test_keystore.py` |
| X8b | Weaken the KDF parameters in the file | Header is GCM associated data | `DECRYPTION_FAILED` | `exp8`, `test_downgrading_kdf_cost_detected` |
| X8c | Read or alter an encrypted entry | Not a recipient; GCM tag | `NOT_A_RECIPIENT`, `DECRYPTION_FAILED` | `exp8`, `test_hybrid.py` |
| X8d | Copy someone's encrypted entry into your own | Sender bound in envelope AAD | `AUTHOR_MISMATCH` | `exp8` |
| - | User acts as a CA / Lab CA creates sub-CAs | BasicConstraints, KeyUsage, pathLen | `NOT_A_CA`, `PATH_LEN_EXCEEDED` | `test_verifier.py` |
| - | Forged CRL | CRL signature must verify under the issuer key | `CRL_INVALID` | `test_forged_crl_rejected` |
| - | Path traversal through user or notebook names | Name allow-list | CLI exit 2 | `test_path_traversal_name_rejected` |

## Limitations and possible improvements
1. **Truncation.** Deleting the *last* entries leaves a shorter chain that is still valid. Fix: periodic supervisor countersignatures of the head, or publishing head hashes to an external append-only log (like Certificate Transparency).
2. **Single TSA.** If the TSA key is compromised, time evidence fails. Use several independent TSAs, or RFC 3161 with a public TSA.
3. **Revocation latency.** A CRL can be up to 7 days old. OCSP or short-lived certificates would shorten that.
4. **Identity proofing.** The CA trusts the operator who runs `user add`. A real RA process (ID checks) belongs in front of it.
5. **Key storage.** Software keystores could be replaced with an HSM, TPM or smart card (PKCS#11).
6. **Formats.** A custom JSON token and envelope format is used for clarity. Production would use RFC 3161 and CMS/PKCS#7 for interoperability.
7. **Quantum computers** would break RSA, ECDSA and Ed25519. A migration path would be ML-DSA / ML-KEM (FIPS 204/203).
