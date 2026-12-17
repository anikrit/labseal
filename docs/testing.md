# Security testing: what each test proves

The suite has three layers:

1. **Unit tests** for each security mechanism (`tests/test_*.py`).
2. **End-to-end CLI tests** (`tests/test_cli.py`) that drive the real command-line tool.
3. **Attack experiments** (`attacks/exp*.py`), run as tests by `tests/test_attacks.py` and on their own by `python attacks/run_all.py`.

Every negative test asserts the **exact `Reason`** for the rejection. A test that only checked "verification failed" could pass for the wrong reason (for example, a typo that crashes the parser). Checking the reason shows that the *intended* defence stopped the attack. Positive tests ("control" cases) show that legitimate use still works, because a system that rejects everything is not secure, just broken.

Run everything:

```bash
pytest -v                  # all unit/integration/security tests
python attacks/run_all.py  # narrated attack experiments + summary table
```

## `test_attacks.py`

Runs every script in attacks/ and requires every attack to be blocked by its expected defence (and every positive control to be accepted).

| Test | What it proves |
|---|---|
| `test_attack_is_blocked` | every attack in the experiment script is stopped by its expected defence and every positive control is accepted. |

## `test_auth.py`

Challenge-response authentication tests (auth.py).

| Test | What it proves |
|---|---|
| `test_login_success` | holding the private key + a valid certificate authenticates the user and role. |
| `test_certificate_alone_is_not_enough` | presenting someone's (public) certificate without their key fails. |
| `test_replay_rejected` | an old captured response cannot answer a new challenge. |
| `test_expired_challenge_rejected` | responses must be fresh (2-minute window). |
| `test_revoked_user_cannot_log_in` | revocation takes effect for authentication immediately. |

## `test_cli.py`

End-to-end tests through the command-line interface (cli.py).

| Test | What it proves |
|---|---|
| `test_full_workflow` | the documented CLI workflow works end to end. |
| `test_tampered_file_fails_verification` | editing the notebook file on disk is caught by `notebook verify` (exit 1). |
| `test_revoked_user_flagged` | revocation through the CLI is reflected in verification. |
| `test_rotation_keeps_history_valid` | key rotation does not invalidate earlier entries. |
| `test_path_traversal_name_rejected` | user/notebook names cannot escape the lab directory. |
| `test_wrong_passphrase` | a wrong passphrase cannot unlock a signing key via the CLI. |

## `test_hybrid.py`

Confidentiality tests for hybrid encryption (hybrid.py).

| Test | What it proves |
|---|---|
| `test_every_recipient_can_decrypt` | one ciphertext, many recipients - each unwraps the same data key. |
| `test_non_recipient_cannot_decrypt` | confidentiality - Alice did not include herself here, so even she cannot read it. |
| `test_ciphertext_tampering_detected` | AES-GCM gives integrity, not just secrecy. |
| `test_header_is_authenticated` | the header (recipients, sender) is GCM associated data - removing a recipient from the list makes decryption fail for everyone. |
| `test_sender_binding` | the recipient can confirm who created the envelope. |
| `test_fresh_key_and_nonce_each_time` | encrypting the same data twice gives unrelated ciphertexts (random data key + nonce), so equal plaintexts cannot be spotted. |
| `test_large_payload` | hybrid encryption handles data far larger than RSA can (5 MiB here). |
| `test_rsa_alone_cannot_encrypt_large_data` | Proves WHY we use hybrid encryption: RSA-3072-OAEP-SHA256 is limited to 318 bytes per operation. |
| `test_encrypted_entry_verifies_without_decrypting` | an auditor can check integrity/authorship of encrypted entries without being able to read them. |

## `test_keystore.py`

Security tests for passphrase-protected key storage (keystore.py).

| Test | What it proves |
|---|---|
| `test_roundtrip_returns_same_key` | the right passphrase recovers exactly the original key. |
| `test_rsa_keys_roundtrip_too` | the keystore is algorithm-agnostic (PKCS#8 inside). |
| `test_file_contains_no_plaintext_key` | the key is NOT stored as an ordinary plaintext file (brief requirement). |
| `test_wrong_passphrase_rejected` | a stolen keystore is useless without the passphrase. |
| `test_short_passphrase_refused` | trivially guessable passphrases are refused at creation. |
| `test_tampered_ciphertext_detected` | AES-GCM authentication detects modification of the encrypted key. |
| `test_downgrading_kdf_cost_detected` | the header is bound as GCM associated data, so an attacker cannot lower the scrypt cost to make brute force cheaper. |
| `test_absurd_kdf_cost_refused` | a malicious file cannot make us allocate huge memory (DoS). |
| `test_same_key_same_passphrase_gives_different_files` | random salt + nonce per file, so files reveal nothing about equal keys/passphrases and precomputed tables do not help. |
| `test_file_permissions_owner_only` | other local users cannot read the keystore file (mode 0600). |
| `test_change_passphrase` | passphrase rotation works and the old passphrase stops working. |

## `test_notebook.py`

Integrity, authenticity and ordering tests for notebook entries (notebook.py).

| Test | What it proves |
|---|---|
| `test_valid_notebook_verifies` | the positive case - honest entries by different users all verify, and each carries a trusted TSA time. |
| `test_first_entry_links_to_genesis` | the chain is anchored to this notebook's id. |
| `test_reload_from_disk_still_verifies` | the on-disk JSONL format round-trips without breaking signatures. |
| `test_content_change_detected` | integrity - any change to content is detected. |
| `test_title_change_breaks_signature` | metadata in the body (title, author, time) is covered by the signature too. |
| `test_deletion_detected` | removing an entry breaks the hash chain. |
| `test_reorder_detected` | entries cannot be reordered. |
| `test_edit_cascades_to_next_link` | editing entry k (even re-hashing it) is visible at entry k+1. |
| `test_malformed_entry_reported_not_crash` | garbage input yields a clean MALFORMED result, not an exception. |
| `test_supervisor_countersign_valid` | the supervisor can witness an entry. |
| `test_researcher_cannot_countersign` | role-based authorisation from the certificate. |
| `test_cannot_countersign_own_entry` | separation of duties - a supervisor cannot witness their own work. |
| `test_countersign_must_reference_real_entry` | a countersignature must point at an existing earlier entry. |
| `test_missing_timestamp_rejected` | entries without a trusted time are refused (policy). |

## `test_pki.py`

Tests for certificate issuance and the CA hierarchy (pki.py).

| Test | What it proves |
|---|---|
| `test_root_is_self_signed_ca` | the trust anchor is a self-signed CA allowed one CA level below it. |
| `test_lab_ca_signed_by_root_and_limited` | the Lab CA is certified by the root and may only issue end-entity certs. |
| `test_signing_and_encryption_profiles_are_separated` | key separation - signing certs cannot encrypt, encryption certs cannot sign. |
| `test_identity_bound_in_subject` | the certificate binds the public key to a name AND a CA-chosen role. |
| `test_role_comes_from_ca_not_from_csr` | a requester cannot grant themselves the supervisor role by writing it in the CSR. |
| `test_csr_with_invalid_signature_refused` | proof of possession - a CSR not signed by the matching private key is refused. |
| `test_cert_cannot_outlive_issuer` | an issued certificate's notAfter is capped at the CA's own notAfter. |
| `test_serial_numbers_are_random_and_unique` | serials are unpredictable (>= 64 bits of randomness per CA/B Forum rules). |
| `test_tsa_cert_has_critical_timestamping_eku` | the TSA certificate is marked for time-stamping only (RFC 3161 rule). |
| `test_crl_lists_revoked_serial_with_reason` | revocation is published in a CA-signed CRL with a reason code. |
| `test_cannot_revoke_unknown_serial` | the CA only revokes certificates it actually issued. |

## `test_tsa.py`

Timestamp Authority tests (tsa.py).

| Test | What it proves |
|---|---|
| `test_valid_token` | a genuine token yields the TSA's time. |
| `test_token_for_other_data_rejected` | a token cannot be moved onto different data. |
| `test_edited_time_rejected` | the time inside a token is covered by the TSA signature (no back-dating). |
| `test_user_cannot_act_as_tsa` | only a certificate with the timeStamping EKU and role tsa is accepted. |
| `test_tsa_profile_with_wrong_role_rejected` | even a TSA-profile certificate needs the CA-assigned 'tsa' role. |
| `test_missing_token` | absence of a time stamp is reported explicitly. |

## `test_verifier.py`

Certificate validation tests (verifier.py).

| Test | What it proves |
|---|---|
| `test_valid_user_certificate` | a properly issued, unexpired, unrevoked cert validates, with the full chain leaf -> Lab CA -> Root. |
| `test_expired_certificate` | certificates are rejected after notAfter (expiry detection). |
| `test_not_yet_valid_certificate` | certificates are rejected before notBefore. |
| `test_key_compromise_revokes_even_past_use` | after keyCompromise, even signatures made BEFORE revocation are rejected. |
| `test_superseded_allows_past_use_only` | administrative revocation keeps earlier (time-stamped) use valid but rejects use after the revocation date. |
| `test_untrusted_root` | a cert from a different CA hierarchy (even with identical names) is rejected. |
| `test_spoofed_issuer_name` | matching the issuer NAME is not enough; the issuer's signature must verify. |
| `test_crl_missing_fails_closed` | with no revocation information the verifier refuses rather than assuming 'not revoked' (fail closed). |
| `test_stale_crl_rejected` | an expired CRL (possibly replayed by an attacker) is not accepted. |
| `test_forged_crl_rejected` | a CRL is only trusted if signed by the certificate's issuer. |
| `test_end_entity_cannot_act_as_ca` | Alice cannot use her (non-CA) certificate to issue a cert for someone else. |
| `test_path_length_constraint` | the Lab CA (pathLen=0) cannot create further sub-CAs. |
| `test_encryption_cert_cannot_sign` | KeyUsage is enforced - an encryption certificate is not accepted for signing. |
| `test_signing_cert_cannot_be_tsa` | a user cannot pose as the Timestamp Authority (EKU timeStamping required). |
| `test_role_enforced` | authorisation uses the CA-attested role. |
| `test_ca_cert_cannot_sign_entries` | a CA certificate is not accepted as an end-entity signing certificate. |
| `test_revoking_intermediate_kills_all_children` | if the Lab CA is compromised, the root revokes it and every certificate it issued stops validating. |

## Attack experiments (`attacks/`)

| Script | Scenario |
|---|---|
| `exp1_modified_content.py` | Experiment 1 - the signed content is modified. |
| `exp2_modified_signature.py` | Experiment 2 - the signature is modified. |
| `exp3_revoked_certificate.py` | Experiment 3 - a certificate is revoked. |
| `exp4_untrusted_ca.py` | Experiment 4 - a certificate from an untrusted authority. |
| `exp5_impersonation.py` | Experiment 5 - an unauthorised user attempts to impersonate another identity. |
| `exp6_history_tampering.py` | Extra attack 6 - rewriting history: deleting, reordering, transplanting entries. |
| `exp7_expiry_and_backdating.py` | Extra attack 7 - expired certificates, back-dating and a fake time stamp. |
| `exp8_key_theft_and_confidentiality.py` | Extra attack 8 - stealing keys and reading confidential entries. |

Experiments 1 to 5 are the five the brief requires. Experiments 6 to 8 are extra attack scenarios (history tampering, expiry/back-dating/fake TSA, key theft and confidentiality). Each script's docstring explains the story, the attack and the defence.
