# Library API (integration guide)

You can use LabSeal as a Python library, for example inside a LIMS or a web
service. Everything the CLI does goes through these calls.

```python
from labseal.lab import Lab
from labseal.keystore import DEFAULT_PARAMS

# 1. Create a lab (Root CA, Lab CA, TSA)
lab = Lab.init("mylab", root_passphrase="...", labca_passphrase="...",
               tsa_passphrase="...", params=DEFAULT_PARAMS)
# or open an existing one
lab = Lab("mylab")

# 2. Enrol users
lab.add_user("alice", "researcher", "alice-passphrase", "labca-passphrase")
lab.add_user("sam", "supervisor", "sam-passphrase-1", "labca-passphrase")

# 3. Sign and time-stamp entries
alice = lab.signer("alice", "alice-passphrase")      # Signer(key, cert, chain)
tsa = lab.tsa("tsa-passphrase")
nb = lab.notebook("protein-study")
nb.append(alice, tsa, "Run 17: yield 42 %", title="Run 17")

# 4. Encrypted entry (hybrid AES-GCM + RSA-OAEP)
env = lab.encrypt_for(b"unpublished result", alice, ["sam", "alice"])
nb.append(alice, tsa, env, title="Confidential")

# 5. Supervisor countersignature
nb.countersign(lab.signer("sam", "sam-passphrase-1"), tsa, index=0)

# 6. Verify
report = lab.verify("protein-study")
print(report.ok)
for e in report.entries:
    print(e.index, e.author, e.ok, [(r.value, d) for r, d in e.failures])

# 7. Decrypt
plaintext = lab.decrypt_entry(nb.entries[1], lab.recipient("sam", "sam-passphrase-1"))

# 8. Lifecycle
lab.rotate_user("alice", "alice-passphrase", "labca-passphrase")
lab.revoke_user("alice", "labca-passphrase", reason="key_compromise")
lab.publish_crl("labca", "labca-passphrase")
```

## Lower-level building blocks

| Module | Key functions / classes |
|---|---|
| `labseal.pki` | `CertificateAuthority.create_root()`, `.create_subordinate()`, `.issue(csr, profile=, role=)`, `.revoke(serial, reason)`, `.generate_crl()` |
| `labseal.identity` | `generate_signing_key()`, `generate_encryption_key()`, `build_csr(key, cn)`, `Signer`, `Recipient` |
| `labseal.verifier` | `TrustStore(roots, intermediates, crls)`, `CertificateValidator(trust).validate(cert, at=, now=, purpose=, allowed_roles=)` returns a `ValidationResult` |
| `labseal.keystore` | `save_private_key(path, key, passphrase, label=)`, `load_private_key(path, passphrase)`, `change_passphrase()` |
| `labseal.tsa` | `TimestampAuthority(key, cert, chain).stamp(digest_hex)`, `verify_timestamp(token, digest, validator)` |
| `labseal.hybrid` | `encrypt(plaintext, recipients=, sender_fingerprint=, validator=)`, `decrypt(envelope, recipient, expected_sender=)` |
| `labseal.notebook` | `Notebook(path)`, `.append()`, `.countersign()`, `verify_notebook(entries, notebook_id, validator)` |
| `labseal.auth` | `new_challenge(audience)`, `respond(challenge, signer)`, `verify_response(response, challenge, validator)` |
| `labseal.scenario` | `build_scenario()`, a ready-made multi-user world for experiments |

Errors: security failures raise `labseal.errors.VerificationError`, which has
`.reason` (a `Reason` enum) and `.detail`. Keystore failures raise
`KeystoreError`. Other misuse raises `LabSealError`.
