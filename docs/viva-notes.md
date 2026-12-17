# Viva preparation: questions you may be asked

Short answers with pointers to the code. Read the code next to these notes.
In a viva you must explain the design in your own words.

**1. What problem does LabSeal solve?**
Electronic lab notebooks are evidence for patents, publications and
misconduct cases. The evidence must show who wrote each entry, that it was not
changed, when it was written, and that nothing was removed. Some entries must
also be kept confidential. Paper notebooks get this from ink, bound pages and
a witness signature. LabSeal gets it from digital signatures, a hash chain, a
TSA and encryption.

**2. Walk me through what happens when Alice adds an entry.**
`notebook.create_entry`: hash the content, build the body (index, prev_hash,
author fingerprint and so on), sign the domain-separated canonical JSON with
Ed25519, have the TSA time-stamp SHA-256(signature), and append to the JSONL file.

**3. How does verification decide whether to trust Alice's key?**
`verifier.CertificateValidator.validate`: build the path by *signature* to
the pinned root, check validity periods at the TSA time, check CA constraints
(BasicConstraints, keyCertSign, pathLen), check the CRL for each certificate
(authentic, fresh, fail closed), then check KeyUsage and role.

**4. Why does the certificate need to be checked at all if the signature verifies?**
Anyone can generate a key pair. A signature only proves "whoever holds this
key signed this". The certificate links the key to Alice, and it is only
meaningful if a CA we trust signed it, it has not expired, and it has not been
revoked. See experiments 4 and 5a.

**5. What's the difference between `UNTRUSTED_ROOT` and `CERT_SIGNATURE_INVALID`?**
The first means the chain ends at a root we do not trust. The second means a
certificate names an issuer we know, but that issuer's key did not sign it,
which is a spoofed issuer name.

**6. Why sign the body rather than the raw content?**
The body holds the content hash *and* the metadata (author, index,
prev_hash, title). Signing the body protects all of it, and an auditor can
verify encrypted entries without decrypting them.

**7. What does the hash chain add if every entry is signed?**
Signatures protect each entry on its own. The chain protects the *sequence*
of entries: deleting, inserting or reordering breaks a link (experiment 6).
Its limit is truncation at the end (see threat-model).

**8. Why a timestamp authority? Why not use the computer's clock?**
The author controls their own clock, so they could back-date. The TSA is
independent and signs the time. It also lets old signatures survive expiry
and administrative revocation (experiments 3B and 7).

**9. Why do keyCompromise and superseded revocations behave differently?**
After a compromise we do not know when the attacker got the key, so every
signature is suspect. Rotation is planned, so signatures made before it are
trustworthy (`verifier._check_revocation`).

**10. Why hybrid encryption?**
RSA-OAEP-3072 can encrypt at most 318 bytes, RSA is slow, and with many
recipients you would encrypt the data many times. AES-GCM encrypts the data
once and authenticates it. RSA wraps only the 32-byte key for each recipient
(`test_rsa_alone_cannot_encrypt_large_data`).

**11. What does GCM's associated data protect in your envelope?**
The header: algorithm names, nonce, sender and the recipient list with wrapped
keys. Changing any of it makes decryption fail (`test_header_is_authenticated`).

**12. Why OAEP rather than PKCS#1 v1.5?**
v1.5 encryption is open to Bleichenbacher's adaptive chosen-ciphertext attack.
OAEP is provably IND-CCA2 secure in the random-oracle model.

**13. Why does each user have two keys?**
Key separation: different lifecycles and no cross-protocol misuse. KeyUsage
enforces it (`test_encryption_cert_cannot_sign`).

**14. How are private keys protected?**
scrypt (memory-hard, salted) produces a KEK, which encrypts the PKCS#8 key
with AES-256-GCM, with the header as AAD. The file has mode 0600. Experiment 8
shows the cost of brute force.

**15. Why scrypt and not just SHA-256(passphrase)?**
SHA-256 is designed to be fast, so GPUs can try billions of guesses a second.
scrypt needs a lot of memory for each guess, which removes the GPU and ASIC
advantage.

**16. What is proof of possession and where is it?**
A CSR is signed by the private key that matches the public key it contains,
so the CA checks it before issuing (`pki.CertificateAuthority.issue`). It
stops someone from getting a certificate for a public key they don't own.

**17. Could a researcher make themselves a supervisor?**
No. The role is written by the CA, not taken from the CSR
(`test_role_comes_from_ca_not_from_csr`), and the verifier checks it
(`ROLE_NOT_ALLOWED`).

**18. What is domain separation?**
Each kind of signature (entry, timestamp, login) uses a different prefix, so
a signature can never be reused in a different context.

**19. What happens if the CRL can't be fetched?**
Verification fails (`CRL_MISSING` / `CRL_STALE`). Failing open would let an
attacker who blocks CRL distribution use revoked keys.

**20. What would you improve?**
See "Limitations" in threat-model.md: anchoring the head hash, HSMs, OCSP,
RFC 3161/CMS formats, multiple TSAs, post-quantum algorithms, and a GUI or web front-end.

**21. Why did you choose this library instead of writing RSA yourself?**
Hand-written crypto is very likely to have side-channel and padding bugs. The
brief says to use reputable libraries correctly. pyca/cryptography is
audited, wraps OpenSSL and has misuse-resistant APIs.

**22. How do your tests show security, not just functionality?**
Each negative test asserts the specific `Reason`, which shows that the
intended check triggered. Positive controls show legitimate use still works.
CI runs all tests and all attack experiments on every push.
