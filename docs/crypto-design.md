# Cryptographic design decisions

LabSeal implements no primitives itself. All cryptography comes from
[pyca/cryptography](https://cryptography.io), the standard Python library,
which wraps OpenSSL. This document says **which primitive is used where, with
which parameters, and why**.

## Summary table

| Purpose | Choice | Security level | Where |
|---|---|---|---|
| CA signatures (certs, CRLs) | ECDSA P-384 + SHA-384 | ~192-bit | `pki.py` |
| User and TSA signatures | Ed25519 | ~128-bit | `identity.py`, `notebook.py`, `tsa.py`, `auth.py` |
| Key wrapping for recipients | RSA-3072, OAEP with SHA-256 / MGF1-SHA-256 | ~128-bit | `hybrid.py` |
| Bulk encryption | AES-256-GCM, 96-bit random nonce | 256-bit key | `hybrid.py` |
| Private-key protection | scrypt (N=2^17, r=8, p=1) -> AES-256-GCM | memory-hard KDF | `keystore.py` |
| Hashing / hash chain | SHA-256 | 128-bit collision resistance | `encoding.py`, `notebook.py` |
| Certificates / CRLs | X.509 v3, CRL v2 | - | `pki.py`, `verifier.py` |
| Randomness | `os.urandom` (OS CSPRNG) | - | everywhere |

## Why each choice

### Ed25519 for user signatures
* **Deterministic.** The nonce is derived from the key and message. ECDSA
  needs a fresh random nonce for every signature, and reusing or biasing it
  leaks the private key (this is how the Sony PS3 signing key was recovered).
  Ed25519 cannot fail that way.
* **Small and fast.** 32-byte public keys, 64-byte signatures, very fast
  verification. That suits a notebook where every entry is verified each time.
* **Misuse-resistant API.** There are no hash or padding choices to get wrong.
* Alternative considered: RSA-PSS-3072. It is secure but gives 384-byte
  signatures and slower signing, with no benefit here.

### ECDSA P-384 for the CAs
* CA keys live much longer (5 to 10 years) than user keys, so they get a
  higher security margin (P-384 is about 192-bit).
* ECDSA certificates are the most widely supported kind (browsers, OpenSSL,
  `openssl verify`), so other tools can inspect our CA certificates.
* The nonce risk above is handled by OpenSSL's deterministic/hedged nonce
  generation. CA keys are also used rarely.

### Separate encryption key: RSA-3072 with OAEP
* **Key separation.** A signing key and a decryption key have different
  lifecycles. A signing key should be destroyed on rotation. A decryption key
  must sometimes be kept so old data stays readable. One key for both also
  opens cross-protocol attacks. The KeyUsage extension enforces the split.
* **OAEP, not PKCS#1 v1.5.** OAEP is IND-CCA2 secure. v1.5 encryption padding
  is open to Bleichenbacher's padding-oracle attack (1998, and again in ROBOT,
  2017).
* 3072-bit modulus is about 128-bit security (NIST SP 800-57), which matches
  Ed25519 and AES.
* Alternative considered: X25519 + HKDF (ECIES/HPKE). It is more modern. RSA-OAEP
  was chosen because the brief asks for a classic hybrid design that is easy to
  explain.

### Hybrid encryption with AES-256-GCM
* RSA-3072-OAEP-SHA256 can encrypt at most **318 bytes**. This is demonstrated in
  `test_rsa_alone_cannot_encrypt_large_data`. Real data is larger.
* AES is thousands of times faster than RSA and has hardware support.
* With several recipients, the data is encrypted **once**. Only the 32-byte
  data key is wrapped per recipient.
* GCM is **authenticated encryption**. It gives confidentiality and integrity
  together. The envelope header (recipient list, sender) is authenticated as
  associated data.
* A **fresh random key per message** and a 96-bit random nonce mean a nonce is
  never reused under the same key, which is GCM's one hard rule.

### scrypt for keystores
* Passphrases have low entropy. Turning one straight into a key would make
  brute force cheap. scrypt is **memory-hard**: each guess needs about 128 MiB,
  which defeats GPU and ASIC parallelism.
* N=2^17, r=8, p=1 is the OWASP Password Storage Cheat Sheet
  recommendation. A random 16-byte salt per file blocks rainbow tables.
* Alternatives: PBKDF2 is not memory-hard and needs about 600k iterations to
  be comparable. Argon2id is equally good, but pyca/cryptography only added it
  recently, while scrypt is available in every supported version.

### SHA-256 everywhere a digest is needed
* Collision resistance means nobody can find two different contents with the
  same digest. That is why signing a 32-byte hash is as good as signing the
  whole content, and why a hash chain fixes the order of history.

### Domain separation
Every signature includes a context prefix:
`LabSeal-entry-v1\0`, `LabSeal-timestamp-v1\0`, `LabSeal-auth-v1\0`.
A signature made for one purpose can never be accepted for another. For
example, a login response cannot be replayed as a notebook entry.

### Canonical JSON
Signers and verifiers serialise records the same way: sorted keys, no
whitespace, UTF-8. This gives one exact byte string to sign. See `encoding.py`.

## Parameters at a glance

| Parameter | Value | Reason |
|---|---|---|
| Certificate serial | 159-bit random | unpredictable, as CA/B Forum requires |
| User certificate lifetime | 365 days (CLI `--days`) | limits exposure; forces rotation |
| Lab CA CRL `nextUpdate` | 7 days | bounds how long a replayed old CRL works |
| Root CRL `nextUpdate` | 180 days | root is offline; updated rarely |
| Clock-skew allowance | 5 minutes (`notBefore` back-dated, CRL check) | real clocks drift |
| Claimed-vs-TSA time warning | 10 minutes | flags back-dating attempts |
| Challenge lifetime (auth) | 2 minutes | limits replay window |
| Minimum passphrase length | 12 characters | NIST SP 800-63B-style length rule |
