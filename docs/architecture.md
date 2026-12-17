# Architecture

LabSeal is a command-line tool and Python library for a **tamper-evident
electronic lab notebook**. Researchers sign every entry with a key certified by
the lab's own PKI. Entries are hash-chained, time-stamped by a Timestamp
Authority (TSA), and can be encrypted for named colleagues.

## Components

```
            +-------------------------- src/labseal ---------------------------+
  user ---> | cli.py  (argparse front-end, passphrase prompts)                 |
            |   |                                                              |
            |   v                                                              |
            | lab.py  (on-disk workspace: CAs, users, TSA, notebooks)          |
            |   |                                                              |
            |   +--> pki.py       CertificateAuthority, profiles, CRLs         |
            |   +--> identity.py  key generation, CSRs, Signer/Recipient       |
            |   +--> keystore.py  scrypt + AES-256-GCM private-key files       |
            |   +--> tsa.py       Timestamp Authority + token verification     |
            |   +--> notebook.py  signed, hash-chained entries + verifier      |
            |   +--> hybrid.py    AES-256-GCM + RSA-OAEP envelopes             |
            |   +--> auth.py      challenge-response login                     |
            |   +--> verifier.py  certificate path validation (used by all)    |
            |                                                                  |
            | encoding.py / errors.py  canonical JSON, hashes, Reason codes    |
            +------------------------------------------------------------------+
```

Every security decision that can fail returns or raises a `Reason`
(`errors.py`). The tests check the exact `Reason`, so each one shows which
defence stopped which attack.

## Trust model

```
                 LabSeal Root CA            self-signed, ECDSA P-384, 10 years
                 (trust anchor)             BasicConstraints CA, pathLen=1
                       |                    kept OFFLINE; used only to certify
                       |                    the Lab CA and sign the root CRL
                 LabSeal Lab CA             ECDSA P-384, 5 years, pathLen=0
                       |                    issues all end-entity certificates,
                       |                    publishes a CRL every <= 7 days
     +-----------+-----+------+--------------+-----------------+
     |           |            |              |                 |
  alice/sign  alice/enc   bob/...     supervisor/...       LabSeal TSA
  Ed25519     RSA-3072                                     Ed25519, EKU timeStamping
```

* **Trust anchor.** A verifier trusts only `trust/root.crt.pem`. It gets this
  file out-of-band (for example from the git repository or the lab's intranet).
  Every other certificate is trusted only if a chain of valid signatures
  leads to that root.
* **Why an intermediate CA.** The root key does as little as possible and stays
  offline. If the online Lab CA is compromised, the root revokes it and
  certifies a new one. Users keep the same trust anchor.
* **Roles.** The role (`researcher`, `supervisor`, `tsa`, `ca`) is in the
  subject's `OU`. The **CA** sets it, never the requester (see
  `test_role_comes_from_ca_not_from_csr`). The verifier uses it for
  authorisation: only `supervisor` may countersign, and only `tsa` may issue
  time stamps.

## Certificate structure

| Field / extension | Root CA | Lab CA | User signing | User encryption | TSA |
|---|---|---|---|---|---|
| Subject | `O=lab, OU=ca, CN=LabSeal Root CA` | `O=lab, OU=ca, CN=LabSeal Lab CA` | `O=lab, OU=<role>, CN=<user>` | same | `O=lab, OU=tsa, CN=LabSeal TSA` |
| Key | ECDSA P-384 | ECDSA P-384 | Ed25519 | RSA-3072 | Ed25519 |
| Signed with | itself (SHA-384) | Root (ECDSA-SHA384) | Lab CA (ECDSA-SHA384) | Lab CA | Lab CA |
| Validity | 10 y | 5 y | 1 y (configurable) | 1 y | 5 y |
| BasicConstraints (critical) | CA, pathLen 1 | CA, pathLen 0 | not CA | not CA | not CA |
| KeyUsage (critical) | keyCertSign, cRLSign | keyCertSign, cRLSign | digitalSignature, nonRepudiation | keyEncipherment | digitalSignature, nonRepudiation |
| ExtendedKeyUsage | - | - | - | - | timeStamping (critical) |
| Subject/Authority Key Id | yes | yes | yes | yes | yes |
| Serial | 159-bit random | random | random | random | random |

Run `labseal user show alice` to print a real certificate.

## Main flows

### Enrolment (`labseal user add`)
1. The user's machine generates an Ed25519 signing key and an RSA-3072 encryption key.
2. It builds two **CSRs**. Each CSR is signed with its own private key, which proves the requester holds that key.
3. The Lab CA checks each CSR signature, takes the CN from the CSR and the role from its own registration decision, adds the profile's extensions and signs.
4. The private keys are saved as passphrase-encrypted keystores. The certificates are public.

### Writing an entry (`labseal entry add`)
1. Optionally, encrypt the content for recipients with a hybrid envelope (`hybrid.py`). The sender validates each recipient's certificate first.
2. Build the body: notebook id, index, `prev_hash`, title, author (CN, role, cert fingerprint), SHA-256 of the content, and so on.
3. Sign `"LabSeal-entry-v1\0" || canonical_json(body)` with Ed25519.
4. Send SHA-256(signature) to the TSA, which returns a signed token.
5. Append the entry to `notebooks/<id>.jsonl`.

### Verifying (`labseal notebook verify`)
For every entry, in order: structure, entry hash, hash-chain link, content
hash, claimed author vs certificate, signature, TSA token, then certificate
path validation **at the TSA time** (chain, expiry, CRL, key usage, role),
then countersignature rules. All failures are collected and reported. See
[notebook-format.md](notebook-format.md).

## Deployment note
For the demo, the lab directory holds every party's files. In a real
deployment the root CA would sit on an offline machine, the Lab CA and TSA on
a hardened server (ideally with an HSM), each user's keystore on their own
device, and verifiers would need only `trust/root.crt.pem` plus the current
CRLs.
