# LabSeal: a PKI-sealed electronic lab notebook

[![CI](https://github.com/anikrit/labseal/actions/workflows/ci.yml/badge.svg)](https://github.com/anikrit/labseal/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%E2%80%933.13-blue)
![License: MIT](https://img.shields.io/badge/license-MIT-green)

LabSeal is an open-source command-line tool and Python library that turns a
research group's lab notebook into **tamper-evident, attributable, time-stamped
and (optionally) confidential evidence**, using a small Public Key
Infrastructure.

> **Use case.** Lab notebooks are legal and scientific evidence. They are used
> to prove who invented something first (patents), to investigate research
> misconduct, and to meet regulatory record-keeping rules (for example
> FDA 21 CFR Part 11 for electronic records and signatures). A paper notebook
> relies on ink, bound pages and a supervisor's witness signature. LabSeal
> provides the same guarantees with cryptography: every entry is **digitally
> signed** by its author's certified key, **hash-chained** to the previous
> entry, **time-stamped** by an independent Timestamp Authority, can be
> **countersigned** by the supervisor, and can be **encrypted** so that only
> named colleagues can read unpublished results.

## Features mapped to the assignment brief

| Requirement | How LabSeal meets it | Code |
|---|---|---|
| Key pair generation | Ed25519 signing key + RSA-3072 encryption key per user; ECDSA P-384 CA keys | `identity.py`, `pki.py` |
| Certificate issuance and identity binding | Two-tier X.509 PKI (Root CA -> Lab CA -> users/TSA); CSR with proof of possession; role in a CA-attested `OU` | `pki.py` |
| Trusted root | Pinned `trust/root.crt.pem`; path validation by signature | `verifier.py` |
| Certificate validation, expiry, invalid certs | Chain, validity period, BasicConstraints, KeyUsage/EKU, pathLen, role | `verifier.py` |
| Revocation and compromised identities | Signed CRLs with reason codes; fail-closed; keyCompromise invalidates all use, superseded only later use | `pki.py`, `verifier.py` |
| Signed artifacts | Signed, hash-chained, time-stamped notebook entries; supervisor countersignatures | `notebook.py`, `tsa.py` |
| Recipient checks 1-5 | Identify signer, validate cert, verify signature, detect modification, reject untrusted/expired/revoked | `notebook.verify_entry` |
| Hybrid confidentiality | AES-256-GCM data + RSA-OAEP-SHA256 key wrap, multi-recipient, sender-bound | `hybrid.py` |
| Secure key lifecycle | scrypt + AES-GCM keystores (0600), expiry, rotation, revocation, passphrase change | `keystore.py`, `lab.py` |
| Authentication | Challenge-response proof of private-key possession | `auth.py` |
| >= 3 attack scenarios | 8 attack scripts, 34 checks (the 5 required experiments + history tampering, expiry/back-dating/fake TSA, key theft) | `attacks/` |
| Multi-user demo | Alice and Bob (researchers), supervisor, Mallory (attacker), Root/Lab CA, TSA | `scenario.py`, `examples/demo.sh` |
| Tests + CI | 87 pytest tests (93% coverage) incl. CLI end-to-end; GitHub Actions on Linux/Windows/macOS, Python 3.10-3.13 | `tests/`, `.github/workflows/ci.yml` |

## Installation

Requirements: Python 3.10 or newer. The only runtime dependency is
[`cryptography`](https://cryptography.io) (>= 42).

```bash
git clone https://github.com/anikrit/labseal.git
cd labseal
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -e ".[dev]"            # installs the `labseal` command + test tools
labseal --version
```

Without editable install: `pip install -r requirements-dev.txt` and then run
`python -m labseal.cli ...` with `PYTHONPATH=src`.

## Quick start

```bash
labseal init                                   # Root CA, Lab CA, TSA (asks for 3 passphrases)
labseal user add alice --role researcher
labseal user add bob --role researcher
labseal user add supervisor --role supervisor

labseal auth alice                             # prove Alice holds her private key

labseal entry add protein-study --user alice --title "Run 17" --text "Yield 42 %"
labseal entry add protein-study --user alice --title "Secret" \
        --text "Structure solved" --encrypt-to bob
labseal entry countersign protein-study 0 --user supervisor

labseal notebook show protein-study
labseal notebook verify protein-study          # exit code 0 = valid, 1 = invalid
labseal entry decrypt protein-study 1 --user bob

labseal user rotate alice                      # new keys; old certs -> superseded
labseal user revoke bob --reason key_compromise
labseal crl show
```

To run the whole scenario without typing passphrases (for a video, for
example), use **`bash examples/demo.sh`**.

### Attack experiments

```bash
python attacks/run_all.py                      # all experiments + summary table
python attacks/exp4_untrusted_ca.py            # or one at a time
```

| Script | Brief experiment |
|---|---|
| `exp1_modified_content.py` | 1. Signed content is modified |
| `exp2_modified_signature.py` | 2. Signature is modified |
| `exp3_revoked_certificate.py` | 3. Certificate is revoked (compromise vs rotation) |
| `exp4_untrusted_ca.py` | 4. Certificate from an untrusted authority (+ MITM key substitution) |
| `exp5_impersonation.py` | 5. Unauthorised user impersonates another identity |
| `exp6_history_tampering.py` | extra: delete / reorder / transplant entries |
| `exp7_expiry_and_backdating.py` | extra: expired cert, stale CRL, back-dating, fake TSA |
| `exp8_key_theft_and_confidentiality.py` | extra: keystore theft, ciphertext tampering, envelope theft |

## Configuration

| Setting | How |
|---|---|
| Lab directory | `--lab DIR` or `LABSEAL_LAB` environment variable (default `./lab`) |
| Organisation name in certificates | `labseal init --org "My Lab"` |
| Certificate lifetime | `labseal user add NAME --days 365` |
| Revocation reason | `labseal user revoke NAME --reason {key_compromise,superseded,affiliation_changed,...}` |
| Passphrases | Prompted interactively (hidden). For scripts: `LABSEAL_PASS_<NAME>` such as `LABSEAL_PASS_ROOT`, `LABSEAL_PASS_LABCA`, `LABSEAL_PASS_TSA`, `LABSEAL_PASS_ALICE` (demo only: environment variables are visible to the same user's processes) |
| KDF cost | Production default scrypt N=2^17. `labseal init --fast-insecure-kdf` uses N=2^12 for demos/tests **only** |
| CRL freshness | Lab CA CRL valid 7 days; re-sign with `labseal crl publish` (for example from cron) |

## Project layout

```
src/labseal/      library + CLI (each module starts with a docstring explaining its security role)
tests/            pytest suite: unit, CLI end-to-end, attack experiments
attacks/          runnable attack experiments with narrated output
examples/demo.sh  end-to-end CLI demonstration
docs/             design documentation (see below)
.github/workflows CI: lint, tests + coverage, attacks, pip-audit
```

## Documentation

* [docs/architecture.md](docs/architecture.md): components, trust model, **certificate structure**, flows
* [docs/crypto-design.md](docs/crypto-design.md): every algorithm and parameter **and why**
* [docs/key-lifecycle.md](docs/key-lifecycle.md): risks of poor key management and how each lifecycle stage is handled
* [docs/notebook-format.md](docs/notebook-format.md): entry format and the verification algorithm
* [docs/threat-model.md](docs/threat-model.md): adversaries, attack-to-defence table, limitations
* [docs/testing.md](docs/testing.md): **what each test proves**
* [docs/api.md](docs/api.md): using LabSeal as a library
* [docs/viva-notes.md](docs/viva-notes.md): likely questions with short answers
* [docs/video-demo-guide.md](docs/video-demo-guide.md): suggested video structure

## Running the tests

```bash
pytest -v                                  # 87 tests
pytest --cov=labseal --cov-report=term     # with coverage
ruff check src tests attacks               # lint
```

## Interoperability check with OpenSSL

The certificates and CRLs are standard X.509, so OpenSSL can validate them independently:

```bash
openssl verify -CAfile lab/trust/root.crt.pem -untrusted lab/labca/ca.crt.pem lab/users/alice/sign.crt.pem
openssl verify -crl_check -CRLfile lab/labca/crl.pem -CAfile lab/trust/root.crt.pem \
        -untrusted lab/labca/ca.crt.pem lab/users/bob/sign.crt.pem     # "certificate revoked" after revocation
```

## Security notice

LabSeal is an educational project for ST6051CEM Practical Cryptography. Its
token and envelope formats are simplified analogues of RFC 3161 and CMS.
Read [docs/threat-model.md](docs/threat-model.md) for known limitations
before using it for real records.

## Acknowledgements

* [pyca/cryptography](https://github.com/pyca/cryptography) (Apache-2.0 / BSD)
  provides every cryptographic primitive, X.509 and CRL handling.
* Standards followed in spirit: RFC 5280 (X.509 / CRL), RFC 3161 (time
  stamping), RFC 8017 (RSA-OAEP), RFC 8032 (Ed25519), NIST SP 800-38D (GCM),
  RFC 7914 (scrypt), OWASP Password Storage Cheat Sheet.

## Licence

[MIT](LICENSE)
