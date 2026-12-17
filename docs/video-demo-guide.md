# Suggested video demo outline

A structure that covers every marked feature. `examples/demo.sh` runs steps
1 to 11 in order, so you can pause and explain each one.

| Time | Show | Say |
|---|---|---|
| 0:00 | README, repo tree | The use case (lab notebook as legal evidence) and the 5 security goals |
| 1:00 | `labseal init`, `trust/root.crt.pem` | Two-tier PKI, why the root is offline |
| 2:00 | `user add` x3, `user show alice` | CSR / proof of possession, two key pairs, KeyUsage, role in OU |
| 3:00 | `cat users/alice/sign.key.enc` | Keystore: scrypt + AES-GCM, no plaintext keys |
| 3:30 | `labseal auth alice` | Challenge-response authentication |
| 4:00 | `entry add` (plain + `--encrypt-to bob`), `countersign` | Signing, TSA, hash chain, hybrid encryption, supervisor witness |
| 5:00 | `notebook verify`, `entry decrypt` as bob vs supervisor | Verification steps; confidentiality |
| 6:00 | Edit the .jsonl by hand, verify again | Integrity: content_modified |
| 6:30 | `user rotate alice`, verify | Rotation keeps history valid |
| 7:00 | `user revoke bob`, `crl show`, verify | Revocation and compromise handling |
| 8:00 | `python attacks/run_all.py` | The 5 required experiments + 3 extra; explain 2-3 in detail |
| 9:30 | `pytest -v`, GitHub Actions page | Automated security testing in CI |
