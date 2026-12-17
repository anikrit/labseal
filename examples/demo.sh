#!/usr/bin/env bash
# LabSeal end-to-end demo (good for the video). Run from the repo root:
#     bash examples/demo.sh
# Uses throwaway passphrases from environment variables and the FAST (insecure)
# scrypt setting so it runs quickly. Never do either with real keys.
set -euo pipefail

export LABSEAL_LAB="${LABSEAL_LAB:-demo-lab}"
export LABSEAL_PASS_ROOT="demo-root-passphrase"
export LABSEAL_PASS_LABCA="demo-labca-passphrase"
export LABSEAL_PASS_TSA="demo-tsa-passphrase"
export LABSEAL_PASS_ALICE="alice-demo-passphrase"
export LABSEAL_PASS_BOB="bob-demo-passphrase"
export LABSEAL_PASS_SUPERVISOR="supervisor-demo-pass"

step() { printf '\n\033[1;34m### %s\033[0m\n' "$*"; }

rm -rf "$LABSEAL_LAB"

step "1. Set up the PKI: Root CA -> Lab CA, plus a Timestamp Authority"
labseal init --fast-insecure-kdf

step "2. Enrol users (keys generated locally, CSRs signed by the Lab CA)"
labseal user add alice --role researcher
labseal user add bob --role researcher
labseal user add supervisor --role supervisor
labseal user list
labseal user show alice

step "3. Private keys on disk are encrypted keystores, not plaintext"
head -c 300 "$LABSEAL_LAB/users/alice/sign.key.enc"; echo " ..."

step "4. Authenticate Alice by challenge-response"
labseal auth alice

step "5. Alice writes signed + time-stamped entries; one is encrypted for Bob"
labseal entry add protein-study --user alice --title "Run 17" --text "Purification yield 42 %."
labseal entry add protein-study --user alice --title "Unpublished" \
        --text "Crystal structure solved at 1.8 A." --encrypt-to bob
labseal entry add protein-study --user bob --title "Run 18" --text "Repeat: yield 40 %."

step "6. The supervisor countersigns (witnesses) entry 0"
labseal entry countersign protein-study 0 --user supervisor

step "7. Anyone with the root certificate can verify the whole notebook"
labseal notebook show protein-study
labseal notebook verify protein-study

step "8. Bob can decrypt the confidential entry; the supervisor cannot"
labseal entry decrypt protein-study 1 --user bob
labseal entry decrypt protein-study 1 --user supervisor || echo "(refused, as expected)"

step "9. Tamper with the file on disk: change 42 % to 92 %"
sed -i.bak 's/yield 42 %/yield 92 %/' "$LABSEAL_LAB/notebooks/protein-study.jsonl"
labseal notebook verify protein-study || echo "(tampering detected, as expected)"
mv "$LABSEAL_LAB/notebooks/protein-study.jsonl.bak" "$LABSEAL_LAB/notebooks/protein-study.jsonl"

step "10. Key rotation: Alice gets new keys, old entries remain valid"
labseal user rotate alice
labseal notebook verify protein-study

step "11. Bob's laptop is stolen: revoke his certificates (key compromise)"
labseal user revoke bob --reason key_compromise
labseal crl show
labseal notebook verify protein-study || echo "(Bob's entries now rejected, as expected)"

step "12. Run all attack experiments"
python attacks/run_all.py | tail -40
