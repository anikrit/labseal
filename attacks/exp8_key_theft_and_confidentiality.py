"""Extra attack 8 - stealing keys and reading confidential entries.

 (a) Mallory copies Alice's keystore file (sign.key.enc) and guesses
     passphrases. Each guess costs a full scrypt derivation; the file
     reveals nothing without the passphrase.
 (b) He edits the keystore header to lower the scrypt cost and speed up his
     guessing. The header is AES-GCM associated data, so the file no longer
     decrypts at all.
 (c) He reads an entry Alice encrypted for Bob: he is not a recipient
     (NOT_A_RECIPIENT) and the ciphertext alone is AES-256-GCM.
 (d) He flips one byte of the ciphertext hoping to corrupt a result:
     GCM authentication fails (DECRYPTION_FAILED).
 (e) Bob (insider) copies Alice's encrypted envelope into an entry signed by
     himself to take credit for it: the envelope's AAD-bound sender is
     Alice, not Bob (AUTHOR_MISMATCH).
"""

import base64
import json
import time

from labseal.errors import KeystoreError, Reason, VerificationError
from labseal.hybrid import decrypt
from labseal.identity import Recipient, generate_encryption_key
from labseal.keystore import DEFAULT_PARAMS, _derive_kek, load_private_key
from labseal.scenario import banner, build_scenario, check, show


def _keystore_attempt(path, passphrase):
    try:
        load_private_key(path, passphrase)
        return set()
    except KeystoreError as exc:
        print(f"     guess {passphrase!r}: {exc}")
        return {Reason.DECRYPTION_FAILED}


def run():
    banner("EXTRA ATTACK 8: key theft and confidentiality")
    s = build_scenario()
    outcomes = []
    ks = s.lab.user_dir("alice") / "sign.key.enc"

    print(f"  Stolen file starts with: {ks.read_text()[:80]!r}...")
    observed = set()
    for guess in ("password", "alice123", "letmein2026!", "alice-correct-horse!"):
        observed |= _keystore_attempt(ks, guess)
    outcomes.append(check("guess passphrases on a stolen keystore", observed,
                          Reason.DECRYPTION_FAILED))
    t0 = time.perf_counter()
    _derive_kek("one-guess", b"0" * 16, DEFAULT_PARAMS)
    per_guess = time.perf_counter() - t0
    print(f"  With production scrypt (N=2^17) one guess costs {per_guess:.2f}s and 128 MiB;"
          f" a 1e9-word dictionary would take ~{per_guess * 1e9 / 3.15e7:.0f} CPU-years.")

    record = json.loads(ks.read_text())
    record["header"]["kdf"]["n"] = 2  # make guessing cheap
    weakened = ks.with_name("weakened.key.enc")
    weakened.write_text(json.dumps(record))
    outcomes.append(check("weaken the keystore KDF parameters",
                          _keystore_attempt(weakened, "alice-correct-horse"),
                          Reason.DECRYPTION_FAILED))

    env = s.lab.encrypt_for(b"Crystal structure solved: 1.8 A.", s.alice, ["bob"], now=s.clock())
    s.write(s.alice, env, "Confidential result")
    mallory = Recipient(key=generate_encryption_key(), cert=s.lab.user_cert("supervisor", "enc"))
    try:
        decrypt(env, mallory)
        outcomes.append(check("outsider decrypts", set(), Reason.NOT_A_RECIPIENT))
    except VerificationError as exc:
        outcomes.append(check("outsider decrypts", exc, Reason.NOT_A_RECIPIENT))
    print("  bob reads it:", decrypt(env, s.recipient("bob")).decode())

    tampered = json.loads(json.dumps(env))
    ct = bytearray(base64.b64decode(tampered["ciphertext"]))
    ct[0] ^= 0xFF
    tampered["ciphertext"] = base64.b64encode(bytes(ct)).decode()
    try:
        decrypt(tampered, s.recipient("bob"))
        outcomes.append(check("tamper with ciphertext", set(), Reason.DECRYPTION_FAILED))
    except VerificationError as exc:
        outcomes.append(check("tamper with ciphertext", exc, Reason.DECRYPTION_FAILED))

    s.write(s.bob, env, "My result (copied)")
    r = s.verify()
    show(r, "Bob re-signs Alice's envelope")
    outcomes.append(check("steal credit for an encrypted entry", r, Reason.AUTHOR_MISMATCH))
    return outcomes


if __name__ == "__main__":
    run()
