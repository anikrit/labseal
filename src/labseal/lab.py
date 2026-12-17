"""A "lab" workspace on disk: the glue used by the CLI and the demos.

Directory layout
----------------
    <lab>/
      lab.json                  settings (organisation, scrypt cost)
      trust/root.crt.pem        the trust anchor everyone is given out-of-band
      root/                     Root CA: ca.key.enc, ca.crt.pem, db.json, crl.pem
      labca/                    Lab CA:  same files
      tsa/                      Timestamp Authority: tsa.key.enc, tsa.crt.pem
      users/<name>/             sign.key.enc, sign.crt.pem, enc.key.enc, enc.crt.pem
      users/<name>/archive/     old certificates/keys after rotation
      notebooks/<id>.jsonl      notebooks

In a real deployment these would live on different machines (the root CA
offline, each user's keystore on their own laptop or smart card); keeping
them in one folder makes the system easy to demonstrate. Every private key
on disk is a passphrase-encrypted keystore, never plaintext.
"""

from __future__ import annotations

import json
import re
import shutil
from collections.abc import Callable
from datetime import datetime
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from .encoding import cert_to_pem, to_iso, utcnow
from .errors import LabSealError
from .hybrid import decrypt as hybrid_decrypt
from .hybrid import encrypt as hybrid_encrypt
from .identity import Recipient, Signer, build_csr, generate_encryption_key, generate_signing_key
from .keystore import DEFAULT_PARAMS, ScryptParams, load_private_key, save_private_key
from .notebook import Notebook, verify_notebook
from .pki import (
    DEFAULT_ORG,
    PROFILE_ENCRYPTION,
    PROFILE_SIGNING,
    PROFILE_TSA,
    ROLE_TSA,
    USER_ROLES,
    CertificateAuthority,
    get_role,
)
from .tsa import TimestampAuthority
from .verifier import CertificateValidator, TrustStore

_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
ROOT, LABCA = "root", "labca"


def check_name(name: str) -> str:
    """User and notebook names become directory/file names: allow only a safe
    character set, which also prevents path traversal (e.g. '../../etc')."""
    if not _NAME_RE.match(name):
        raise LabSealError(f"invalid name {name!r}: use 1-32 chars of a-z, 0-9, _ or -")
    return name


def _read_cert(path: Path) -> x509.Certificate:
    return x509.load_pem_x509_certificate(path.read_bytes())


def _write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


class Lab:
    def __init__(self, path: Path | str):
        self.path = Path(path)
        cfg_file = self.path / "lab.json"
        if not cfg_file.exists():
            raise LabSealError(f"{self.path} is not a LabSeal lab (run `labseal init`)")
        self.config = json.loads(cfg_file.read_text(encoding="utf-8"))
        s = self.config["scrypt"]
        self.params = ScryptParams(n=s["n"], r=s["r"], p=s["p"])

    # ------------------------------------------------------------ creation
    @classmethod
    def init(cls, path: Path | str, *, root_passphrase: str, labca_passphrase: str,
             tsa_passphrase: str, org: str = DEFAULT_ORG,
             params: ScryptParams = DEFAULT_PARAMS, now: datetime | None = None) -> Lab:
        """Create the root CA, the Lab CA and the TSA."""
        path = Path(path)
        if (path / "lab.json").exists():
            raise LabSealError(f"{path} already contains a lab")
        now = now or utcnow()
        path.mkdir(parents=True, exist_ok=True)
        _write_text(path / "lab.json", json.dumps({
            "version": 1, "org": org, "created": to_iso(now),
            "scrypt": {"n": params.n, "r": params.r, "p": params.p}}, indent=2))
        lab = cls(path)

        root = CertificateAuthority.create_root("LabSeal Root CA", org=org, now=now)
        labca = root.create_subordinate("LabSeal Lab CA", now=now)
        lab._save_ca(ROOT, root, root_passphrase, now=now, crl_days=180)
        lab._save_ca(LABCA, labca, labca_passphrase, now=now, crl_days=7)
        _write_text(path / "trust" / "root.crt.pem", cert_to_pem(root.cert))

        # TSA: own key, own certificate with the critical timeStamping EKU.
        tsa_key = generate_signing_key()
        tsa_cert = labca.issue(build_csr(tsa_key, "LabSeal TSA"), profile=PROFILE_TSA,
                               role=ROLE_TSA, valid_days=1825, now=now)
        save_private_key(path / "tsa" / "tsa.key.enc", tsa_key, tsa_passphrase,
                         label="LabSeal TSA", params=params)
        _write_text(path / "tsa" / "tsa.crt.pem", cert_to_pem(tsa_cert))
        lab._save_ca(LABCA, labca, labca_passphrase, now=now, crl_days=7, write_key=False)
        return lab

    # ------------------------------------------------------------- the CAs
    def _ca_dir(self, which: str) -> Path:
        if which not in (ROOT, LABCA):
            raise LabSealError(f"unknown CA {which!r}")
        return self.path / which

    def _save_ca(self, which, ca: CertificateAuthority, passphrase: str, *,
                 now=None, crl_days=7, write_key=True) -> None:
        d = self._ca_dir(which)
        if write_key:
            save_private_key(d / "ca.key.enc", ca.key, passphrase,
                             label=f"{which} CA", params=self.params)
            _write_text(d / "ca.crt.pem", cert_to_pem(ca.cert))
        _write_text(d / "db.json", json.dumps(ca.db_to_json(), indent=2))
        crl = ca.generate_crl(now=now, next_update_days=crl_days)
        _write_text(d / "crl.pem", crl.public_bytes(serialization.Encoding.PEM).decode())

    def load_ca(self, which: str, passphrase: str) -> CertificateAuthority:
        d = self._ca_dir(which)
        ca = CertificateAuthority(key=load_private_key(d / "ca.key.enc", passphrase),
                                  cert=_read_cert(d / "ca.crt.pem"))
        ca.load_db(json.loads((d / "db.json").read_text(encoding="utf-8")))
        return ca

    def publish_crl(self, which: str, passphrase: str, *, now=None) -> None:
        """Re-sign the CRL (do this before next_update, e.g. daily via cron)."""
        ca = self.load_ca(which, passphrase)
        self._save_ca(which, ca, passphrase, now=now,
                      crl_days=180 if which == ROOT else 7, write_key=False)

    def ca_cert(self, which: str) -> x509.Certificate:
        return _read_cert(self._ca_dir(which) / "ca.crt.pem")

    # --------------------------------------------------------------- users
    def user_dir(self, name: str) -> Path:
        return self.path / "users" / check_name(name)

    def list_users(self) -> list[str]:
        d = self.path / "users"
        return sorted(p.name for p in d.iterdir() if p.is_dir()) if d.exists() else []

    def add_user(self, name: str, role: str, passphrase: str, labca_passphrase: str, *,
                 valid_days: int = 365, now: datetime | None = None) -> None:
        """Enrol a user: generate keys locally, send CSRs, receive certificates."""
        if role not in USER_ROLES:
            raise LabSealError(f"role must be one of {USER_ROLES}")
        d = self.user_dir(name)
        if (d / "sign.crt.pem").exists():
            raise LabSealError(f"user {name!r} already exists (use rotate)")
        self._enrol(name, role, passphrase, labca_passphrase, valid_days=valid_days, now=now)

    def _enrol(self, name, role, passphrase, labca_passphrase, *, valid_days, now):
        d = self.user_dir(name)
        labca = self.load_ca(LABCA, labca_passphrase)
        sign_key, enc_key = generate_signing_key(), generate_encryption_key()
        # 1) user side: keys + CSRs (the private keys never leave the user)
        sign_csr, enc_csr = build_csr(sign_key, name), build_csr(enc_key, name)
        # 2) CA side: verify proof of possession, attach role, sign
        sign_cert = labca.issue(sign_csr, profile=PROFILE_SIGNING, role=role,
                                valid_days=valid_days, now=now)
        enc_cert = labca.issue(enc_csr, profile=PROFILE_ENCRYPTION, role=role,
                               valid_days=valid_days, now=now)
        # 3) user side: store keys encrypted, certificates in clear (public)
        save_private_key(d / "sign.key.enc", sign_key, passphrase,
                         label=f"{name} signing", params=self.params)
        save_private_key(d / "enc.key.enc", enc_key, passphrase,
                         label=f"{name} encryption", params=self.params)
        _write_text(d / "sign.crt.pem", cert_to_pem(sign_cert))
        _write_text(d / "enc.crt.pem", cert_to_pem(enc_cert))
        self._save_ca(LABCA, labca, labca_passphrase, now=now, write_key=False)

    def user_cert(self, name: str, kind: str = "sign") -> x509.Certificate:
        path = self.user_dir(name) / f"{kind}.crt.pem"
        if not path.exists():
            raise LabSealError(f"no such user {name!r}")
        return _read_cert(path)

    def signer(self, name: str, passphrase: str) -> Signer:
        key = load_private_key(self.user_dir(name) / "sign.key.enc", passphrase)
        return Signer(key=key, cert=self.user_cert(name, "sign"), chain=[self.ca_cert(LABCA)])

    def recipient(self, name: str, passphrase: str) -> Recipient:
        key = load_private_key(self.user_dir(name) / "enc.key.enc", passphrase)
        return Recipient(key=key, cert=self.user_cert(name, "enc"))

    def revoke_user(self, name: str, labca_passphrase: str, *,
                    reason: str = "key_compromise", which=("sign", "enc"),
                    now: datetime | None = None) -> None:
        labca = self.load_ca(LABCA, labca_passphrase)
        for kind in which:
            labca.revoke(self.user_cert(name, kind).serial_number, reason, now)
        self._save_ca(LABCA, labca, labca_passphrase, now=now, write_key=False)

    def rotate_user(self, name: str, passphrase: str, labca_passphrase: str, *,
                    now: datetime | None = None, valid_days: int = 365) -> None:
        """Key rotation: archive the old keys/certs, enrol fresh keys with the
        same role, and revoke the old certificates as 'superseded'. Entries
        time-stamped before the rotation remain verifiable."""
        old = self.user_cert(name, "sign")
        role = get_role(old)
        self.load_ca(LABCA, labca_passphrase)  # fail early on wrong passphrase
        load_private_key(self.user_dir(name) / "sign.key.enc", passphrase)
        stamp = (now or utcnow()).strftime("%Y%m%dT%H%M%SZ")
        archive = self.user_dir(name) / "archive" / stamp
        archive.mkdir(parents=True, exist_ok=True)
        old_serials = []
        for kind in ("sign", "enc"):
            old_serials.append(self.user_cert(name, kind).serial_number)
            for suffix in ("crt.pem", "key.enc"):
                shutil.move(str(self.user_dir(name) / f"{kind}.{suffix}"),
                            str(archive / f"{kind}.{suffix}"))
        self._enrol(name, role, passphrase, labca_passphrase, valid_days=valid_days, now=now)
        labca = self.load_ca(LABCA, labca_passphrase)
        for serial in old_serials:
            labca.revoke(serial, "superseded", now)
        self._save_ca(LABCA, labca, labca_passphrase, now=now, write_key=False)

    # ----------------------------------------------------------------- TSA
    def tsa(self, passphrase: str, clock: Callable[[], datetime] | None = None
            ) -> TimestampAuthority:
        key = load_private_key(self.path / "tsa" / "tsa.key.enc", passphrase)
        return TimestampAuthority(key, _read_cert(self.path / "tsa" / "tsa.crt.pem"),
                                  chain=[self.ca_cert(LABCA)],
                                  **({"clock": clock} if clock else {}))

    # ------------------------------------------------------------ verifying
    def trust_store(self) -> TrustStore:
        crls = [x509.load_pem_x509_crl((self._ca_dir(w) / "crl.pem").read_bytes())
                for w in (ROOT, LABCA)]
        return TrustStore(roots=[_read_cert(self.path / "trust" / "root.crt.pem")],
                          intermediates=[self.ca_cert(LABCA)], crls=crls)

    def validator(self) -> CertificateValidator:
        return CertificateValidator(self.trust_store())

    # ------------------------------------------------------------ notebooks
    def notebook(self, notebook_id: str) -> Notebook:
        return Notebook(self.path / "notebooks" / f"{check_name(notebook_id)}.jsonl",
                        notebook_id)

    def verify(self, notebook_id: str, *, now: datetime | None = None):
        nb = self.notebook(notebook_id)
        return verify_notebook(nb.entries, nb.notebook_id, self.validator(), now=now)

    def encrypt_for(self, plaintext: bytes, sender: Signer, recipients: list[str], *,
                    now: datetime | None = None) -> dict:
        certs = [self.user_cert(r, "enc") for r in recipients]
        return hybrid_encrypt(plaintext, recipients=certs,
                              sender_fingerprint=sender.fingerprint,
                              validator=self.validator(), now=now)

    def decrypt_entry(self, entry: dict, recipient: Recipient) -> bytes:
        return hybrid_decrypt(entry["content"], recipient,
                              expected_sender=entry["body"]["author"]["cert_sha256"])
