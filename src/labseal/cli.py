"""`labseal` command-line interface.

Passphrases are read interactively (getpass: not echoed, not stored in shell
history). For scripted demos they can come from environment variables
LABSEAL_PASS_<NAME>, e.g. LABSEAL_PASS_ROOT, LABSEAL_PASS_LABCA,
LABSEAL_PASS_TSA, LABSEAL_PASS_ALICE. Environment variables are visible to
other processes of the same user, so that is a demo convenience only.

Exit status: 0 = success / notebook verified, 1 = verification failed,
2 = usage or other error.
"""

from __future__ import annotations

import argparse
import getpass
import os
import sys
from pathlib import Path

from cryptography import x509

from . import __version__
from .auth import new_challenge, respond, verify_response
from .encoding import cert_fingerprint
from .errors import LabSealError, VerificationError
from .keystore import DEFAULT_PARAMS, FAST_INSECURE_PARAMS
from .lab import LABCA, ROOT, Lab
from .pki import REVOCATION_REASONS, USER_ROLES, get_common_name, get_role
from .verifier import CertificateValidator

OK, BAD, WARN = "\u2714", "\u2718", "!"


def get_passphrase(label: str, *, confirm: bool = False) -> str:
    env = os.environ.get(f"LABSEAL_PASS_{label.upper().replace('-', '_')}")
    if env is not None:
        return env
    p = getpass.getpass(f"Passphrase for {label}: ")
    if confirm and getpass.getpass(f"Repeat passphrase for {label}: ") != p:
        raise LabSealError("passphrases do not match")
    return p


def _lab(args) -> Lab:
    return Lab(args.lab)


# ------------------------------------------------------------------ commands

def cmd_init(args) -> int:
    params = FAST_INSECURE_PARAMS if args.fast_insecure_kdf else DEFAULT_PARAMS
    lab = Lab.init(args.lab, org=args.org, params=params,
                   root_passphrase=get_passphrase("root", confirm=True),
                   labca_passphrase=get_passphrase("labca", confirm=True),
                   tsa_passphrase=get_passphrase("tsa", confirm=True))
    print(f"{OK} Created lab at {lab.path}")
    print(f"  Root CA : {cert_fingerprint(lab.ca_cert(ROOT))[:32]}...  (trust anchor)")
    print(f"  Lab CA  : {cert_fingerprint(lab.ca_cert(LABCA))[:32]}...")
    print(f"  Trust anchor to distribute: {lab.path / 'trust' / 'root.crt.pem'}")
    return 0


def cmd_user_add(args) -> int:
    lab = _lab(args)
    lab.add_user(args.name, args.role, get_passphrase(args.name, confirm=True),
                 get_passphrase("labca"), valid_days=args.days)
    cert = lab.user_cert(args.name)
    print(f"{OK} Enrolled {args.name!r} as {args.role}; signing cert serial "
          f"{cert.serial_number:x}, valid until {cert.not_valid_after_utc:%Y-%m-%d}")
    return 0


def cmd_user_list(args) -> int:
    lab = _lab(args)
    validator = lab.validator()
    for name in lab.list_users():
        cert = lab.user_cert(name)
        r = validator.validate(cert, extra_intermediates=[lab.ca_cert(LABCA)])
        mark = OK if r.ok else BAD
        print(f"{mark} {name:<14} role={get_role(cert):<11} "
              f"expires={cert.not_valid_after_utc:%Y-%m-%d}  {r.reason.value}")
    return 0


def _describe_cert(cert: x509.Certificate) -> None:
    print(f"  Subject    : {cert.subject.rfc4514_string()}")
    print(f"  Issuer     : {cert.issuer.rfc4514_string()}")
    print(f"  Serial     : {cert.serial_number:x}")
    print(f"  Valid      : {cert.not_valid_before_utc} -> {cert.not_valid_after_utc}")
    print(f"  Public key : {type(cert.public_key()).__name__.lstrip('_')}")
    print(f"  SHA-256    : {cert_fingerprint(cert)}")
    for ext in cert.extensions:
        crit = " (critical)" if ext.critical else ""
        value = ext.value
        if isinstance(value, x509.SubjectKeyIdentifier):
            shown = value.digest.hex()
        elif isinstance(value, x509.AuthorityKeyIdentifier):
            shown = (value.key_identifier or b"").hex()
        elif isinstance(value, x509.KeyUsage):
            flags = ["digital_signature", "content_commitment", "key_encipherment",
                     "key_cert_sign", "crl_sign"]
            shown = ", ".join(f for f in flags if getattr(value, f))
        elif isinstance(value, x509.ExtendedKeyUsage):
            shown = ", ".join(oid._name for oid in value)
        else:
            shown = str(value)
        print(f"  {ext.oid._name}{crit}: {shown}")


def cmd_user_show(args) -> int:
    lab = _lab(args)
    for kind in ("sign", "enc"):
        print(f"[{args.name} - {kind} certificate]")
        _describe_cert(lab.user_cert(args.name, kind))
    return 0


def cmd_user_revoke(args) -> int:
    lab = _lab(args)
    lab.revoke_user(args.name, get_passphrase("labca"), reason=args.reason)
    print(f"{OK} Revoked {args.name!r} ({args.reason}); new CRL published")
    return 0


def cmd_user_rotate(args) -> int:
    lab = _lab(args)
    lab.rotate_user(args.name, get_passphrase(args.name), get_passphrase("labca"))
    print(f"{OK} Rotated keys for {args.name!r}; old certificates revoked as 'superseded'")
    return 0


def cmd_crl_publish(args) -> int:
    lab = _lab(args)
    lab.publish_crl(args.ca, get_passphrase(args.ca))
    print(f"{OK} Published fresh CRL for {args.ca}")
    return 0


def cmd_crl_show(args) -> int:
    lab = _lab(args)
    for crl in lab.trust_store().crls:
        print(f"CRL from {crl.issuer.rfc4514_string()}")
        print(f"  this update {crl.last_update_utc}, next update {crl.next_update_utc}")
        for rc in crl:
            try:
                reason = rc.extensions.get_extension_for_class(x509.CRLReason).value.reason.value
            except x509.ExtensionNotFound:
                reason = "unspecified"
            print(f"  revoked serial {rc.serial_number:x} at {rc.revocation_date_utc} ({reason})")
    return 0


def cmd_entry_add(args) -> int:
    lab = _lab(args)
    if (args.text is None) == (args.file is None):
        raise LabSealError("give exactly one of --text or --file")
    text = args.text if args.text is not None else Path(args.file).read_text(encoding="utf-8")
    signer = lab.signer(args.user, get_passphrase(args.user))
    content = text
    if args.encrypt_to:
        recipients = [r.strip() for r in args.encrypt_to.split(",") if r.strip()]
        if args.user not in recipients:
            recipients.append(args.user)  # author can always read their own entry
        content = lab.encrypt_for(text.encode("utf-8"), signer, recipients)
    nb = lab.notebook(args.notebook)
    entry = nb.append(signer, lab.tsa(get_passphrase("tsa")), content, title=args.title)
    b = entry["body"]
    print(f"{OK} Entry {b['index']} added to {args.notebook!r} by {args.user} "
          f"({b['content']['type']}); entry hash {entry['entry_hash'][:16]}...")
    return 0


def cmd_entry_countersign(args) -> int:
    lab = _lab(args)
    nb = lab.notebook(args.notebook)
    if not 0 <= args.index < len(nb.entries):
        raise LabSealError(f"no entry {args.index}")
    entry = nb.countersign(lab.signer(args.user, get_passphrase(args.user)),
                           lab.tsa(get_passphrase("tsa")), args.index, args.comment)
    print(f"{OK} {args.user} countersigned entry {args.index} "
          f"(new entry {entry['body']['index']})")
    return 0


def cmd_entry_decrypt(args) -> int:
    lab = _lab(args)
    nb = lab.notebook(args.notebook)
    entry = nb.entries[args.index]
    if entry["body"]["content"]["type"] != "encrypted":
        print(entry["content"])
        return 0
    # verify before trusting decrypted output
    report = lab.verify(args.notebook)
    if not report.entries[args.index].ok:
        print(f"{WARN} entry {args.index} FAILED verification; refusing to decrypt",
              file=sys.stderr)
        return 1
    print(lab.decrypt_entry(entry, lab.recipient(args.user, get_passphrase(args.user)))
          .decode("utf-8"))
    return 0


def cmd_notebook_show(args) -> int:
    lab = _lab(args)
    for e in lab.notebook(args.notebook).entries:
        b = e["body"]
        if b["content"]["type"] == "text":
            content = e["content"]
        else:
            names = ", ".join(r["cn"] for r in e["content"]["header"]["recipients"])
            content = f"<encrypted for {names}>"
        print(f"#{b['index']} [{b['kind']}] {b['title']!r} by {b['author']['cn']} "
              f"({b['author']['role']}) at {e['timestamp']['body']['gen_time']}")
        print(f"    {content}")
    return 0


def cmd_notebook_verify(args) -> int:
    lab = _lab(args)
    report = lab.verify(args.notebook)
    print(f"Verifying notebook {args.notebook!r} ({len(report.entries)} entries) "
          f"against trust anchor {lab.path / 'trust' / 'root.crt.pem'}")
    for e in report.entries:
        mark = OK if e.ok else BAD
        when = e.trusted_time.isoformat() if e.trusted_time else "no trusted time"
        print(f"{mark} #{e.index} [{e.kind}] {e.title!r} by {e.author} ({e.role}) @ {when}")
        for reason, detail in e.failures:
            print(f"     {BAD} {reason.value}: {detail}")
        for w in e.warnings:
            print(f"     {WARN} {w}")
    print(f"{OK} NOTEBOOK VALID" if report.ok else f"{BAD} NOTEBOOK INVALID")
    return 0 if report.ok else 1


def cmd_cert_verify(args) -> int:
    """Validate any certificate file (e.g. one Mallory sends you)."""
    lab = _lab(args)
    certs = x509.load_pem_x509_certificates(Path(args.pem).read_bytes())
    r = CertificateValidator(lab.trust_store()).validate(
        certs[0], extra_intermediates=certs[1:], purpose=args.purpose)
    print(f"{OK if r.ok else BAD} {get_common_name(certs[0])}: {r.reason.value} {r.detail}")
    return 0 if r.ok else 1


def cmd_auth(args) -> int:
    lab = _lab(args)
    challenge = new_challenge("labseal-cli")
    print(f"Challenge nonce: {challenge['nonce']}")
    response = respond(challenge, lab.signer(args.user, get_passphrase(args.user)))
    cn, role = verify_response(response, challenge, lab.validator())
    print(f"{OK} Authenticated {cn!r} with role {role!r} (proved possession of private key)")
    return 0


# ------------------------------------------------------------------- parser

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="labseal", description=__doc__.split("\n\n")[0])
    p.add_argument("--version", action="version", version=f"labseal {__version__}")
    p.add_argument("--lab", default=os.environ.get("LABSEAL_LAB", "lab"),
                   help="lab directory (default: $LABSEAL_LAB or ./lab)")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("init", help="create Root CA, Lab CA and TSA")
    s.add_argument("--org", default="LabSeal Demo Lab")
    s.add_argument("--fast-insecure-kdf", action="store_true",
                   help="cheap scrypt cost for demos/tests ONLY")
    s.set_defaults(func=cmd_init)

    user = sub.add_parser("user", help="manage identities").add_subparsers(
        dest="sub", required=True)
    s = user.add_parser("add", help="enrol a user (keys + certificates)")
    s.add_argument("name")
    s.add_argument("--role", choices=USER_ROLES, default="researcher")
    s.add_argument("--days", type=int, default=365, help="certificate lifetime")
    s.set_defaults(func=cmd_user_add)
    s = user.add_parser("list", help="list users and certificate status")
    s.set_defaults(func=cmd_user_list)
    s = user.add_parser("show", help="print a user's certificates")
    s.add_argument("name")
    s.set_defaults(func=cmd_user_show)
    s = user.add_parser("revoke", help="revoke a user's certificates")
    s.add_argument("name")
    s.add_argument("--reason", choices=sorted(REVOCATION_REASONS), default="key_compromise")
    s.set_defaults(func=cmd_user_revoke)
    s = user.add_parser("rotate", help="replace a user's keys (old certs -> superseded)")
    s.add_argument("name")
    s.set_defaults(func=cmd_user_rotate)

    crl = sub.add_parser("crl", help="certificate revocation lists").add_subparsers(
        dest="sub", required=True)
    s = crl.add_parser("publish", help="re-sign a fresh CRL")
    s.add_argument("--ca", choices=[ROOT, LABCA], default=LABCA)
    s.set_defaults(func=cmd_crl_publish)
    s = crl.add_parser("show", help="list revoked certificates")
    s.set_defaults(func=cmd_crl_show)

    entry = sub.add_parser("entry", help="write / read entries").add_subparsers(
        dest="sub", required=True)
    s = entry.add_parser("add", help="sign, time-stamp and append an entry")
    s.add_argument("notebook")
    s.add_argument("--user", required=True)
    s.add_argument("--title", default="")
    s.add_argument("--text")
    s.add_argument("--file")
    s.add_argument("--encrypt-to", help="comma-separated users who may read it")
    s.set_defaults(func=cmd_entry_add)
    s = entry.add_parser("countersign", help="supervisor witnesses an entry")
    s.add_argument("notebook")
    s.add_argument("index", type=int)
    s.add_argument("--user", required=True)
    s.add_argument("--comment", default="Witnessed and understood.")
    s.set_defaults(func=cmd_entry_countersign)
    s = entry.add_parser("decrypt", help="decrypt an encrypted entry")
    s.add_argument("notebook")
    s.add_argument("index", type=int)
    s.add_argument("--user", required=True)
    s.set_defaults(func=cmd_entry_decrypt)

    nbp = sub.add_parser("notebook", help="inspect notebooks").add_subparsers(
        dest="sub", required=True)
    s = nbp.add_parser("show")
    s.add_argument("notebook")
    s.set_defaults(func=cmd_notebook_show)
    s = nbp.add_parser("verify", help="verify every signature, link, stamp and certificate")
    s.add_argument("notebook")
    s.set_defaults(func=cmd_notebook_verify)

    s = sub.add_parser("cert-verify", help="validate a PEM certificate (chain) file")
    s.add_argument("pem")
    s.add_argument("--purpose", choices=["signing", "encryption", "tsa"], default="signing")
    s.set_defaults(func=cmd_cert_verify)

    s = sub.add_parser("auth", help="challenge-response login demo")
    s.add_argument("user")
    s.set_defaults(func=cmd_auth)
    return p


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):  # never crash on a non-UTF-8 console
        try:
            stream.reconfigure(errors="replace")
        except (AttributeError, ValueError):
            pass
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except VerificationError as exc:
        print(f"{BAD} verification failed: {exc}", file=sys.stderr)
        return 1
    except (LabSealError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
