"""User key generation, CSRs and the in-memory `Signer` / `Recipient` objects.

Every user gets TWO key pairs, each with its own certificate (key separation):

  * a signing key   - Ed25519          - certificate profile "signing"
  * an encryption key - RSA-3072        - certificate profile "encryption"

Why separate keys? Signing and decryption keys have opposite lifecycle
needs. A signing key should be destroyed when replaced (so nobody can sign in
your name afterwards), while an old decryption key may have to be kept to read
old data. Using one key for both also opens cross-protocol attacks (tricking
a "decrypt" operation into producing a signature). KeyUsage extensions in the
two certificates enforce the split: the verifier refuses an entry signed with
a certificate that is not marked for digitalSignature.

Why Ed25519 for signatures? 128-bit security, small (32-byte keys, 64-byte
signatures), fast, and *deterministic* - it does not need a random nonce per
signature, so the class of bugs that leaked the PlayStation 3 ECDSA key
(nonce reuse) cannot happen.

Why RSA-3072 for encryption? RSA-OAEP key wrapping is the classic, widely
taught hybrid-encryption construction and RSA-3072 gives ~128-bit security,
matching AES-256/Ed25519 well enough (NIST SP 800-57).
"""

from __future__ import annotations

from dataclasses import dataclass, field

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa

from .encoding import cert_fingerprint
from .pki import get_common_name, get_role, make_name

RSA_KEY_BITS = 3072
RSA_PUBLIC_EXPONENT = 65537


def generate_signing_key() -> ed25519.Ed25519PrivateKey:
    return ed25519.Ed25519PrivateKey.generate()


def generate_encryption_key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=RSA_PUBLIC_EXPONENT,
                                    key_size=RSA_KEY_BITS)


def build_csr(private_key, common_name: str) -> x509.CertificateSigningRequest:
    """Create a CSR, signed by `private_key` (this is the proof of possession)."""
    algorithm = None if isinstance(private_key, ed25519.Ed25519PrivateKey) \
        else hashes.SHA256()
    return (x509.CertificateSigningRequestBuilder()
            .subject_name(make_name(common_name))
            .sign(private_key, algorithm))


@dataclass
class Signer:
    """Everything needed to produce a signature that others can verify:
    the private key, its certificate, and the CA certificates up to (but not
    including) the root, so a verifier can build the chain."""

    key: ed25519.Ed25519PrivateKey
    cert: x509.Certificate
    chain: list[x509.Certificate] = field(default_factory=list)

    @property
    def common_name(self) -> str:
        return get_common_name(self.cert) or "?"

    @property
    def role(self) -> str | None:
        return get_role(self.cert)

    @property
    def fingerprint(self) -> str:
        return cert_fingerprint(self.cert)


@dataclass
class Recipient:
    """A decryption identity: the RSA private key and its encryption cert."""

    key: rsa.RSAPrivateKey
    cert: x509.Certificate

    @property
    def fingerprint(self) -> str:
        return cert_fingerprint(self.cert)
