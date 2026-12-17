"""LabSeal: a PKI-backed, tamper-evident electronic lab notebook.

Each notebook entry is:
  * digitally signed by the researcher who wrote it (Ed25519, X.509 certificate),
  * linked to the previous entry by a SHA-256 hash chain (so deletion or
    reordering is detectable),
  * time-stamped by a Timestamp Authority (so we can prove *when* it was signed),
  * optionally encrypted for named colleagues with hybrid AES-256-GCM + RSA-OAEP.

The package is split into small modules so each security mechanism can be
read, tested and explained on its own:

  encoding   canonical JSON, base64, hashing and time helpers
  errors     exception types and the Reason codes the verifier reports
  keystore   passphrase-protected private-key files (scrypt + AES-256-GCM)
  pki        certificate authorities, certificate profiles, CRLs
  identity   user key generation and certificate signing requests (CSRs)
  verifier   certificate-path validation, expiry, revocation, roles
  tsa        a simple Timestamp Authority
  hybrid     hybrid encryption (AES-256-GCM data key wrapped with RSA-OAEP)
  notebook   signed, hash-chained, time-stamped notebook entries
  auth       challenge-response authentication (proof of private-key possession)
  lab        a filesystem "lab" workspace that ties everything together
  cli        the `labseal` command-line interface
"""

__version__ = "1.0.0"
