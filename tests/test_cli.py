"""End-to-end tests through the command-line interface (cli.py)."""

import json

import pytest

from labseal.cli import main

PASS = {"ROOT": "root-passphrase-1", "LABCA": "labca-passphrase-1",
        "TSA": "tsa-passphrase-12", "ALICE": "alice-passphrase", "BOB": "bob-passphrase-1",
        "SUPERVISOR": "supervisor-pass1"}


@pytest.fixture
def lab(tmp_path, monkeypatch):
    for k, v in PASS.items():
        monkeypatch.setenv(f"LABSEAL_PASS_{k}", v)
    path = tmp_path / "lab"

    def run(*args):
        return main(["--lab", str(path), *args])

    assert run("init", "--fast-insecure-kdf") == 0
    assert run("user", "add", "alice") == 0
    assert run("user", "add", "bob") == 0
    assert run("user", "add", "supervisor", "--role", "supervisor") == 0
    return path, run


def test_full_workflow(lab, capsys):
    """Proves: the documented CLI workflow works end to end."""
    _, run = lab
    assert run("entry", "add", "nb", "--user", "alice", "--title", "t", "--text", "hello") == 0
    assert run("entry", "add", "nb", "--user", "alice", "--text", "secret",
               "--encrypt-to", "bob") == 0
    assert run("entry", "countersign", "nb", "0", "--user", "supervisor") == 0
    assert run("notebook", "verify", "nb") == 0
    capsys.readouterr()
    assert run("entry", "decrypt", "nb", "1", "--user", "bob") == 0
    assert capsys.readouterr().out.strip() == "secret"
    assert run("entry", "decrypt", "nb", "1", "--user", "supervisor") == 1
    assert run("auth", "alice") == 0
    assert run("user", "list") == 0
    assert run("crl", "show") == 0


def test_tampered_file_fails_verification(lab, capsys):
    """Proves: editing the notebook file on disk is caught by `notebook verify` (exit 1)."""
    path, run = lab
    run("entry", "add", "nb", "--user", "alice", "--text", "yield 42%")
    f = path / "notebooks" / "nb.jsonl"
    entry = json.loads(f.read_text())
    entry["content"] = "yield 92%"
    f.write_text(json.dumps(entry) + "\n")
    assert run("notebook", "verify", "nb") == 1
    assert "content_modified" in capsys.readouterr().out


def test_revoked_user_flagged(lab, capsys):
    """Proves: revocation through the CLI is reflected in verification."""
    _, run = lab
    run("entry", "add", "nb", "--user", "bob", "--text", "x")
    assert run("user", "revoke", "bob") == 0
    assert run("notebook", "verify", "nb") == 1
    assert "cert_revoked" in capsys.readouterr().out


def test_rotation_keeps_history_valid(lab):
    """Proves: key rotation does not invalidate earlier entries."""
    _, run = lab
    run("entry", "add", "nb", "--user", "alice", "--text", "before")
    assert run("user", "rotate", "alice") == 0
    run("entry", "add", "nb", "--user", "alice", "--text", "after")
    assert run("notebook", "verify", "nb") == 0


def test_path_traversal_name_rejected(lab):
    """Proves: user/notebook names cannot escape the lab directory."""
    _, run = lab
    assert run("entry", "add", "../../evil", "--user", "alice", "--text", "x") == 2


def test_wrong_passphrase(lab, monkeypatch):
    """Proves: a wrong passphrase cannot unlock a signing key via the CLI."""
    _, run = lab
    monkeypatch.setenv("LABSEAL_PASS_ALICE", "wrong-passphrase-123")
    assert run("entry", "add", "nb", "--user", "alice", "--text", "x") == 2
