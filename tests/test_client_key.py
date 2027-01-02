"""The client key: made once, published as a public set, refused when unusable."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import stat
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

from mcp_app import client_key

# File modes and owners mean nothing on Windows; the Linux run covers them.
posix_only = pytest.mark.skipif(os.name == "nt", reason="needs POSIX modes and owners")


def _pem(key: ec.EllipticCurvePrivateKey | rsa.RSAPrivateKey) -> bytes:
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


def test_a_missing_key_is_made_once(tmp_path: Path) -> None:
    path = tmp_path / "private" / "client.key"
    first = client_key.load_or_create(path)
    pem = path.read_bytes()
    assert client_key.load_or_create(path).kid == first.kid
    assert path.read_bytes() == pem


def test_the_public_set_has_public_members_only(tmp_path: Path) -> None:
    (entry,) = client_key.load_or_create(tmp_path / "client.key").public_jwks()["keys"]
    assert set(entry) == {"kty", "crv", "x", "y", "kid", "use", "alg"}
    fixed = (entry["kty"], entry["crv"], entry["use"], entry["alg"])
    assert fixed == ("EC", "P-256", "sig", "ES256")
    canonical = json.dumps(
        {name: entry[name] for name in ("crv", "kty", "x", "y")},
        sort_keys=True,
        separators=(",", ":"),
    )
    thumbprint = base64.urlsafe_b64encode(hashlib.sha256(canonical.encode()).digest())
    assert entry["kid"] == thumbprint.rstrip(b"=").decode()


def test_the_signature_verifies(tmp_path: Path) -> None:
    private = ec.generate_private_key(ec.SECP256R1())
    path = tmp_path / "client.key"
    path.write_bytes(_pem(private))
    signature = client_key.load(path).sign(b"header.claims")
    assert len(signature) == 64
    der = encode_dss_signature(
        int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big")
    )
    private.public_key().verify(der, b"header.claims", ec.ECDSA(hashes.SHA256()))


def test_other_content_is_refused_without_showing_it(tmp_path: Path) -> None:
    path = tmp_path / "client.key"
    path.write_text("not a key at all", encoding="ascii")
    with pytest.raises(client_key.ClientKeyError, match="PEM private key") as caught:
        client_key.load(path)
    assert "not a key at all" not in str(caught.value)
    for other in (ec.generate_private_key(ec.SECP384R1()),
                  rsa.generate_private_key(public_exponent=65537, key_size=3072)):
        path.write_bytes(_pem(other))
        with pytest.raises(client_key.ClientKeyError, match="P-256"):
            client_key.load(path)


def test_the_command_writes_the_set_once(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    key, jwks = tmp_path / "private" / "client.key", tmp_path / "jwks.json"
    arguments = ["--key", str(key), "--jwks", str(jwks)]
    assert client_key.main(arguments) == 0
    assert "written" in capsys.readouterr().out
    assert json.loads(jwks.read_text(encoding="utf-8")) == client_key.load(key).public_jwks()
    assert client_key.main(arguments) == 0
    assert "unchanged" in capsys.readouterr().out
    assert list(tmp_path.glob(".jwks*")) == []


def test_the_command_fails_without_replacing_a_broken_key(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    key, jwks = tmp_path / "client.key", tmp_path / "jwks.json"
    key.write_text("broken", encoding="ascii")
    assert client_key.main(["--key", str(key), "--jwks", str(jwks)]) == 1
    assert "client.key" in capsys.readouterr().err
    assert key.read_text(encoding="ascii") == "broken" and not jwks.exists()


@posix_only
def test_modes_and_owner(tmp_path: Path) -> None:
    key, jwks = tmp_path / "private" / "client.key", tmp_path / "jwks.json"
    owner = f"{os.getuid()}:{os.getgid()}"
    assert client_key.main(["--key", str(key), "--jwks", str(jwks), "--owner", owner]) == 0
    assert stat.S_IMODE(key.stat().st_mode) == 0o600
    assert stat.S_IMODE(jwks.stat().st_mode) == 0o644


@posix_only
def test_a_linked_key_is_refused(tmp_path: Path) -> None:
    real = tmp_path / "elsewhere.key"
    client_key.load_or_create(real)
    link = tmp_path / "client.key"
    link.symlink_to(real)
    assert client_key.main(["--key", str(link), "--jwks", str(tmp_path / "jwks.json")]) == 1
