"""The key of this server's client: made on the host, published for the platform.

Reading a person's preferences takes an exchanged token, and the exchange
authenticates this server's client with ``private_key_jwt``. The private key is
made where the server runs and stays there. Only its public JWK set leaves, in a
file the platform reads (manifest ``client_keys``) and registers at the client.

As a command, for a one-shot step before the server starts::

    python -m mcp_app.client_key --key <file> --jwks <file> [--owner <uid>:<gid>]

A missing key is made (EC P-256, mode 0600); an existing one is never replaced.
The public set is written when it differs. ``--owner`` hands the key and its
folder to the account the server runs as. No message names key material.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import sys
from collections.abc import Sequence
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

# Not every system has the flag; where it is missing, O_EXCL alone guards.
_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)


class ClientKeyError(Exception):
    """The key or its public set cannot be used; names the file, never its content."""


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _coordinate(value: int) -> str:
    return _b64url(value.to_bytes(32, "big"))


class ClientKey:
    """A P-256 key: signs client assertions (ES256) and knows its public JWK."""

    alg = "ES256"

    def __init__(self, key: ec.EllipticCurvePrivateKey) -> None:
        numbers = key.public_key().public_numbers()
        public = {
            "kty": "EC",
            "crv": "P-256",
            "x": _coordinate(numbers.x),
            "y": _coordinate(numbers.y),
        }
        # RFC 7638 thumbprint: the required members in order, without blanks.
        canonical = json.dumps(public, sort_keys=True, separators=(",", ":"))
        self._kid = _b64url(hashlib.sha256(canonical.encode("ascii")).digest())
        self._public = public
        self._key = key

    def __repr__(self) -> str:
        return f"ClientKey(kid={self._kid!r})"

    @property
    def kid(self) -> str:
        return self._kid

    def sign(self, signing_input: bytes) -> bytes:
        # JWS wants the raw r || s form, not DER.
        r, s = decode_dss_signature(self._key.sign(signing_input, ec.ECDSA(hashes.SHA256())))
        return r.to_bytes(32, "big") + s.to_bytes(32, "big")

    def public_jwks(self) -> dict[str, list[dict[str, str]]]:
        """The public key set the platform registers; no private member."""
        return {"keys": [{**self._public, "kid": self._kid, "use": "sig", "alg": self.alg}]}


def load(path: Path) -> ClientKey:
    """The key of the PEM file at ``path`` (P-256, unencrypted)."""
    try:
        key = serialization.load_pem_private_key(path.read_bytes(), password=None)
    except (OSError, ValueError, TypeError) as exc:
        raise ClientKeyError(
            f"{path} cannot be read as a PEM private key ({type(exc).__name__})"
        ) from None
    if isinstance(key, ec.EllipticCurvePrivateKey) and isinstance(key.curve, ec.SECP256R1):
        return ClientKey(key)
    raise ClientKeyError(f"{path} must hold a P-256 key")


def load_or_create(path: Path) -> ClientKey:
    """The key at ``path``; a missing one is made, readable by its owner only."""
    if path.exists():
        return load(path)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    pem = ec.generate_private_key(ec.SECP256R1()).private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    # O_EXCL: a key that appeared meanwhile is never overwritten.
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NOFOLLOW, 0o600)
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(pem)
    return load(path)


def publish(key: ClientKey, path: Path) -> bool:
    """Write the public set to ``path`` (mode 0644) unless it is there already.

    The file is replaced by rename, so the platform never reads half of it.
    Returns True when it was written.
    """
    document = json.dumps(key.public_jwks(), indent=2, sort_keys=True) + "\n"
    if not path.is_symlink() and path.is_file() and path.read_bytes() == document.encode():
        return False
    temporary = path.with_name(f".{path.name}.tmp")
    temporary.unlink(missing_ok=True)
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NOFOLLOW, 0o644)
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(document.encode())
    os.chmod(temporary, 0o644)  # a narrow umask must not hide it from the platform
    temporary.replace(path)
    return True


def _owner(value: str) -> tuple[int, int]:
    uid, _, gid = value.partition(":")
    if not uid.isdigit() or not gid.isdigit():
        raise argparse.ArgumentTypeError("expected <uid>:<gid>")
    return int(uid), int(gid)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m mcp_app.client_key", description=__doc__)
    parser.add_argument("--key", type=Path, required=True, help="private key file (PEM)")
    parser.add_argument("--jwks", type=Path, required=True, help="file of the public key set")
    parser.add_argument("--owner", type=_owner, help="uid:gid the key belongs to")
    args = parser.parse_args(argv)
    try:
        if args.key.is_symlink() or args.key.parent.is_symlink():
            raise ClientKeyError(f"{args.key} or its folder is a symbolic link")
        key = load_or_create(args.key)
        if args.owner is not None:
            for item in (args.key.parent, args.key):
                os.chown(item, *args.owner, follow_symlinks=False)
        written = publish(key, args.jwks)
    except (ClientKeyError, OSError) as exc:
        reason = str(exc) if isinstance(exc, ClientKeyError) else (
            f"{exc.filename}: {exc.strerror}"
        )
        print(f"client key: {reason}", file=sys.stderr)
        return 1
    state = "written" if written else "unchanged"
    print(f"client key: public key set {state} (kid {key.kid})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
