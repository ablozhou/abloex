"""Internal signed envelopes, deliberately not OAuth/JWT credentials."""

import base64
import hashlib
import json
import os
from pathlib import Path
import tempfile

import shutil
import subprocess

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .models import SecurityError, canonical


def encode(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def decode(value: str) -> bytes:
    return base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True)


def _check_windows_key_permissions(path: Path) -> None:
    """Check that key file on Windows is not accessible to Everyone, Anonymous or Guests."""
    icacls = shutil.which("icacls")
    if not icacls:
        return
    try:
        res = subprocess.run([icacls, str(path)], capture_output=True, text=True, timeout=5)
        if res.returncode != 0:
            return
        output = res.stdout.upper()
        forbidden = ("EVERYONE:", "ANONYMOUS LOGON:", "BUILTIN\\GUESTS:", "S-1-1-0:")
        for marker in forbidden:
            if marker in output:
                raise SecurityError("INSECURE_KEY_PERMISSIONS")
    except (subprocess.SubprocessError, OSError):
        return


class PermitVerifier:
    def __init__(self, public_key: Ed25519PublicKey, issuer: str = "abloex-local"):
        self.public_key = public_key
        self.issuer = issuer
        raw = public_key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        self.key_id = hashlib.sha256(raw).hexdigest()[:24]

    def verify(self, token: str, *, audience: str, now: float) -> dict:
        try:
            if not isinstance(token, str) or len(token) > 8192:
                raise ValueError("Invalid token length")
            payload, signature = token.split(".")
            raw = decode(payload)
            self.public_key.verify(decode(signature), raw)
            claims = json.loads(raw)
            if canonical(claims).encode() != raw:
                raise ValueError("Noncanonical claims")
            if claims["issuer"] != self.issuer or claims["kid"] != self.key_id:
                raise ValueError("Invalid issuer/key")
            if claims["audience"] != audience or claims["type"] != "abloex-execution-v1":
                raise ValueError("Invalid audience/type")
            if not claims["issued_at"] <= now < claims["expires_at"]:
                raise ValueError("Expired/not yet valid")
            return claims
        except (InvalidSignature, ValueError, KeyError, TypeError, UnicodeError) as exc:
            raise SecurityError("INVALID_PERMIT") from exc


class PermitSigner:
    def __init__(self, private_key: Ed25519PrivateKey):
        self._key = private_key
        self.verifier = PermitVerifier(private_key.public_key())

    @classmethod
    def load_or_create(cls, path: str | Path):
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        if not path.exists():
            key = Ed25519PrivateKey.generate()
            raw = key.private_bytes(
                serialization.Encoding.Raw,
                serialization.PrivateFormat.Raw,
                serialization.NoEncryption(),
            )
            fd, temp_path = tempfile.mkstemp(prefix=".key-", dir=path.parent)
            try:
                with os.fdopen(fd, "wb") as stream:
                    stream.write(raw)
                    stream.flush()
                    os.fsync(stream.fileno())
                try:
                    # Publish a fully written key without replacing a concurrent creator's key.
                    if os.name == "nt":
                        os.rename(temp_path, path)  # Windows refuses to replace an existing target.
                    else:
                        os.link(temp_path, path)
                except FileExistsError:
                    pass
            finally:
                if os.path.exists(temp_path):
                    os.unlink(temp_path)
        if os.name != "nt":
            if path.stat().st_mode & 0o077:
                raise SecurityError("INSECURE_KEY_PERMISSIONS")
        else:
            _check_windows_key_permissions(path)
        return cls(Ed25519PrivateKey.from_private_bytes(path.read_bytes()))

    def sign(self, claims: dict) -> str:
        raw = canonical(claims).encode("utf-8")
        return encode(raw) + "." + encode(self._key.sign(raw))
