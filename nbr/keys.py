"""Ed25519 signing keys for receipts. The private key never goes into a receipt."""

from __future__ import annotations

import os
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from .canonical import sha256_hex


def generate(out_prefix: Path) -> tuple[Path, Path]:
    """Write <prefix>.key (PKCS#8 PEM, mode 600) and <prefix>.pub (raw key, hex)."""
    out_prefix.parent.mkdir(parents=True, exist_ok=True)
    key_path = out_prefix.with_suffix(".key")
    pub_path = out_prefix.with_suffix(".pub")
    if key_path.exists():
        raise FileExistsError(f"{key_path} already exists; refusing to overwrite")
    private = Ed25519PrivateKey.generate()
    pem = private.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(pem)
    pub_path.write_text(public_hex(private.public_key()) + "\n")
    return key_path, pub_path


def load_private(path: Path) -> Ed25519PrivateKey:
    key = serialization.load_pem_private_key(path.read_bytes(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("signing key must be Ed25519")
    return key


def public_raw(public: Ed25519PublicKey) -> bytes:
    return public.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def public_hex(public: Ed25519PublicKey) -> str:
    return public_raw(public).hex()


def load_public_hex(text: str) -> Ed25519PublicKey:
    raw = bytes.fromhex(text.strip())
    if len(raw) != 32:
        raise ValueError("Ed25519 public key must be 32 bytes (64 hex characters)")
    return Ed25519PublicKey.from_public_bytes(raw)


def key_id(public: Ed25519PublicKey) -> str:
    """Key id: SHA-256 of the raw 32-byte public key, hex."""
    return sha256_hex(public_raw(public))
