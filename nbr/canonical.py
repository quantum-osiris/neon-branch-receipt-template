"""Canonical bytes for hashing and signing (RFC 8785 JSON Canonicalization Scheme).

Floats are rejected on purpose: every value in a receipt is a string, an integer,
a boolean, null, a list or an object, so two implementations cannot disagree
about number formatting.
"""

from __future__ import annotations

import hashlib
from typing import Any

import rfc8785

DOMAIN_TAG = b"neon-branch-receipt/v1\x00"


def _reject_floats(value: Any, path: str = "$") -> None:
    if isinstance(value, bool) or value is None or isinstance(value, (int, str)):
        return
    if isinstance(value, float):
        raise ValueError(f"float not allowed in receipt at {path}")
    if isinstance(value, list):
        for i, item in enumerate(value):
            _reject_floats(item, f"{path}[{i}]")
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise ValueError(f"non-string key at {path}")
            _reject_floats(item, f"{path}.{key}")
        return
    raise ValueError(f"unsupported type {type(value).__name__} at {path}")


def canonical_bytes(value: Any) -> bytes:
    _reject_floats(value)
    return rfc8785.dumps(value)


def signing_input(body: Any) -> bytes:
    """Bytes that are signed: a fixed domain tag, then the canonical body."""
    return DOMAIN_TAG + canonical_bytes(body)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()
