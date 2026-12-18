"""Build, sign and verify receipts.

A receipt is {"format", "body", "signature"}. The signature is Ed25519 over
DOMAIN_TAG + RFC 8785 canonical bytes of "body". Verification needs a public key
the verifier already trusts: the key copy inside the receipt is only a hint and
is never trusted by itself.
"""

from __future__ import annotations

import base64
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from . import RECEIPT_FORMAT
from .canonical import canonical_bytes, sha256_hex, signing_input
from .keys import key_id, public_hex

REQUIRED_BODY_KEYS = {
    "receipt_id", "template_version", "executor", "neon", "plan",
    "results", "teardown", "outcome", "started_at", "finished_at",
}


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _unb64url(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def outcome_of(results: list[dict[str, Any]], expected_steps: int, teardown_ok: bool) -> str:
    all_ran = len(results) == expected_steps
    all_ok = all(r.get("ok") is True for r in results)
    return "pass" if (all_ran and all_ok and teardown_ok) else "fail"


def sign(body: dict[str, Any], private: Ed25519PrivateKey) -> dict[str, Any]:
    missing = REQUIRED_BODY_KEYS - set(body)
    if missing:
        raise ValueError(f"receipt body missing {sorted(missing)}")
    sig = private.sign(signing_input(body))
    public = private.public_key()
    return {
        "format": RECEIPT_FORMAT,
        "body": body,
        "signature": {
            "alg": "ed25519",
            "key_id": key_id(public),
            "public_key_hint": public_hex(public),
            "body_sha256": sha256_hex(canonical_bytes(body)),
            "value": _b64url(sig),
        },
    }


def verify(receipt: dict[str, Any], trusted: list[Ed25519PublicKey]) -> list[str]:
    """Return a list of problems; an empty list means the receipt verified."""
    problems: list[str] = []
    if set(receipt) != {"format", "body", "signature"}:
        return [f"unexpected top-level fields: {sorted(receipt)}"]
    if receipt["format"] != RECEIPT_FORMAT:
        return [f"unknown format {receipt['format']!r}"]
    body, sig = receipt["body"], receipt["signature"]
    if sig.get("alg") != "ed25519":
        return [f"unsupported alg {sig.get('alg')!r}"]
    if not trusted:
        return ["no trusted public key given; the key inside the receipt is not trusted by itself"]
    match = [k for k in trusted if key_id(k) == sig.get("key_id")]
    if not match:
        return [f"receipt key_id {sig.get('key_id')} is not one of the trusted keys"]
    try:
        payload = signing_input(body)
    except ValueError as exc:
        return [f"body cannot be canonicalized: {exc}"]
    try:
        match[0].verify(_unb64url(sig["value"]), payload)
    except (InvalidSignature, ValueError, KeyError):
        return ["signature does not match the body"]
    if sig.get("body_sha256") != sha256_hex(canonical_bytes(body)):
        problems.append("body_sha256 does not match the body")

    # Internal consistency: the signed outcome must follow from the signed results.
    missing = REQUIRED_BODY_KEYS - set(body)
    if missing:
        problems.append(f"body missing {sorted(missing)}")
        return problems
    expected = outcome_of(body["results"], len(body["plan"]["steps"]), body["teardown"].get("ok") is True)
    if body["outcome"] != expected:
        problems.append(f"outcome says {body['outcome']!r} but results imply {expected!r}")
    plan_ids = [s["id"] for s in body["plan"]["steps"]]
    result_ids = [r["id"] for r in body["results"]]
    if result_ids != plan_ids[: len(result_ids)]:
        problems.append("results are not in plan order")
    for r in body["results"]:
        if "rows" in r and r.get("rows_sha256") != sha256_hex(canonical_bytes(r["rows"])):
            problems.append(f"step {r['id']}: rows_sha256 does not match rows")
    return problems
