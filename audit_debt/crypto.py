from __future__ import annotations

import base64
import hashlib
import json
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey


def canonical_json_bytes(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256_hex(value: Any) -> str:
    payload = value if isinstance(value, bytes) else canonical_json_bytes(value)
    return hashlib.sha256(payload).hexdigest()


def merkleish_root(items: list[dict[str, Any]]) -> str:
    """Deterministic list commitment. This is a hash commitment, not a Merkle inclusion-proof API."""
    return sha256_hex([sha256_hex(item) for item in items])


def derive_fixture_private_key(seed_material: Any) -> Ed25519PrivateKey:
    """Derive a reproducible synthetic signing key from domain-separated seed material.

    The harness uses these keys only as deterministic experiment fixtures. They are
    publicly derivable from the run configuration and are never suitable for production.
    Private material remains in memory and is never serialized by the harness.
    """
    domain = b"openline-audit-debt-harness:fixture-ed25519:v1\x00"
    seed = hashlib.sha256(domain + canonical_json_bytes(seed_material)).digest()
    return Ed25519PrivateKey.from_private_bytes(seed)


def public_key_b64(private_key: Ed25519PrivateKey) -> str:
    raw = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return base64.b64encode(raw).decode("ascii")


def sign_b64(private_key: Ed25519PrivateKey, payload: Any) -> str:
    return base64.b64encode(private_key.sign(canonical_json_bytes(payload))).decode("ascii")


def verify_b64(public_key_text: str, payload: Any, signature_text: str) -> bool:
    try:
        public_key = Ed25519PublicKey.from_public_bytes(base64.b64decode(public_key_text))
        public_key.verify(base64.b64decode(signature_text), canonical_json_bytes(payload))
        return True
    except (ValueError, InvalidSignature, TypeError):
        return False
