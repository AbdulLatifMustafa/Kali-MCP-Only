"""Ed25519 asymmetric digital signing & verification for tamper-evident Proof Bundles."""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)


def _canonical_bytes(payload: dict[str, Any]) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def ensure_ed25519_keypair(keys_dir: str | Path) -> tuple[Path, Path]:
    """Create an Ed25519 keypair once if missing and return (private_key_path, public_key_path)."""
    kd = Path(keys_dir)
    kd.mkdir(parents=True, exist_ok=True)
    priv_p = kd / "ed25519_private.pem"
    pub_p = kd / "ed25519_public.pem"

    if not priv_p.is_file() or not pub_p.is_file():
        priv = Ed25519PrivateKey.generate()
        priv_bytes = priv.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        pub_bytes = priv.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        priv_p.write_bytes(priv_bytes)
        pub_p.write_bytes(pub_bytes)
        try:
            os.chmod(priv_p, 0o600)
        except OSError as exc:
            logging.getLogger(__name__).debug("chmod 0o600 failed on %s: %s", priv_p, exc)
    return priv_p, pub_p


def sign_manifest(payload: dict[str, Any], keys_dir: str | Path) -> dict[str, Any]:
    """Sign a canonical JSON manifest with Ed25519 and return a verifiable signature envelope."""
    priv_p, pub_p = ensure_ed25519_keypair(keys_dir)
    priv = serialization.load_pem_private_key(priv_p.read_bytes(), password=None)
    assert isinstance(priv, Ed25519PrivateKey)
    body = _canonical_bytes(payload)
    digest = hashlib.sha256(body).hexdigest()
    sig = priv.sign(body)
    pub_bytes = pub_p.read_bytes()
    return {
        "algorithm": "Ed25519",
        "payload_sha256": digest,
        "signature_b64": base64.b64encode(sig).decode("ascii"),
        "public_key_fingerprint": hashlib.sha256(pub_bytes).hexdigest()[:16],
        "signed_at": datetime.now(timezone.utc).isoformat(),
    }


def verify_manifest_signature(payload: dict[str, Any], signature_envelope: dict[str, Any], keys_dir: str | Path) -> tuple[bool, str]:
    """Verify an Ed25519 signature envelope against the manifest payload."""
    pub_p = Path(keys_dir) / "ed25519_public.pem"
    if not pub_p.is_file():
        return False, "public_key_missing"
    if signature_envelope.get("algorithm") != "Ed25519":
        return False, f"unsupported_algorithm:{signature_envelope.get('algorithm')}"
    body = _canonical_bytes(payload)
    actual_sha = hashlib.sha256(body).hexdigest()
    if signature_envelope.get("payload_sha256") != actual_sha:
        return False, "payload_sha256_mismatch"
    pub = serialization.load_pem_public_key(pub_p.read_bytes())
    assert isinstance(pub, Ed25519PublicKey)
    try:
        sig = base64.b64decode(signature_envelope.get("signature_b64", ""))
        pub.verify(sig, body)
        return True, "valid_ed25519"
    except (InvalidSignature, ValueError):
        return False, "invalid_ed25519_signature"
