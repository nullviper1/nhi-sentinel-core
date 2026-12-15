"""Reference client helpers: key generation and the signing side of the handshake."""

from __future__ import annotations

import base64

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.crypto import handshake_message


def generate_keypair() -> tuple[Ed25519PrivateKey, str]:
    """Return a private key and its base64 raw public key, ready for registration."""
    private_key = Ed25519PrivateKey.generate()
    raw = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    )
    return private_key, base64.b64encode(raw).decode("ascii")


def sign_challenge(private_key: Ed25519PrivateKey, identity_id: str, nonce: str) -> str:
    return base64.b64encode(private_key.sign(handshake_message(identity_id, nonce))).decode("ascii")
