"""Ed25519 handshake verification and token primitives."""

from __future__ import annotations

import base64
import hashlib
import secrets

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

# Domain separation: a signature made for this protocol can't be reused
# as a valid signature in any other context, and vice versa.
HANDSHAKE_CONTEXT = b"nhi-sentinel/v1/token-request"
ED25519_PUBLIC_KEY_BYTES = 32
ED25519_SIGNATURE_BYTES = 64


def handshake_message(identity_id: str, nonce: str) -> bytes:
    """The exact bytes a client signs to exchange a challenge for a token."""
    return b"|".join([HANDSHAKE_CONTEXT, identity_id.encode("utf-8"), nonce.encode("utf-8")])


def load_public_key(public_key_b64: str) -> Ed25519PublicKey:
    """Decode a base64 raw Ed25519 public key. Raises ValueError if malformed."""
    raw = base64.b64decode(public_key_b64, validate=True)
    if len(raw) != ED25519_PUBLIC_KEY_BYTES:
        raise ValueError("Ed25519 public key must be 32 raw bytes")
    return Ed25519PublicKey.from_public_bytes(raw)


def verify_signature(public_key_b64: str, message: bytes, signature_b64: str) -> bool:
    """Return True only for a well-formed, valid Ed25519 signature over `message`."""
    try:
        key = load_public_key(public_key_b64)
        signature = base64.b64decode(signature_b64, validate=True)
        if len(signature) != ED25519_SIGNATURE_BYTES:
            return False
        key.verify(signature, message)
    except (ValueError, InvalidSignature):
        return False
    return True


def new_nonce() -> str:
    """256-bit server-generated one-time challenge."""
    return secrets.token_urlsafe(32)


def new_token() -> str:
    """256-bit cryptographically random bearer token."""
    return secrets.token_urlsafe(32)


def hash_token(token: str) -> str:
    """Tokens are stored only as SHA-256 digests; a DB leak doesn't leak live tokens."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()
