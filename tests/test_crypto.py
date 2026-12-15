from __future__ import annotations

import base64

import pytest

from app.client import generate_keypair, sign_challenge
from app.crypto import handshake_message, hash_token, load_public_key, new_nonce, new_token, verify_signature


def test_valid_signature_verifies() -> None:
    key, pub = generate_keypair()
    sig = sign_challenge(key, "nhi_a", "nonce-123")
    assert verify_signature(pub, handshake_message("nhi_a", "nonce-123"), sig)


@pytest.mark.parametrize(("identity", "nonce"), [("nhi_b", "nonce-123"), ("nhi_a", "nonce-999")])
def test_signature_is_bound_to_identity_and_nonce(identity: str, nonce: str) -> None:
    key, pub = generate_keypair()
    sig = sign_challenge(key, "nhi_a", "nonce-123")
    assert not verify_signature(pub, handshake_message(identity, nonce), sig)


def test_signature_from_other_key_rejected() -> None:
    _, pub = generate_keypair()
    other_key, _ = generate_keypair()
    sig = sign_challenge(other_key, "nhi_a", "n")
    assert not verify_signature(pub, handshake_message("nhi_a", "n"), sig)


def test_domain_separation_rejects_raw_nonce_signature() -> None:
    key, pub = generate_keypair()
    raw_sig = base64.b64encode(key.sign(b"nonce-123")).decode()
    assert not verify_signature(pub, handshake_message("nhi_a", "nonce-123"), raw_sig)


@pytest.mark.parametrize("bad_sig", ["", "not base64!!", base64.b64encode(b"short").decode()])
def test_malformed_signatures_rejected(bad_sig: str) -> None:
    _, pub = generate_keypair()
    assert not verify_signature(pub, handshake_message("a", "b"), bad_sig)


@pytest.mark.parametrize("bad_key", ["", "%%%", base64.b64encode(b"x" * 31).decode()])
def test_malformed_public_keys_rejected(bad_key: str) -> None:
    with pytest.raises(ValueError):
        load_public_key(bad_key)


def test_tokens_and_nonces_are_unique_and_long() -> None:
    tokens = {new_token() for _ in range(1000)}
    nonces = {new_nonce() for _ in range(1000)}
    assert len(tokens) == 1000 and len(nonces) == 1000
    assert all(len(t) >= 43 for t in tokens)  # 32 bytes -> 43 urlsafe chars


def test_token_hash_is_sha256_hex() -> None:
    digest = hash_token("abc")
    assert len(digest) == 64 and digest != "abc"
