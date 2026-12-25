"""X25519 for HPQ-Crypto. Authenticate peer keys separately."""
from hmac import compare_digest
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey, X25519PublicKey,
)


def generate_private_key() -> X25519PrivateKey:
    """Generate a fresh key. Use a new sender key for each file."""
    return X25519PrivateKey.generate()


def public_key_bytes(private_key: X25519PrivateKey) -> bytes:
    """Export the raw 32-byte public key only."""
    return private_key.public_key().public_bytes_raw()


def exchange(private_key: X25519PrivateKey, peer_public: bytes) -> bytes:
    """Return raw KDF input. Never log it or use it directly as an AES key."""
    if not isinstance(peer_public, bytes):
        raise TypeError("Expected raw public key bytes")
    if len(peer_public) != 32:
        raise ValueError("Expected 32 public key bytes")
    peer = X25519PublicKey.from_public_bytes(peer_public)
    secret = private_key.exchange(peer)
    if compare_digest(secret, bytes(32)):
        raise ValueError("Invalid X25519 shared secret")
    return secret
