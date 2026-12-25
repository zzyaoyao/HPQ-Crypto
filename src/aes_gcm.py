"""One-shot AES-256-GCM for HPQ-Crypto. Use a fresh file key per message."""
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

NONCE_SIZE = 12
TAG_SIZE = 16


def _cipher(key: bytes, data: bytes, aad: bytes) -> AESGCM:
    """Validate the project API before calling the AEAD implementation."""
    if not all(isinstance(x, bytes) for x in (key, data, aad)):
        raise TypeError("Expected bytes for key, data and AAD")
    if len(key) != 32:
        raise ValueError("AES-256 requires a 32-byte key")
    return AESGCM(key)


def encrypt(key: bytes, plaintext: bytes, *, aad: bytes) -> tuple[bytes, bytes]:
    """Return (fresh nonce, ciphertext with appended 16-byte tag)."""
    cipher = _cipher(key, plaintext, aad)
    nonce = os.urandom(NONCE_SIZE)
    return nonce, cipher.encrypt(nonce, plaintext, aad)


def decrypt(key: bytes, nonce: bytes, sealed: bytes, *, aad: bytes) -> bytes:
    """Return authenticated plaintext or raise InvalidTag on authentication failure."""
    cipher = _cipher(key, sealed, aad)
    if not isinstance(nonce, bytes):
        raise TypeError("Expected nonce bytes")
    if len(nonce) != NONCE_SIZE:
        raise ValueError("Expected a 12-byte nonce")
    if len(sealed) < TAG_SIZE:
        raise InvalidTag
    return cipher.decrypt(nonce, sealed, aad)
