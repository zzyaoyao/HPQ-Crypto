"""Phase 1.3: HKDF-SHA256 for HPQ-Crypto (RFC 5869)."""
import os

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

_DOMAIN = b"HPQ-Crypto/v1/AES-256-GCM/file-key\x00"


def generate_salt() -> bytes:
    """Generate once per file on the sender. Include this public salt in the header."""
    return os.urandom(32)


def _hkdf(ikm: bytes, salt: bytes, info: bytes, length: int) -> bytes:
    """Keep the underlying RFC operation separate for known-answer tests."""
    return HKDF(algorithm=hashes.SHA256(), length=length,
                salt=salt, info=info).derive(ikm)


def derive_file_key(ikm: bytes, *, salt: bytes, context: bytes) -> bytes:
    """Derive a 32-byte file key from protocol-provided input keying material.

    Phase 2 must validate the selected suite and encode the public context
    unambiguously. This function neither combines nor authenticates keys.
    """
    if not all(isinstance(x, bytes) for x in (ikm, salt, context)):
        raise TypeError("ikm, salt and context must be bytes")
    if len(ikm) not in (32, 64):
        raise ValueError("Expected 32 or 64 bytes of input keying material")
    if len(salt) != 32:
        raise ValueError("Expected 32 bytes of salt")
    if not context:
        raise ValueError("Protocol context is required")
    return _hkdf(ikm, salt, _DOMAIN + context, 32)
