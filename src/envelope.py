"""HPQ-Crypto v1 in-memory envelopes. The caller supplies the local suite policy."""
from cryptography.exceptions import InvalidTag

from . import aes_gcm
from .key_establishment import establish_receiver, establish_sender
from .protocol_header import Suite, header_size
from .recipient_keys import RecipientKeys


class EnvelopeError(ValueError):
    """Invalid package, wrong recipient or failed authentication."""


def encrypt_bytes(plaintext: bytes, public_bytes: bytes, *, expected: Suite,
                  trusted_id: bytes) -> bytes:
    """Seal one message to an independently pinned recipient."""
    if not isinstance(plaintext, bytes):
        raise TypeError("Plaintext must be bytes")
    sender = establish_sender(public_bytes, expected=expected, trusted_id=trusted_id)
    nonce, sealed = aes_gcm.encrypt(sender.file_key, plaintext, aad=sender.header)
    return sender.header + nonce + sealed


def decrypt_bytes(package: bytes, keys: RecipientKeys, *, expected: Suite) -> bytes:
    """Return plaintext only after authentication. Do not retry another suite."""
    if not isinstance(package, bytes):
        raise TypeError("Package must be bytes")
    end = header_size(expected)
    start = end + aes_gcm.NONCE_SIZE
    if len(package) < start + aes_gcm.TAG_SIZE:
        raise EnvelopeError("Envelope rejected")
    header = package[:end]
    try:
        key = establish_receiver(keys, header, expected=expected)
        return aes_gcm.decrypt(key, package[end:start], package[start:], aad=header)
    except (InvalidTag, ValueError):
        raise EnvelopeError("Envelope rejected") from None
