"""HPQ-Crypto v1 experimental file-key establishment, not sender authentication."""
from dataclasses import dataclass, field

from . import classical, post_quantum
from .key_derivation import derive_file_key, generate_salt
from .protocol_header import Header, Suite
from .recipient_keys import PublicBundle, RecipientKeys

_LEVEL = {Suite.PQ768: 768, Suite.HYBRID768: 768,
          Suite.PQ1024: 1024, Suite.HYBRID1024: 1024}


@dataclass(frozen=True, slots=True, eq=False)
class SenderResult:
    """Transmit only header. Never serialize or log this entire object."""
    header: bytes
    file_key: bytes = field(repr=False)


def establish_sender(public_bytes: bytes, *, expected: Suite,
                     trusted_id: bytes) -> SenderResult:
    """Validate a pinned recipient and generate fresh per-file material."""
    peer = PublicBundle.from_bytes(public_bytes, expected=expected, trusted_id=trusted_id)
    ephemeral = x_secret = pq_secret = kem_ct = b""
    if peer.x_public:
        private = classical.generate_private_key()
        ephemeral = classical.public_key_bytes(private)
        x_secret = classical.exchange(private, peer.x_public)
    if peer.pq_public:
        pq_secret, kem_ct = post_quantum.encapsulate(peer.pq_public, _LEVEL[expected])
    salt = generate_salt()
    raw = Header(expected, peer.key_id, salt, ephemeral, kem_ct).encode()
    key = derive_file_key(x_secret + pq_secret, salt=salt, context=raw)
    return SenderResult(raw, key)


def establish_receiver(keys: RecipientKeys, raw_header: bytes, *, expected: Suite) -> bytes:
    """Recover a candidate key. Require successful AEAD before using plaintext."""
    if keys.suite != expected:
        raise ValueError("Local key suite mismatch")
    header = Header.decode(raw_header, expected=expected)
    keys.public_bundle().check_header(header)
    x_secret = pq_secret = b""
    if keys.x_private is not None:
        x_secret = classical.exchange(keys.x_private, header.ephemeral)
    if keys.pq_private is not None:
        pq_secret = post_quantum.decapsulate(keys.pq_private, header.kem_ct)
    return derive_file_key(x_secret + pq_secret, salt=header.salt, context=raw_header)
