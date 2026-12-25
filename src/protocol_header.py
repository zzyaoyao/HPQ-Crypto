"""HPQ-Crypto v1 fixed-width public header. Parsing does not authenticate it."""
from dataclasses import dataclass
from enum import IntEnum
from hashlib import sha256
from struct import Struct

_PREFIX = Struct(">4sBB32s32s")
_MAGIC = b"HPQC"
_VERSION = 1


class Suite(IntEnum):
    """Wire identifiers. No suite negotiation."""
    CLASSICAL = 1
    PQ768 = 2
    HYBRID768 = 3
    PQ1024 = 4
    HYBRID1024 = 5


# Raw X25519 public key, ML-KEM ciphertext, ML-KEM public key sizes.
_SIZES = {
    Suite.CLASSICAL: (32, 0, 0),
    Suite.PQ768: (0, 1088, 1184),
    Suite.HYBRID768: (32, 1088, 1184),
    Suite.PQ1024: (0, 1568, 1568),
    Suite.HYBRID1024: (32, 1568, 1568),
}


def _sizes(suite: Suite) -> tuple[int, int, int]:
    if not isinstance(suite, Suite):
        raise TypeError("An explicit Suite is required")
    return _SIZES[suite]


def _check(value: bytes, size: int) -> None:
    if not isinstance(value, bytes):
        raise TypeError("Expected raw bytes")
    if len(value) != size:
        raise ValueError("Incorrect field size")


def recipient_id(suite: Suite, *, x_public: bytes = b"", pq_public: bytes = b"") -> bytes:
    """Fingerprint the trusted recipient bundle. This is not a trust anchor."""
    x, _, p = _sizes(suite)
    _check(x_public, x)
    _check(pq_public, p)
    return sha256(b"HPQC/recipient/v1\x00" + bytes([suite]) + x_public + pq_public).digest()


def header_size(suite: Suite) -> int:
    """Return the exact header length, excluding nonce and sealed payload."""
    x, c, _ = _sizes(suite)
    return _PREFIX.size + x + c


@dataclass(frozen=True)
class Header:
    """Only public fields. No implicit padding or optional extensions."""
    suite: Suite
    key_id: bytes
    salt: bytes
    ephemeral: bytes = b""
    kem_ct: bytes = b""

    def __post_init__(self) -> None:
        x, c, _ = _sizes(self.suite)
        for value, size in ((self.key_id, 32), (self.salt, 32),
                            (self.ephemeral, x), (self.kem_ct, c)):
            _check(value, size)

    def encode(self) -> bytes:
        """Serialize the exact context and AAD for the future protocol."""
        prefix = _PREFIX.pack(_MAGIC, _VERSION, self.suite, self.key_id, self.salt)
        return prefix + self.ephemeral + self.kem_ct

    @classmethod
    def decode(cls, raw: bytes, *, expected: Suite) -> "Header":
        """Decode one isolated header under locally configured suite policy."""
        _check(raw, header_size(expected))
        magic, version, code, kid, salt = _PREFIX.unpack_from(raw)
        if (magic, version, code) != (_MAGIC, _VERSION, expected):
            raise ValueError("Unexpected header or suite")
        split = _PREFIX.size + _sizes(expected)[0]
        return cls(expected, kid, salt, raw[_PREFIX.size:split], raw[split:])
