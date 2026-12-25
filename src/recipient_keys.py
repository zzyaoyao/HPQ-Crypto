"""Recipient key bundles for HPQ-Crypto. No automatic disk writes."""
from dataclasses import dataclass, field
from hmac import compare_digest

from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric import mlkem, x25519

from . import classical, post_quantum as pq
from .protocol_header import Header, Suite, recipient_id

_X = {Suite.CLASSICAL, Suite.HYBRID768, Suite.HYBRID1024}
_LEVEL = {Suite.PQ768: 768, Suite.HYBRID768: 768,
          Suite.PQ1024: 1024, Suite.HYBRID1024: 1024}
_PRIV = {768: mlkem.MLKEM768PrivateKey, 1024: mlkem.MLKEM1024PrivateKey}
_PUB = {768: mlkem.MLKEM768PublicKey, 1024: mlkem.MLKEM1024PublicKey}


def _suite(suite: Suite) -> None:
    if not isinstance(suite, Suite):
        raise TypeError("An explicit Suite is required")


def _match(actual: bytes, trusted: bytes) -> None:
    if not isinstance(trusted, bytes) or not compare_digest(actual, trusted):
        raise ValueError("Recipient fingerprint mismatch")


@dataclass(frozen=True, slots=True)
class PublicBundle:
    """Raw public fields. Use from_bytes for external, pinned imports."""
    suite: Suite
    x_public: bytes = field(default=b"", repr=False)
    pq_public: bytes = field(default=b"", repr=False)

    def __post_init__(self) -> None:
        _suite(self.suite)
        recipient_id(self.suite, x_public=self.x_public, pq_public=self.pq_public)
        if self.x_public:
            x25519.X25519PublicKey.from_public_bytes(self.x_public)
        if self.pq_public:
            _PUB[_LEVEL[self.suite]].from_public_bytes(self.pq_public)

    @property
    def key_id(self) -> bytes:
        """Compute the exact Phase 2.1 recipient fingerprint."""
        return recipient_id(self.suite, x_public=self.x_public, pq_public=self.pq_public)

    def to_bytes(self) -> bytes:
        """Return HPQK, version, suite and raw public components in order."""
        return b"HPQK\x01" + bytes([self.suite]) + self.x_public + self.pq_public

    @classmethod
    def from_bytes(cls, raw: bytes, *, expected: Suite, trusted_id: bytes) -> "PublicBundle":
        """Require a separately obtained fingerprint and explicit local policy."""
        _suite(expected)
        if not isinstance(raw, bytes) or raw[:6] != b"HPQK\x01" + bytes([expected]):
            raise ValueError("Wrong public bundle format or suite")
        split = 38 if expected in _X else 6
        bundle = cls(expected, raw[6:split], raw[split:])
        _match(bundle.key_id, trusted_id)
        return bundle

    def check_header(self, header: Header) -> None:
        """Check intended recipient only. Still require AEAD verification."""
        if header.suite != self.suite:
            raise ValueError("Wrong suite")
        _match(header.key_id, self.key_id)


@dataclass(frozen=True, slots=True, eq=False)
class RecipientKeys:
    """Private recipient keys. Exclude components from object representations."""
    suite: Suite
    x_private: x25519.X25519PrivateKey | None = field(default=None, repr=False)
    pq_private: pq.PrivateKey | None = field(default=None, repr=False)

    def __post_init__(self) -> None:
        _suite(self.suite)
        x_type = x25519.X25519PrivateKey if self.suite in _X else type(None)
        pq_type = _PRIV[_LEVEL[self.suite]] if self.suite in _LEVEL else type(None)
        if not isinstance(self.x_private, x_type) or not isinstance(self.pq_private, pq_type):
            raise ValueError("Private components do not match suite")

    @classmethod
    def generate(cls, suite: Suite) -> "RecipientKeys":
        """Generate exactly the components required by the selected suite."""
        _suite(suite)
        x = classical.generate_private_key() if suite in _X else None
        p = pq.generate_private_key(_LEVEL[suite]) if suite in _LEVEL else None
        return cls(suite, x, p)

    def public_bundle(self) -> PublicBundle:
        """Return public fields only."""
        x = classical.public_key_bytes(self.x_private) if self.x_private is not None else b""
        p = pq.public_key_bytes(self.pq_private) if self.pq_private is not None else b""
        return PublicBundle(self.suite, x, p)

    def encrypted_parts(self, password: bytes) -> tuple[bytes, ...]:
        """One encrypted PKCS8 DER blob per component, X25519 before ML-KEM."""
        encryption = ser.BestAvailableEncryption(password)
        return tuple(k.private_bytes(ser.Encoding.DER, ser.PrivateFormat.PKCS8, encryption)
                     for k in (self.x_private, self.pq_private) if k is not None)

    @classmethod
    def restore(cls, parts: tuple[bytes, ...], password: bytes, *,
                expected: Suite, trusted_id: bytes) -> "RecipientKeys":
        """Load local encrypted components and verify the complete bundle."""
        _suite(expected)
        if not isinstance(password, bytes) or not password:
            raise ValueError("A nonempty password is required")
        if not isinstance(parts, tuple) or len(parts) != int(expected in _X) + int(expected in _LEVEL):
            raise ValueError("Incorrect component count")
        if any(not isinstance(b, bytes) or not 0 < len(b) <= 16384 for b in parts):
            raise ValueError("Invalid encrypted component")
        keys = [ser.load_der_private_key(b, password) for b in parts]
        bundle = cls(expected, keys[0] if expected in _X else None,
                     keys[-1] if expected in _LEVEL else None)
        _match(bundle.public_bundle().key_id, trusted_id)
        return bundle
