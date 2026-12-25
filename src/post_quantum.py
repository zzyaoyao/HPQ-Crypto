"""HPQ-Crypto ML-KEM primitives. See FIPS 203 and docs/phase_1_2.md."""
from cryptography.hazmat.primitives.asymmetric import mlkem

PrivateKey = mlkem.MLKEM768PrivateKey | mlkem.MLKEM1024PrivateKey
_KEYS = {
    768: (mlkem.MLKEM768PrivateKey, mlkem.MLKEM768PublicKey, 1184, 1088),
    1024: (mlkem.MLKEM1024PrivateKey, mlkem.MLKEM1024PublicKey, 1568, 1568),
}


def _suite(level: int) -> tuple[type, type, int, int]:
    if type(level) is not int or level not in _KEYS:
        raise ValueError("Select ML-KEM-768 or ML-KEM-1024 explicitly")
    return _KEYS[level]


def _check(data: bytes, size: int) -> None:
    if not isinstance(data, bytes):
        raise TypeError("Expected raw bytes")
    if len(data) != size:
        raise ValueError(f"Expected {size} bytes")


def generate_private_key(level: int = 768) -> PrivateKey:
    """Generate a fresh recipient key without exporting private bytes."""
    return _suite(level)[0].generate()


def public_key_bytes(key: PrivateKey) -> bytes:
    """Serialize only the recipient's public key."""
    if not isinstance(key, PrivateKey):
        raise TypeError("Expected an ML-KEM private key")
    return key.public_key().public_bytes_raw()


def encapsulate(public: bytes, level: int = 768) -> tuple[bytes, bytes]:
    """Return (shared_secret, ciphertext). Send only the ciphertext."""
    _, public_cls, size, _ = _suite(level)
    _check(public, size)
    return public_cls.from_public_bytes(public).encapsulate()


def decapsulate(key: PrivateKey, ciphertext: bytes) -> bytes:
    """Return KDF input. Authentication belongs to the later AEAD layer."""
    for private_cls, _, _, size in _KEYS.values():
        if isinstance(key, private_cls):
            _check(ciphertext, size)
            return key.decapsulate(ciphertext)
    raise TypeError("Expected an ML-KEM private key")
