"""AES-256-GCM functional checks using synthetic inputs only."""
import os
import pytest
from cryptography.exceptions import InvalidTag
from src.aes_gcm import encrypt, decrypt
from src.key_derivation import derive_file_key, generate_salt


def test_known_answer() -> None:
    """Public AES-256-GCM zero-block fixture. Decryption only."""
    sealed = bytes.fromhex("cea7403d4d606b6e074ec5d3baf39d18"
                           "d0d1c8a799996bf0265b98b5d48ab919")
    assert decrypt(bytes(32), bytes(12), sealed, aad=b"") == bytes(16)


@pytest.mark.parametrize("size", [0, 1, 15, 16, 17, 1048576])
def test_roundtrip(size: int) -> None:
    key, data = os.urandom(32), os.urandom(size)
    nonce, sealed = encrypt(key, data, aad=b"header")
    assert len(nonce) == 12 and len(sealed) == size + 16
    assert decrypt(key, nonce, sealed, aad=b"header") == data


def test_nonce_generation() -> None:
    key = os.urandom(32)
    assert encrypt(key, b"test", aad=b"")[0] != encrypt(key, b"test", aad=b"")[0]


@pytest.mark.parametrize("field", ["key", "nonce", "aad", "ciphertext", "tag", "cut"])
def test_reject_changes(field: str) -> None:
    key, aad = os.urandom(32), b"header"
    nonce, sealed = encrypt(key, b"test", aad=aad)

    def changed(data: bytes) -> bytes:
        return bytes([data[0] ^ 1]) + data[1:]

    if field == "key":
        key = changed(key)
    elif field == "nonce":
        nonce = changed(nonce)
    elif field == "aad":
        aad = changed(aad)
    elif field == "ciphertext":
        sealed = changed(sealed)
    elif field == "tag":
        sealed = sealed[:-16] + changed(sealed[-16:])
    else:
        sealed = sealed[:-1]
    with pytest.raises(InvalidTag):
        decrypt(key, nonce, sealed, aad=aad)


@pytest.mark.parametrize("size", [16, 24, 31, 33])
def test_key_size(size: int) -> None:
    with pytest.raises(ValueError):
        encrypt(bytes(size), b"data", aad=b"")


@pytest.mark.parametrize("size", [0, 11, 13])
def test_nonce_size(size: int) -> None:
    with pytest.raises(ValueError):
        decrypt(os.urandom(32), bytes(size), bytes(16), aad=b"")


def test_missing_tag() -> None:
    with pytest.raises(InvalidTag):
        decrypt(os.urandom(32), bytes(12), b"", aad=b"")


def test_type() -> None:
    with pytest.raises(TypeError):
        encrypt(os.urandom(32), b"data", aad="header")  # type: ignore[arg-type]


def test_hkdf_integration() -> None:
    ikm, salt = os.urandom(32), generate_salt()
    header = b"fixture/v1/" + salt
    sender = derive_file_key(ikm, salt=salt, context=header)
    nonce, sealed = encrypt(sender, b"payload", aad=header)
    receiver = derive_file_key(ikm, salt=salt, context=header)
    assert decrypt(receiver, nonce, sealed, aad=header) == b"payload"
