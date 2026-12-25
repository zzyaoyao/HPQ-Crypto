"""Known-answer, project contract and integration tests for Phase 1.3."""
from hmac import compare_digest

import pytest

from src import classical, post_quantum
from src.key_derivation import _hkdf, derive_file_key, generate_salt

# Public fixtures, never production key material.
IKM = bytes(range(32))
SALT = bytes(range(32, 64))
CTX = b"fixture/classical"


def test_rfc5869_a1() -> None:
    """https://www.rfc-editor.org/rfc/rfc5869#appendix-A.1"""
    result = _hkdf(b"\x0b" * 22, bytes(range(13)), bytes(range(240, 250)), 42)
    assert result == bytes.fromhex(
        "3cb25f25faacd57a90434f64d0362f2a"
        "2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
        "34007208d5b887185865")


@pytest.mark.parametrize("length", [32, 64])
def test_reproducible(length: int) -> None:
    data = bytes(range(length))
    key = derive_file_key(data, salt=SALT, context=CTX)
    assert len(key) == 32
    assert key == derive_file_key(data, salt=SALT, context=CTX)


def test_salt_generation() -> None:
    a, b = generate_salt(), generate_salt()
    assert len(a) == len(b) == 32 and a != b


@pytest.mark.parametrize("field", ["ikm", "salt", "context"])
def test_input_binding(field: str) -> None:
    args = dict(ikm=IKM, salt=SALT, context=CTX)
    key = derive_file_key(**args)
    args[field] = args[field][::-1]
    assert key != derive_file_key(**args)


@pytest.mark.parametrize("field,value", [
    ("ikm", bytes(31)), ("ikm", bytes(33)), ("ikm", bytes(63)),
    ("salt", bytes(31)), ("salt", bytes(33)), ("context", b""),
])
def test_invalid_length(field: str, value: bytes) -> None:
    args = dict(ikm=IKM, salt=SALT, context=CTX)
    args[field] = value
    with pytest.raises(ValueError):
        derive_file_key(**args)


@pytest.mark.parametrize("field", ["ikm", "salt", "context"])
def test_invalid_type(field: str) -> None:
    args = dict(ikm=IKM, salt=SALT, context=CTX)
    args[field] = "text"  # type: ignore[assignment]
    with pytest.raises(TypeError):
        derive_file_key(**args)


def _check_pair(left: bytes, right: bytes, context: bytes) -> None:
    salt = generate_salt()
    a = derive_file_key(left, salt=salt, context=context)
    b = derive_file_key(right, salt=salt, context=context)
    if not compare_digest(a, b):
        pytest.fail("File keys differ")


def test_x25519_integration() -> None:
    a, b = classical.generate_private_key(), classical.generate_private_key()
    _check_pair(classical.exchange(a, classical.public_key_bytes(b)),
                classical.exchange(b, classical.public_key_bytes(a)), CTX)


@pytest.mark.parametrize("level", [768, 1024])
def test_mlkem_integration(level: int) -> None:
    recipient = post_quantum.generate_private_key(level)
    public = post_quantum.public_key_bytes(recipient)
    secret, ct = post_quantum.encapsulate(public, level)
    _check_pair(secret, post_quantum.decapsulate(recipient, ct),
                f"fixture/ml-kem-{level}".encode("ascii"))
