"""Functional checks for the main cryptography backend."""
from hmac import compare_digest
import pytest
from src import post_quantum as pq


@pytest.mark.parametrize("level,pk_len,ct_len", [(768,1184,1088),(1024,1568,1568)])
def test_roundtrip(level: int, pk_len: int, ct_len: int) -> None:
    key = pq.generate_private_key(level)
    public = pq.public_key_bytes(key)
    shared, ct = pq.encapsulate(public, level)
    recovered = pq.decapsulate(key, ct)
    assert (len(public), len(ct), len(shared)) == (pk_len, ct_len, 32)
    if not compare_digest(shared, recovered):
        pytest.fail("Shared secrets differ")


def test_default() -> None:
    key = pq.generate_private_key()
    public = pq.public_key_bytes(key)
    assert len(public) == 1184
    assert len(pq.encapsulate(public)[1]) == 1088


@pytest.mark.parametrize("level", [768,1024])
def test_fresh_encapsulation(level: int) -> None:
    public = pq.public_key_bytes(pq.generate_private_key(level))
    assert pq.encapsulate(public, level)[1] != pq.encapsulate(public, level)[1]


@pytest.mark.parametrize("level", [768,1024])
def test_bad_public_length(level: int) -> None:
    with pytest.raises(ValueError):
        pq.encapsulate(b"", level)


@pytest.mark.parametrize("level", [768,1024])
def test_truncated_ciphertext(level: int) -> None:
    key = pq.generate_private_key(level)
    ct = pq.encapsulate(pq.public_key_bytes(key), level)[1]
    with pytest.raises(ValueError):
        pq.decapsulate(key, ct[:-1])


def test_no_fallback() -> None:
    with pytest.raises(ValueError):
        pq.generate_private_key(512)


def test_mismatched_parameter() -> None:
    public = pq.public_key_bytes(pq.generate_private_key(1024))
    with pytest.raises(ValueError):
        pq.encapsulate(public, 768)


def test_wrong_type() -> None:
    with pytest.raises(TypeError):
        pq.encapsulate("invalid")  # type: ignore[arg-type]
