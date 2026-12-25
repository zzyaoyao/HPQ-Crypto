"""Phase 1.1 functional tests. All fixed values are public RFC fixtures."""
from hmac import compare_digest
import pytest
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from src.classical import exchange, generate_private_key, public_key_bytes


def test_exchange() -> None:
    alice, bob = generate_private_key(), generate_private_key()
    a, b = public_key_bytes(alice), public_key_bytes(bob)
    assert len(a) == len(b) == 32
    assert a != b
    first, second = exchange(alice, b), exchange(bob, a)
    assert len(first) == len(second) == 32
    if not compare_digest(first, second):
        pytest.fail("Shared secrets differ")


def test_rfc7748_section_6_1() -> None:
    # Published test data only. https://www.rfc-editor.org/rfc/rfc7748#section-6.1
    alice = X25519PrivateKey.from_private_bytes(bytes.fromhex(
        "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"))
    assert public_key_bytes(alice) == bytes.fromhex(
        "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
    bob = bytes.fromhex(
        "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
    assert exchange(alice, bob) == bytes.fromhex(
        "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")


@pytest.mark.parametrize("size", [0, 31, 33])
def test_bad_length(size: int) -> None:
    with pytest.raises(ValueError):
        exchange(generate_private_key(), bytes(size))


def test_null_key() -> None:
    with pytest.raises(ValueError):
        exchange(generate_private_key(), bytes(32))


def test_bad_type() -> None:
    with pytest.raises(TypeError):
        exchange(generate_private_key(), "a" * 32)  # type: ignore[arg-type]
