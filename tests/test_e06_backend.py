"""Check sizes and cross-library compatibility, without timing assertions."""
from hmac import compare_digest
import pytest
from src import post_quantum as pq

pytest.importorskip("pqcrypto", reason="Optional E06 requires requirements-e06.txt")
from experiments.mlkem_parameters import backend


@pytest.mark.parametrize("level,p,c", [(512,800,768),(768,1184,1088),(1024,1568,1568)])
def test_parameters(level: int, p: int, c: int) -> None:
    kem = backend(level)
    pk, sk = kem.keygen()
    ct, secret = kem.encaps(pk)
    assert (len(pk), len(ct), len(secret)) == (p,c,32)
    if not compare_digest(secret, kem.decaps(sk, ct)):
        pytest.fail("E06 round trip failed")


@pytest.mark.parametrize("level", [768,1024])
def test_interop(level: int) -> None:
    kem = backend(level)
    key = pq.generate_private_key(level)
    ct, secret = kem.encaps(pq.public_key_bytes(key))
    if not compare_digest(secret, pq.decapsulate(key, ct)):
        pytest.fail("cryptography decapsulation mismatch")
    pk, sk = kem.keygen()
    secret, ct = pq.encapsulate(pk, level)
    if not compare_digest(secret, kem.decaps(sk, ct)):
        pytest.fail("pqcrypto decapsulation mismatch")
