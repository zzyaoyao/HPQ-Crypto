"""End-to-end HPQC v1 checks. Use only generated keys and synthetic bytes."""
import os
import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from src.envelope import EnvelopeError, decrypt_bytes, encrypt_bytes
from src.key_establishment import establish_receiver
from src.protocol_header import Suite, header_size
from src.recipient_keys import RecipientKeys

EXTRA = {Suite.CLASSICAL: 130, Suite.PQ768: 1186, Suite.HYBRID768: 1218,
         Suite.PQ1024: 1666, Suite.HYBRID1024: 1698}


@pytest.fixture(params=list(Suite), ids=lambda s: s.name)
def keys(request: pytest.FixtureRequest) -> RecipientKeys:
    return RecipientKeys.generate(request.param)


def seal(keys: RecipientKeys, data: bytes) -> bytes:
    peer = keys.public_bundle()
    return encrypt_bytes(data, peer.to_bytes(), expected=keys.suite, trusted_id=peer.key_id)


@pytest.mark.parametrize("size", [0, 1, 1024, 1048576])
def test_roundtrip(keys: RecipientKeys, size: int) -> None:
    data = os.urandom(size)
    raw = seal(keys, data)
    assert len(raw) == size + EXTRA[keys.suite]
    if decrypt_bytes(raw, keys, expected=keys.suite) != data:
        pytest.fail("Plaintext mismatch")


def test_layout(keys: RecipientKeys) -> None:
    data = "文件测试".encode("utf-8")
    package = seal(keys, data)
    h = EXTRA[keys.suite] - 28
    header = package[:h]
    key = establish_receiver(keys, header, expected=keys.suite)
    assert AESGCM(key).decrypt(package[h:h+12], package[h+12:], header) == data


def test_reopen(keys: RecipientKeys) -> None:
    data = b"reopen"
    raw = seal(keys, data)
    password = os.urandom(32)
    loaded = RecipientKeys.restore(keys.encrypted_parts(password), password,
                                   expected=keys.suite, trusted_id=keys.public_bundle().key_id)
    assert decrypt_bytes(raw, loaded, expected=keys.suite) == data


@pytest.mark.parametrize("field", ["suite", "salt", "nonce", "payload", "tag",
                                   "truncated", "too_short", "appended"])
def test_rejection(keys: RecipientKeys, field: str) -> None:
    raw = seal(keys, b"synthetic")
    end = header_size(keys.suite)
    indexes = {"suite":5, "salt":38, "nonce":end, "payload":end+12, "tag":len(raw)-1}
    if field in indexes:
        i = indexes[field]
        raw = raw[:i] + bytes([raw[i] ^ 1]) + raw[i+1:]
    elif field == "truncated":
        raw = raw[:-1]
    elif field == "too_short":
        raw = raw[:end+27]
    else:
        raw += b"x"
    with pytest.raises(EnvelopeError, match="^Envelope rejected$"):
        decrypt_bytes(raw, keys, expected=keys.suite)


def test_wrong_recipient(keys: RecipientKeys) -> None:
    raw = seal(keys, b"demo")
    with pytest.raises(EnvelopeError):
        decrypt_bytes(raw, RecipientKeys.generate(keys.suite), expected=keys.suite)


def test_wrong_policy(keys: RecipientKeys) -> None:
    other = Suite.PQ768 if keys.suite == Suite.CLASSICAL else Suite.CLASSICAL
    with pytest.raises(EnvelopeError):
        decrypt_bytes(seal(keys, b"demo"), keys, expected=other)
