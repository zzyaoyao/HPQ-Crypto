"""Phase 2.3. Never include transient key values in assertion messages."""
from dataclasses import replace
from hmac import compare_digest
import os

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from src import aes_gcm
from src.key_establishment import SenderResult, establish_receiver, establish_sender
from src.protocol_header import Header, Suite
from src.recipient_keys import RecipientKeys

ALL = list(Suite)


def send(keys: RecipientKeys) -> SenderResult:
    """Simulate an independent trusted pin for a local test."""
    pub = keys.public_bundle()
    return establish_sender(pub.to_bytes(), expected=keys.suite, trusted_id=pub.key_id)


@pytest.mark.parametrize("suite", ALL)
def test_round_trip(suite: Suite) -> None:
    keys = RecipientKeys.generate(suite)
    result = send(keys)
    candidate = establish_receiver(keys, result.header, expected=suite)
    assert len(result.file_key) == len(candidate) == 32
    if not compare_digest(candidate, result.file_key):
        pytest.fail("Endpoint keys differ")
    assert "file_key" not in repr(result)


@pytest.mark.parametrize("suite", ALL)
def test_independent_schedule(suite: Suite) -> None:
    """Recompute from wire offsets and library primitives, independent of wrappers."""
    keys = RecipientKeys.generate(suite)
    result = send(keys)
    raw = result.header
    offset = 70
    parts = []
    if keys.x_private is not None:
        public = X25519PublicKey.from_public_bytes(raw[offset:offset+32])
        parts.append(keys.x_private.exchange(public))
        offset += 32
    if keys.pq_private is not None:
        parts.append(keys.pq_private.decapsulate(raw[offset:]))
    ref = HKDF(algorithm=hashes.SHA256(), length=32, salt=raw[38:70],
               info=b"HPQ-Crypto/v1/AES-256-GCM/file-key\x00" + raw).derive(b"".join(parts))
    if not compare_digest(ref, result.file_key):
        pytest.fail("Key schedule differs from v1 specification")


@pytest.mark.parametrize("suite", ALL)
def test_two_files(suite: Suite) -> None:
    keys = RecipientKeys.generate(suite)
    a, b = send(keys), send(keys)
    ha, hb = (Header.decode(r.header, expected=suite) for r in (a, b))
    assert ha.salt != hb.salt
    if ha.ephemeral:
        assert ha.ephemeral != hb.ephemeral
    if ha.kem_ct:
        assert ha.kem_ct != hb.kem_ct
    if compare_digest(a.file_key, b.file_key):
        pytest.fail("Repeated file key")


@pytest.mark.parametrize("suite", ALL)
def test_wrong_recipient(suite: Suite) -> None:
    a, b = RecipientKeys.generate(suite), RecipientKeys.generate(suite)
    with pytest.raises(ValueError):
        establish_sender(a.public_bundle().to_bytes(), expected=suite,
                         trusted_id=b.public_bundle().key_id)
    result = send(a)
    with pytest.raises(ValueError):
        establish_receiver(b, result.header, expected=suite)


@pytest.mark.parametrize("suite", ALL)
def test_changed_salt(suite: Suite) -> None:
    keys = RecipientKeys.generate(suite)
    r = send(keys)
    h = Header.decode(r.header, expected=suite)
    modified = replace(h, salt=bytes([h.salt[0] ^ 1]) + h.salt[1:]).encode()
    other = establish_receiver(keys, modified, expected=suite)
    if compare_digest(other, r.file_key):
        pytest.fail("Changed salt was ignored")
    nonce, sealed = aes_gcm.encrypt(r.file_key, b"test", aad=r.header)
    with pytest.raises(InvalidTag):
        aes_gcm.decrypt(other, nonce, sealed, aad=modified)


@pytest.mark.parametrize("suite", ALL)
def test_restored_recipient(suite: Suite) -> None:
    keys = RecipientKeys.generate(suite)
    r = send(keys)
    pw = os.urandom(32)
    restored = RecipientKeys.restore(keys.encrypted_parts(pw), pw, expected=suite,
                                     trusted_id=keys.public_bundle().key_id)
    key = establish_receiver(restored, r.header, expected=suite)
    if not compare_digest(key, r.file_key):
        pytest.fail("Restored recipient mismatch")


def test_policy_mismatch() -> None:
    keys = RecipientKeys.generate(Suite.HYBRID768)
    with pytest.raises(ValueError):
        establish_receiver(keys, send(keys).header, expected=Suite.PQ768)


def test_bad_ephemeral() -> None:
    keys = RecipientKeys.generate(Suite.HYBRID768)
    h = Header.decode(send(keys).header, expected=keys.suite)
    with pytest.raises(ValueError):
        establish_receiver(keys, replace(h, ephemeral=bytes(32)).encode(), expected=keys.suite)
