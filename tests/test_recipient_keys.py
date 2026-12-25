"""Phase 2.2 tests use transient keys and random passwords only."""
import os
import pytest
from src import classical as x, post_quantum as pq
from src.protocol_header import Header, Suite
from src.recipient_keys import PublicBundle, RecipientKeys

H = Suite.HYBRID768


@pytest.mark.parametrize("suite,size", list(zip(Suite, [38,1190,1222,1574,1606])))
def test_public(suite: Suite, size: int) -> None:
    key = RecipientKeys.generate(suite)
    pub = key.public_bundle()
    raw = pub.to_bytes()
    assert len(raw) == size and len(pub.key_id) == 32
    assert PublicBundle.from_bytes(raw, expected=suite, trusted_id=pub.key_id) == pub


@pytest.mark.parametrize("suite", list(Suite))
def test_restore_and_use(suite: Suite) -> None:
    original = RecipientKeys.generate(suite)
    password = os.urandom(32)
    pub = original.public_bundle()
    parts = original.encrypted_parts(password)
    restored = RecipientKeys.restore(parts, password, expected=suite, trusted_id=pub.key_id)
    assert restored.public_bundle() == pub
    if restored.x_private is not None:
        sender = x.generate_private_key()
        if x.exchange(sender, pub.x_public) != x.exchange(restored.x_private, x.public_key_bytes(sender)):
            pytest.fail("X25519 round trip failed")
    if restored.pq_private is not None:
        secret, ct = pq.encapsulate(pub.pq_public, 768 if len(pub.pq_public)==1184 else 1024)
        if pq.decapsulate(restored.pq_private, ct) != secret:
            pytest.fail("KEM round trip failed")


@pytest.mark.parametrize("case", ["truncated","extra","version","magic","policy","replacement"])
def test_import_rejection(case: str) -> None:
    p = RecipientKeys.generate(H).public_bundle()
    raw = p.to_bytes()
    altered = {"truncated":raw[:-1], "extra":raw+b"!", "version":raw[:4]+b"\x02"+raw[5:],
               "magic":b"Z"+raw[1:], "replacement":RecipientKeys.generate(H).public_bundle().to_bytes()}
    with pytest.raises(ValueError):
        PublicBundle.from_bytes(altered.get(case,raw),
                                expected=Suite.PQ768 if case=="policy" else H, trusted_id=p.key_id)


@pytest.mark.parametrize("case", ["password","empty","missing","reversed","mixed","level","extra"])
def test_restore_rejection(case: str) -> None:
    k = RecipientKeys.generate(H)
    password = os.urandom(32)
    parts = k.encrypted_parts(password)
    if case == "password":
        password = os.urandom(32)
    elif case == "empty":
        password = b""
    elif case == "missing":
        parts = parts[:1]
    elif case == "extra":
        parts += parts[:1]
    elif case == "reversed":
        parts = parts[::-1]
    elif case == "mixed":
        parts = (parts[0], RecipientKeys.generate(H).encrypted_parts(password)[1])
    with pytest.raises(ValueError):
        RecipientKeys.restore(parts, password, expected=Suite.HYBRID1024 if case=="level" else H,
                              trusted_id=k.public_bundle().key_id)


@pytest.mark.parametrize("case", ["match","wrong_id","wrong_suite"])
def test_header(case: str) -> None:
    pub = RecipientKeys.generate(H).public_bundle()
    suite = Suite.PQ768 if case=="wrong_suite" else H
    hdr = Header(suite, bytes(32) if case=="wrong_id" else pub.key_id,
                 bytes(32), b"" if suite==Suite.PQ768 else bytes(32), bytes(1088))
    if case == "match":
        pub.check_header(hdr)
    else:
        with pytest.raises(ValueError):
            pub.check_header(hdr)


def test_missing_keys() -> None:
    with pytest.raises(ValueError):
        RecipientKeys(H)


def test_no_empty_export_password() -> None:
    with pytest.raises(ValueError):
        RecipientKeys.generate(H).encrypted_parts(b"")


def test_explicit_suite() -> None:
    with pytest.raises(TypeError):
        RecipientKeys.generate(3)  # type: ignore[arg-type]


def test_repr() -> None:
    assert "private" not in repr(RecipientKeys.generate(H))
