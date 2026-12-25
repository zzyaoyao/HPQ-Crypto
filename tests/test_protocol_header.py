"""Synthetic fixtures test framing only, not key validity or authentication."""
import pytest
from src.protocol_header import Header, Suite, header_size, recipient_id

CASES = [(Suite.CLASSICAL,32,0,0,102), (Suite.PQ768,0,1088,1184,1158),
         (Suite.HYBRID768,32,1088,1184,1190), (Suite.PQ1024,0,1568,1568,1638),
         (Suite.HYBRID1024,32,1568,1568,1670)]


@pytest.mark.parametrize("suite,x,c,p,total", CASES)
def test_wire(suite: Suite, x: int, c: int, p: int, total: int) -> None:
    kid = recipient_id(suite, x_public=b"x"*x, pq_public=b"p"*p)
    h = Header(suite, kid, b"s"*32, b"e"*x, b"c"*c)
    raw = h.encode()
    assert raw == b"HPQC\x01" + bytes([suite]) + kid + b"s"*32 + b"e"*x + b"c"*c
    assert len(raw) == header_size(suite) == total
    assert Header.decode(raw, expected=suite) == h


def sample() -> bytes:
    return Header(Suite.CLASSICAL, bytes(32), bytes(32), bytes(32)).encode()


@pytest.mark.parametrize("offset,value", [(0,0),(4,2),(5,255),(5,2)])
def test_prefix(offset: int, value: int) -> None:
    raw = bytearray(sample())
    raw[offset] = value
    with pytest.raises(ValueError):
        Header.decode(bytes(raw), expected=Suite.CLASSICAL)


@pytest.mark.parametrize("raw", [b"",sample()[:-1],sample()+b"x"])
def test_length(raw: bytes) -> None:
    with pytest.raises(ValueError):
        Header.decode(raw, expected=Suite.CLASSICAL)


def test_wrong_policy() -> None:
    with pytest.raises(ValueError):
        Header.decode(sample(), expected=Suite.HYBRID768)


@pytest.mark.parametrize("field", ["key_id","salt","ephemeral","kem_ct"])
def test_invalid_field(field: str) -> None:
    fields = dict(key_id=bytes(32), salt=bytes(32), ephemeral=bytes(32))
    fields[field] = b"x"
    with pytest.raises(ValueError):
        Header(Suite.CLASSICAL, **fields)


def test_missing_recipient_component() -> None:
    with pytest.raises(ValueError):
        recipient_id(Suite.HYBRID768, x_public=bytes(32))


def test_binding() -> None:
    a = recipient_id(Suite.HYBRID768, x_public=bytes(32), pq_public=bytes(1184))
    b = recipient_id(Suite.HYBRID768, x_public=b"x"*32, pq_public=bytes(1184))
    assert a != b


def test_structural_only() -> None:
    raw = bytearray(sample())
    raw[38] ^= 1
    assert Header.decode(bytes(raw), expected=Suite.CLASSICAL).salt[0] == 1
