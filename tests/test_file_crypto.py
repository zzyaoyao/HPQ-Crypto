"""Use tmp_path and synthetic data only. Never read real user keys."""
import os
from pathlib import Path
from unittest.mock import patch
import pytest

from scripts import hpq
from src import file_crypto as io
from src.envelope import EnvelopeError
from src.protocol_header import Suite
from src.recipient_keys import RecipientKeys


@pytest.fixture(params=list(Suite), ids=lambda s:s.name)
def keys(request: pytest.FixtureRequest) -> RecipientKeys:
    return RecipientKeys.generate(request.param)


def package(tmp_path: Path, keys: RecipientKeys, data: bytes) -> Path:
    """Create a temporary package."""
    src, dst = tmp_path / "输入 file.bin", tmp_path / "sealed.hpq"
    src.write_bytes(data)
    pub = keys.public_bundle()
    io.encrypt_file(src, dst, pub.to_bytes(), expected=keys.suite, trusted_id=pub.key_id)
    return dst


@pytest.mark.parametrize("size", [0, 1024])
def test_restore(tmp_path: Path, keys: RecipientKeys, size: int) -> None:
    data = os.urandom(size)
    pkg = package(tmp_path, keys, data)
    out = tmp_path / "output" / "恢复.bin"
    io.decrypt_file(pkg, out, keys, expected=keys.suite)
    assert out.read_bytes() == data
    assert io.sha256_file(out) == io.sha256_file(tmp_path / "输入 file.bin")


@pytest.mark.parametrize("case", ["wrong_recipient","truncated","changed_tag"])
def test_reject(tmp_path: Path, keys: RecipientKeys, case: str) -> None:
    pkg = package(tmp_path, keys, b"payload")
    data = pkg.read_bytes()
    if case == "wrong_recipient":
        keys = RecipientKeys.generate(keys.suite)
    elif case == "truncated":
        pkg.write_bytes(data[:10])
    else:
        pkg.write_bytes(data[:-1] + bytes([data[-1] ^ 1]))
    out = tmp_path / "output" / "restored.bin"
    with pytest.raises(EnvelopeError):
        io.decrypt_file(pkg, out, keys, expected=keys.suite)
    assert not out.parent.exists()


def test_no_overwrite(tmp_path: Path, keys: RecipientKeys) -> None:
    pkg = package(tmp_path, keys, b"example")
    out = tmp_path / "existing"
    out.write_bytes(b"keep")
    before = set(tmp_path.iterdir())
    with pytest.raises(FileExistsError):
        io.decrypt_file(pkg, out, keys, expected=keys.suite)
    assert out.read_bytes() == b"keep" and set(tmp_path.iterdir()) == before


@pytest.mark.parametrize("suite", list(Suite))
def test_key_storage(tmp_path: Path, suite: Suite) -> None:
    pwd = os.urandom(32)
    folder = tmp_path / "keys"
    pin = bytes.fromhex(hpq.create_keys(folder, suite, pwd))
    with pytest.raises(ValueError):
        hpq.load_keys(folder, suite, pin, os.urandom(32))
    restored = hpq.load_keys(folder, suite, pin, pwd)
    assert restored.public_bundle().to_bytes() == (folder / "recipient.pub").read_bytes()
    with pytest.raises(FileExistsError):
        hpq.create_keys(folder, suite, pwd)


def test_limit(tmp_path: Path) -> None:
    path = tmp_path / "data"
    path.write_bytes(b"1234")
    assert io.read_limited(path, 4) == b"1234"
    with pytest.raises(ValueError):
        io.read_limited(path, 3)


def test_cli(tmp_path: Path) -> None:
    def run(*args: object) -> int:
        with patch("sys.argv", ["hpq", *map(str,args)]), patch("sys.stdin.isatty", return_value=True), patch("getpass.getpass", return_value=pw):
            return hpq.main()
    pw = os.urandom(32).hex()
    folder, src, dst, out = (tmp_path / s for s in ("keys","input","package","output"))
    src.write_bytes(b"content")
    opts = ["--suite","HYBRID768"]
    assert run("keygen",*opts,"--keys",folder) == 0
    pub = folder / "recipient.pub"
    from src.protocol_header import recipient_id
    raw = pub.read_bytes()
    pin = recipient_id(Suite.HYBRID768, x_public=raw[6:38], pq_public=raw[38:]).hex()
    opts += ["--pin",pin]
    assert run("encrypt",*opts,"--public",pub,src,dst) == 0
    assert run("decrypt",*opts,"--keys",folder,dst,out) == 0
    assert run("verify",src,out) == 0
    assert run("verify",src,dst) == 1
