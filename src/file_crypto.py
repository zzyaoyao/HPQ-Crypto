"""One-shot file I/O for HPQC v1. Use trusted local directories."""
import hashlib
import os
from pathlib import Path
from tempfile import NamedTemporaryFile

from .envelope import decrypt_bytes, encrypt_bytes
from .protocol_header import Suite, header_size
from .recipient_keys import RecipientKeys

MAX_BYTES = 64 * 1024 * 1024


def read_limited(path: Path, limit: int) -> bytes:
    """Bound allocation even if the source changes during reading."""
    if not path.is_file():
        raise FileNotFoundError("Expected a regular input file")
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError("Input exceeds the configured size limit")
    return data


def write_new(path: Path, data: bytes) -> None:
    """Publish a complete new file with no overwrite on NTFS or POSIX."""
    path.parent.mkdir(parents=True, exist_ok=True)
    stream = NamedTemporaryFile(dir=path.parent, delete=False)
    temp = Path(stream.name)
    try:
        with stream as out:
            out.write(data)
            out.flush()
            os.fsync(out.fileno())
        if os.name == "nt":
            os.rename(temp, path)  # Windows refuses existing destinations.
        else:
            os.link(temp, path)
    finally:
        temp.unlink(missing_ok=True)


def encrypt_file(source: Path, output: Path, public: bytes, *,
                 expected: Suite, trusted_id: bytes) -> None:
    """Read one regular file and create a new envelope."""
    data = read_limited(source, MAX_BYTES)
    package = encrypt_bytes(data, public, expected=expected, trusted_id=trusted_id)
    write_new(output, package)


def decrypt_file(source: Path, output: Path, keys: RecipientKeys, *, expected: Suite) -> None:
    """Authenticate before creating any plaintext file."""
    package = read_limited(source, MAX_BYTES + header_size(expected) + 28)
    data = decrypt_bytes(package, keys, expected=expected)
    write_new(output, data)


def sha256_file(path: Path) -> str:
    """Return a streaming digest for local comparison."""
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()
