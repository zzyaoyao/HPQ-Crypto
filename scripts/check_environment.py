"""Backend smoke tests for the HPQ-Crypto reference environment."""
import os
import platform
from importlib.metadata import version
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.backends.openssl.backend import backend
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


def require(ok: bool) -> None:
    if not ok:
        raise RuntimeError("Unexpected backend result")


def test_x25519() -> None:
    a, b = X25519PrivateKey.generate(), X25519PrivateKey.generate()
    secret = a.exchange(b.public_key())
    require(len(secret) == len(a.public_key().public_bytes_raw()) == 32)
    require(secret == b.exchange(a.public_key()))


def test_mlkem768() -> None:
    key = MLKEM768PrivateKey.generate()
    pub = key.public_key()
    secret, ct = pub.encapsulate()
    require((len(pub.public_bytes_raw()), len(ct), len(secret)) == (1184, 1088, 32))
    require(key.decapsulate(ct) == secret)


def test_hkdf() -> None:
    salt, secret = os.urandom(32), os.urandom(32)
    def derive(label: bytes) -> bytes:
        return HKDF(hashes.SHA256(), 32, salt, label).derive(secret)
    first = derive(b"A")
    require(len(first) == 32 and first == derive(b"A") and first != derive(b"B"))


def test_aes_gcm() -> None:
    aes = AESGCM(AESGCM.generate_key(bit_length=256))
    nonce = os.urandom(12)
    data = aes.encrypt(nonce, b"demo", b"header")
    require(len(data) == 20 and aes.decrypt(nonce, data, b"header") == b"demo")
    try:
        aes.decrypt(nonce, bytes([data[0] ^ 1]) + data[1:], b"header")
    except InvalidTag:
        return
    raise RuntimeError("Modified ciphertext accepted")


if __name__ == "__main__":
    print(platform.platform(), platform.python_version(), version("cryptography"),
          backend.openssl_version_text())
    for check in (test_x25519, test_mlkem768, test_hkdf, test_aes_gcm):
        check()
        print(check.__name__, "PASS")
