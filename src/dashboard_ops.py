"""Local dashboard operations. No shared caches of cryptographic material."""
import json
from pathlib import Path
import pandas as pd
from .protocol_header import Suite, header_size
from .recipient_keys import RecipientKeys
from .file_crypto import MAX_BYTES
from .envelope import encrypt_bytes, decrypt_bytes
from scripts.hpq import create_keys, load_keys
import re

ROOT = Path(__file__).resolve().parents[1]
LABELS = dict(zip(Suite, ["Classical","PQ768","Hybrid768","PQ1024","Hybrid1024"]))
SIZES = {1024:"1 KiB",102400:"100 KiB",1048576:"1 MiB",10485760:"10 MiB",52428800:"50 MiB"}


def data():
    """Read the supplied full run on disk."""
    folder = ROOT / "dashboard_data"
    s = pd.read_csv(folder/"summary.csv")
    a = pd.read_csv(folder/"phase4.csv")
    m = json.loads((folder/"run.json").read_text())
    if m["mode"] != "full" or len(s)!=74 or s["count"].sum()!=25500 or len(a)!=80:
        raise ValueError("Unexpected run")
    return s,a,m


def directory(name: str) -> Path:
    """Use a single, local, non-reserved folder name."""
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,48}",name) or re.fullmatch(
            r"CON|PRN|AUX|NUL|COM[0-9]|LPT[0-9]",name,re.I):
        raise ValueError("Use a simple local key name")
    base=ROOT/"secrets"
    path=base/name
    if path.resolve().parent != base.resolve() or base.resolve().parent != ROOT:
        raise ValueError("Invalid key path")
    return path


def open_keys(name: str, suite: Suite, password: str, pin: str, create: bool) -> RecipientKeys:
    """Use the same on-disk format as scripts.hpq."""
    path = directory(name)
    if not password:
        raise ValueError("Missing password")
    pwd=password.encode()
    if create:
        pin=create_keys(path,suite,pwd)
    return load_keys(path,suite,bytes.fromhex(pin.strip()),pwd)


def process(blob: bytes, suite: Suite, keys: RecipientKeys | None,
            decrypt: bool, external: bytes | None = None, pin: str = "") -> bytes:
    """Handle one file, preserving the suite choice and validation rules."""
    if len(blob)>MAX_BYTES+(header_size(suite)+28 if decrypt else 0):
        raise ValueError("Too large")
    if decrypt:
        if keys is None:
            raise ValueError("Missing keys")
        return decrypt_bytes(blob,keys,expected=suite)
    if external is None:
        if keys is None:
            raise ValueError("Missing recipient")
        pub=keys.public_bundle()
        external,pin=pub.to_bytes(),pub.key_id.hex()
    return encrypt_bytes(blob,external,expected=suite,trusted_id=bytes.fromhex(pin.strip()))
