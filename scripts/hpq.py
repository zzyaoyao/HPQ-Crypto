"""HPQC v1 local CLI. Example commands are in docs/phase_3.md."""
import argparse
import getpass
import sys
from pathlib import Path
from cryptography.exceptions import UnsupportedAlgorithm

from src.file_crypto import decrypt_file, encrypt_file, read_limited, sha256_file, write_new
from src.protocol_header import Suite
from src.recipient_keys import RecipientKeys


def create_keys(folder: Path, suite: Suite, password: bytes) -> str:
    """Create a new key directory. Return the public fingerprint."""
    keys = RecipientKeys.generate(suite)
    parts = keys.encrypted_parts(password)
    pub = keys.public_bundle()
    folder.mkdir(mode=0o700, parents=True, exist_ok=False)
    for i, part in enumerate(parts):
        write_new(folder / f"part{i}.key", part)
    write_new(folder / "recipient.pub", pub.to_bytes())
    return pub.key_id.hex()


def load_keys(folder: Path, suite: Suite, pin: bytes, password: bytes) -> RecipientKeys:
    """Restore local encrypted PKCS8 files using an independently kept pin."""
    count = 2 if suite in (Suite.HYBRID768, Suite.HYBRID1024) else 1
    parts = tuple(read_limited(folder / f"part{i}.key", 16384) for i in range(count))
    return RecipientKeys.restore(parts, password, expected=suite, trusted_id=pin)


def main() -> int:
    """Run keygen, encrypt, decrypt or verify without exposing passphrases."""
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    for name in ("keygen", "encrypt", "decrypt", "verify"):
        p = sub.add_parser(name)
        if name != "verify":
            p.add_argument("--suite", choices=[s.name for s in Suite], required=True)
        if name in ("keygen", "decrypt"):
            p.add_argument("--keys", type=Path, required=True)
        if name == "encrypt":
            p.add_argument("--public", type=Path, required=True)
        if name in ("encrypt", "decrypt"):
            p.add_argument("--pin", required=True)
        if name != "keygen":
            p.add_argument("source", type=Path)
            p.add_argument("target", type=Path)
    args = parser.parse_args()
    try:
        if args.action == "verify":
            ok = sha256_file(args.source) == sha256_file(args.target)
            print("SHA-256 MATCH" if ok else "SHA-256 DIFFERENT")
            return 0 if ok else 1
        suite = Suite[args.suite]
        if args.action in ("encrypt", "decrypt"):
            pin = bytes.fromhex(args.pin)
            if len(pin) != 32:
                raise ValueError("Invalid fingerprint")
        if args.action in ("keygen", "decrypt"):
            if not sys.stdin.isatty():
                parser.error("Use an interactive terminal for password entry")
            password = getpass.getpass("Key password: ").encode("utf-8")
        if args.action == "keygen":
            if not password or password != getpass.getpass("Confirm: ").encode("utf-8"):
                parser.error("Password empty or confirmation differs")
            print("Public fingerprint:", create_keys(args.keys, suite, password))
        elif args.action == "encrypt":
            encrypt_file(args.source, args.target, read_limited(args.public, 1606),
                         expected=suite, trusted_id=pin)
        else:
            keys = load_keys(args.keys, suite, pin, password)
            decrypt_file(args.source, args.target, keys, expected=suite)
        print("Done")
        return 0
    except FileExistsError:
        print("Destination exists. Choose a new name.", file=sys.stderr)
    except (ValueError, TypeError, UnsupportedAlgorithm):
        print("Rejected. Check size, suite, fingerprint, keys and package.", file=sys.stderr)
    except OSError as exc:
        print(f"File operation failed: {exc.strerror}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
