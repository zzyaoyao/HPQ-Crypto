"""HPQ-Crypto Phase 4. Functional acceptance tests on disposable files."""
import csv
from dataclasses import asdict, dataclass
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4

from src.envelope import EnvelopeError, encrypt_bytes
from src.file_crypto import decrypt_file
from src.protocol_header import Suite, header_size
from src.recipient_keys import RecipientKeys

MESSAGE = bytes(range(256)) * 4


@dataclass(frozen=True)
class Result:
    suite: str
    case: str
    expected: str
    observed: str
    output_state: str
    verdict: str


def changed(raw: bytes, offset: int) -> bytes:
    """Change one bit in a synthetic package copy."""
    return raw[:offset] + bytes([raw[offset] ^ 1]) + raw[offset+1:]


def evaluate(suite: Suite) -> list[Result]:
    """Check one valid baseline and isolated variations on that baseline."""
    keys = RecipientKeys.generate(suite)
    pub = keys.public_bundle()
    raw = encrypt_bytes(MESSAGE, pub.to_bytes(), expected=suite, trusted_id=pub.key_id)
    end = header_size(suite)
    offsets = {"magic": 0, "version": 4, "suite_id": 5, "recipient_id": 6,
               "salt": 38, "key_material": end-1, "nonce": end,
               "ciphertext": end+12, "tag": len(raw)-1}
    cases = {"valid": raw, **{name:changed(raw,i) for name,i in offsets.items()},
             "truncated":raw[:-1], "appended":raw+b"x", "empty_package":b"",
             "wrong_recipient":raw, "wrong_policy":raw, "existing_output":raw}
    results = []
    with TemporaryDirectory() as tmp:
        for name, data in cases.items():
            root = Path(tmp) / name
            root.mkdir()
            package, output = root / "input.hpq", root / "output.bin"
            package.write_bytes(data)
            recipient = RecipientKeys.generate(suite) if name == "wrong_recipient" else keys
            policy = suite
            if name == "wrong_policy":
                policy = Suite.PQ768 if suite == Suite.CLASSICAL else Suite.CLASSICAL
            expected, state = "REJECTED", "ABSENT"
            if name == "valid":
                expected, state = "ACCEPTED", "EXACT"
            elif name == "existing_output":
                output.write_bytes(b"preserve")
                expected, state = "EXISTS", "PRESERVED"
            try:
                decrypt_file(package, output, recipient, expected=policy)
                observed = "ACCEPTED"
            except EnvelopeError:
                observed = "REJECTED"
            except FileExistsError:
                observed = "EXISTS"
            except Exception as exc:
                observed = "ERROR_" + type(exc).__name__
            actual = "ABSENT"
            if output.exists():
                value = output.read_bytes()
                actual = "EXACT" if value == MESSAGE else "PRESERVED" if value == b"preserve" else "OTHER"
            if set(root.iterdir()) - {package,output}:
                actual = "EXTRA_FILES"
            passed = (observed,actual) == (expected,state)
            results.append(Result(suite.name,name,expected,observed,actual,
                                  "PASS" if passed else "FAIL"))
    return results


def main() -> int:
    """Save every outcome, including unexpected results, and fail closed."""
    rows = []
    for suite in Suite:
        group = evaluate(suite)
        rows.extend(group)
        print(f"{suite.name:12} {sum(r.verdict == 'PASS' for r in group)}/{len(group)}")
    path = Path("results/raw") / f"phase4_{uuid4().hex[:12]}.csv"
    path.parent.mkdir(parents=True,exist_ok=True)
    with path.open("x",encoding="utf-8",newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(asdict(rows[0])))
        writer.writeheader()
        writer.writerows(asdict(r) for r in rows)
    bad = [r for r in rows if r.verdict != "PASS"]
    print(f"{len(rows)-len(bad)}/{len(rows)} PASS | {path}")
    for r in bad:
        print(r)
    return int(bool(bad))


if __name__ == "__main__":
    raise SystemExit(main())
