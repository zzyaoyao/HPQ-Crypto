"""Run with python -m scripts.demo_envelope. Synthetic inputs only."""
from src.envelope import EnvelopeError, decrypt_bytes, encrypt_bytes
from src.protocol_header import Suite
from src.recipient_keys import RecipientKeys


def main() -> None:
    """Demonstrate five suites with a simulated independent pin channel."""
    data = bytes(range(256)) * 4
    print("Suite         Input B   Package B   Extra B   Restore   Modified tag")
    for suite in Suite:
        bob = RecipientKeys.generate(suite)
        public = bob.public_bundle()
        package = encrypt_bytes(data, public.to_bytes(), expected=suite,
                                trusted_id=public.key_id)
        if decrypt_bytes(package, bob, expected=suite) != data:
            raise SystemExit("Plaintext mismatch")
        changed = package[:-1] + bytes([package[-1] ^ 1])
        try:
            decrypt_bytes(changed, bob, expected=suite)
        except EnvelopeError:
            print(f"{suite.name:<12}{len(data):>9}{len(package):>12}"
                  f"{len(package)-len(data):>10}   PASS      REJECTED")
        else:
            raise SystemExit("Modified package accepted")


if __name__ == "__main__":
    main()
