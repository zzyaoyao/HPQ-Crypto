"""Local five-suite demonstration. Print lengths and status only."""
from hmac import compare_digest
from src.key_establishment import establish_sender, establish_receiver
from src.protocol_header import Suite
from src.recipient_keys import RecipientKeys


def main() -> None:
    """Simulate a trusted fingerprint channel in one process."""
    print("Suite          Header (B)   Key (B)   Match")
    for suite in Suite:
        bob = RecipientKeys.generate(suite)
        public = bob.public_bundle()
        trusted_pin = public.key_id
        alice = establish_sender(public.to_bytes(), expected=suite, trusted_id=trusted_pin)
        candidate = establish_receiver(bob, alice.header, expected=suite)
        if not compare_digest(alice.file_key, candidate):
            raise SystemExit("Key mismatch")
        print(f"{suite.name:<14}{len(alice.header):>10}{len(candidate):>10}    PASS")


if __name__ == "__main__":
    main()
