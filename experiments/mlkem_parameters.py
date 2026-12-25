"""Optional E06 adapter. All three parameter sets use pqcrypto 1.0.0."""
from types import ModuleType
from pqcrypto.kem import ml_kem_512, ml_kem_768, ml_kem_1024


def backend(level: int) -> ModuleType:
    """Return the requested implementation without fallback."""
    suites = {512: ml_kem_512, 768: ml_kem_768, 1024: ml_kem_1024}
    if level not in suites:
        raise ValueError("Unknown ML-KEM parameter set")
    return suites[level]
