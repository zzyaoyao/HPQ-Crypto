# Standards, papers and implementation credits

The project uses published primitives and an experimental application-specific
composition. No conformance certification or standardized hybrid wire format
is claimed.

- [Langley, Hamburg and Turner, RFC 7748 §6.1 (2016)](https://www.rfc-editor.org/rfc/rfc7748#section-6.1). X25519 and the public test fixture.
- [NIST, FIPS 203 (2024)](https://doi.org/10.6028/NIST.FIPS.203). ML-KEM parameters and byte sizes.
- [Bos et al., CRYSTALS-Kyber (2018)](https://doi.org/10.1109/EuroSP.2018.00032). Background on the module-lattice KEM that preceded ML-KEM.
- [Krawczyk and Eronen, RFC 5869 (2010)](https://www.rfc-editor.org/rfc/rfc5869). HKDF context binding and Appendix A.1 fixture.
- [NIST SP 800-38D (2007)](https://doi.org/10.6028/NIST.SP.800-38D). GCM authenticated encryption.
- [RFC 9794 (2025)](https://www.rfc-editor.org/rfc/rfc9794). Terminology for post-quantum and traditional hybrid schemes.

The primary backend is [pyca/cryptography](https://cryptography.io/).
[pqcrypto](https://pypi.org/project/pqcrypto/) supplies the separate E06
benchmark and interoperability adapter. The GUI uses Streamlit. NumPy,
pandas and Matplotlib support data analysis, Pillow generates test samples
and pytest executes the test suite. Dependencies are installed from their
distributions, not vendored here. Public test fixtures must never be used as
operational keys. No third-party private data is required.
