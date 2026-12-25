# Phase 1.3 | HKDF-SHA256

Run from the project root after installing the Phase 1.1 and 1.2 files.

    python -m pytest tests/test_key_derivation.py -q
    python -m pytest -q -rs

The sender calls generate_salt() once per file. The receiver must reuse the
same public salt. Both use derive_file_key(ikm, salt=salt, context=context).
Never print or persist the input secret or derived key.

The project API accepts 32 or 64 bytes of input keying material, a 32-byte
salt and nonempty context bytes. These are project choices. The output is
32 bytes. The info prefix identifies the project, version, cipher and purpose.
The RFC 5869 Appendix A.1 test checks all 42 bytes of the published example
using the underlying HKDF operation. The public API always returns 32 bytes.

Phase 2 still needs to specify the suite, input construction and canonical
public context encoding. Include the public salt in the authenticated header.
The test contexts are fixtures only. No hybrid security claim follows from
these tests. Never use the sample inputs for production.

Reference: https://www.rfc-editor.org/rfc/rfc5869#appendix-A.1
AI assistance: ChatGPT generated this module, its tests and this note.
Record local execution and any personal modifications in the final report.
