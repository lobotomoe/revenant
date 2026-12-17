# SPDX-License-Identifier: Apache-2.0
"""Write a PDF signed by the test signer for the CI ``pades-interop`` job.

The job checks it with pyHanko: an independent verifier, so a layout mistake
our own verifier shares (the pre-4.3.2 ByteRange) cannot pass. Skipped unless
REVENANT_INTEROP_OUT names the output directory.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import pkcs7

from revenant.core.signing import EmbeddedSignatureOptions, sign_pdf_embedded

_RUST_CORE = Path(__file__).resolve().parents[2] / "rust/crates/revenant-sign-core/src"
_BLANK_LETTER = _RUST_CORE / "pdf/testdata/blank_letter.pdf"
_SIGNER_CERT = _RUST_CORE / "pki/testdata/test_signer_cert.der"
_SIGNER_KEY = _RUST_CORE / "pki/testdata/test_signer_key.der"

_OUTPUT_DIR = os.environ.get("REVENANT_INTEROP_OUT")


class _TestSignerTransport:
    """Signs with the committed throwaway test key; never leaves the process."""

    def __init__(self) -> None:
        self._cert = x509.load_der_x509_certificate(_SIGNER_CERT.read_bytes())
        key = serialization.load_der_private_key(_SIGNER_KEY.read_bytes(), password=None)
        if not isinstance(key, rsa.RSAPrivateKey):
            raise TypeError("test_signer_key.der is not an RSA key")
        self._key = key

    def sign_data(self, data: bytes, username: str, password: str, timeout: int) -> bytes:
        return (
            pkcs7.PKCS7SignatureBuilder()
            .set_data(data)
            .add_signer(self._cert, self._key, hashes.SHA256())
            .sign(
                serialization.Encoding.DER,
                [pkcs7.PKCS7Options.DetachedSignature, pkcs7.PKCS7Options.Binary],
            )
        )

    def sign_hash(self, hash_bytes: bytes, username: str, password: str, timeout: int) -> bytes:
        raise NotImplementedError("the interop artifact signs data only")

    def sign_pdf_detached(
        self, pdf_bytes: bytes, username: str, password: str, timeout: int
    ) -> bytes:
        raise NotImplementedError("the interop artifact signs data only")


@pytest.mark.skipif(_OUTPUT_DIR is None, reason="REVENANT_INTEROP_OUT is not set")
def test_write_pades_interop_artifact() -> None:
    assert _OUTPUT_DIR is not None
    signed = sign_pdf_embedded(
        _BLANK_LETTER.read_bytes(),
        _TestSignerTransport(),
        "user",
        "pass",
        options=EmbeddedSignatureOptions(name="Interop Signer", reason="Interop"),
    )
    (Path(_OUTPUT_DIR) / "python.pdf").write_bytes(signed)
