# SPDX-License-Identifier: Apache-2.0
# pyright: reportUnknownMemberType=false, reportUnknownVariableType=false, reportUnknownArgumentType=false
"""Tests for rewriting the CoSign digest-algorithm quirk."""

from __future__ import annotations

from pathlib import Path

import pytest
from asn1crypto import cms as asn1_cms

from revenant.core.cms_normalize import normalize_digest_algorithms
from revenant.core.pdf.cms_signature import verify_signer_signature
from revenant.errors import CertificateError

_PKI_TESTDATA = (
    Path(__file__).resolve().parents[2] / "rust/crates/revenant-sign-core/src/pki/testdata"
)
# Built by build_cosign_quirk_cms in the fixture generator: the appliance's
# shape, with sha1WithRSAEncryption in both digest-algorithm fields.
_COSIGN_QUIRK_CMS = (_PKI_TESTDATA / "cms_cosign_digest_quirk.der").read_bytes()
_COSIGN_QUIRK_CONTENT = b"revenant cosign digest quirk fixture"

_SHA1_RSA = "1.2.840.113549.1.1.5"
_SHA1 = "1.3.14.3.2.26"


def _digest_oids(cms_der: bytes) -> tuple[list[str], str]:
    signed_data = asn1_cms.ContentInfo.load(cms_der)["content"]
    algorithm_set = [alg["algorithm"].dotted for alg in signed_data["digest_algorithms"]]
    signer = signed_data["signer_infos"][0]
    return algorithm_set, signer["digest_algorithm"]["algorithm"].dotted


def test_rewrites_both_fields() -> None:
    assert _digest_oids(_COSIGN_QUIRK_CMS) == ([_SHA1_RSA], _SHA1_RSA)
    normalized = normalize_digest_algorithms(_COSIGN_QUIRK_CMS)
    assert _digest_oids(normalized) == ([_SHA1], _SHA1)
    # Two 9-byte OIDs became 5-byte ones.
    assert len(_COSIGN_QUIRK_CMS) - len(normalized) == 8


def test_keeps_certificate_and_signer_bytes() -> None:
    normalized = normalize_digest_algorithms(_COSIGN_QUIRK_CMS)
    before = asn1_cms.ContentInfo.load(_COSIGN_QUIRK_CMS)["content"]
    after = asn1_cms.ContentInfo.load(normalized)["content"]
    assert after["certificates"].contents == before["certificates"].contents
    signer_before = before["signer_infos"][0]
    signer_after = after["signer_infos"][0]
    for field in ("sid", "signed_attrs", "signature_algorithm", "signature"):
        assert signer_after[field].dump() == signer_before[field].dump(), field


def test_signature_still_verifies() -> None:
    normalized = normalize_digest_algorithms(_COSIGN_QUIRK_CMS)
    assert verify_signer_signature(normalized, _COSIGN_QUIRK_CONTENT).valid is True


def test_leaves_plain_digest_oid_alone() -> None:
    normalized = normalize_digest_algorithms(_COSIGN_QUIRK_CMS)
    assert normalize_digest_algorithms(normalized) is normalized


def test_refuses_indefinite_length() -> None:
    with pytest.raises(CertificateError, match="indefinite"):
        normalize_digest_algorithms(b"\x30\x80\x00\x00")


def test_refuses_trailing_bytes() -> None:
    with pytest.raises(CertificateError, match="single SEQUENCE"):
        normalize_digest_algorithms(_COSIGN_QUIRK_CMS + b"\x00")
