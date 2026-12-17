"""Tests for the report judgement in scripts/ekeng_sign_check.py.

The reports below keep the layout of real EKENG DSS reports (pdftotext -layout)
with a made-up signer.
"""

from __future__ import annotations

import importlib.util
from pathlib import Path

SCRIPT = Path(__file__).parent.parent / "scripts" / "ekeng_sign_check.py"


def _load_script():
    spec = importlib.util.spec_from_file_location("ekeng_sign_check", SCRIPT)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


check = _load_script()


def _report(indication: str, details: str, scope: str = "Full PDF (FULL)") -> str:
    return f"""\
Signature: Test Signer 0000000000
    Qualification level:     N/A
    Qualification Details:   Unable to build a certificate chain up to a trusted list!
    Indication:              {indication}
    AdES Validation Details: {details}
                             No acceptable revocation data for the certificate!
    Signature Format:        PKCS7-B
    Signature position:      1 out of 1
    Signature scope:         {scope}
                             The document ByteRange : [0, 691, 17077, 40969]

Document Information
    Signatures status:                           1 valid signatures, out of 1
"""


FIXED = _report(
    "TOTAL_PASSED - CERTIFICATE_CHAIN_GENERAL_FAILURE",
    "The certificate validation is not conclusive!",
)

BYTERANGE_BUG = _report(
    "TOTAL_PASSED - FORMAT_FAILURE",
    "The /ByteRange dictionary is not consistent!\n"
    "                             The reference data object is not intact!",
)


def test_current_signature_passes():
    assert check.judge(FIXED) == []


def test_plain_total_passed_passes():
    report = FIXED.replace(" - CERTIFICATE_CHAIN_GENERAL_FAILURE", "")
    assert check.judge(report) == []


def test_byterange_bug_fails():
    problems = check.judge(BYTERANGE_BUG)
    assert "indication TOTAL_PASSED - FORMAT_FAILURE" in problems
    assert "report says: The /ByteRange dictionary is not consistent!" in problems
    assert "report says: The reference data object is not intact!" in problems


def test_unknown_sub_indication_fails():
    report = FIXED.replace("CERTIFICATE_CHAIN_GENERAL_FAILURE", "HASH_FAILURE")
    assert check.judge(report) == ["indication TOTAL_PASSED - HASH_FAILURE"]


def test_partial_scope_fails():
    report = FIXED.replace("Full PDF (FULL)", "Partial PDF (PARTIAL)")
    assert check.judge(report) == ["signature scope is Partial PDF (PARTIAL), not FULL"]


def test_missing_indication_fails():
    assert check.judge("Document Information\n") == ["no Indication line in the report"]


def test_two_signatures_fail():
    report = FIXED.replace("out of 1", "out of 2")
    assert check.judge(report) == ["report does not describe exactly one signature"]
