# SPDX-License-Identifier: Apache-2.0
"""Validate signed PDFs with pyHanko, an implementation independent of Revenant.

Run by the CI ``pades-interop`` job over the PDFs each client signs with the
committed test signer. Revenant's own verifiers share Revenant's idea of the
file layout, which is how a ByteRange that signed the ``<`` of ``/Contents``
passed every test from 1.0 to 4.3.1. pyHanko does not share it.

The test signer is the only trust anchor, so the full verdict (integrity,
signature, chain, key usage) has to hold, not just the arithmetic.

Usage:
    python scripts/validate_pades.py SIGNER_CERT_DER PDF...
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

from asn1crypto import x509 as asn1_x509
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.sign.validation import validate_pdf_signature
from pyhanko.sign.validation.status import SignatureCoverageLevel
from pyhanko_certvalidator import ValidationContext

_BYTERANGE = re.compile(rb"/ByteRange\s*\[\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*\]")


def _check_gap(pdf: bytes) -> list[str]:
    """ISO 32000-1 12.8.1: the gap is the whole ``<hex>`` value."""
    problems: list[str] = []
    ranges = _BYTERANGE.findall(pdf)
    if len(ranges) != 1:
        return [f"expected one /ByteRange, found {len(ranges)}"]
    off1, len1, off2, len2 = (int(value) for value in ranges[0])
    if off1 != 0:
        problems.append(f"first range starts at {off1}, not 0")
    if pdf[len1 : len1 + 1] != b"<":
        problems.append(f"gap starts with {pdf[len1 : len1 + 1]!r}, not '<'")
    if pdf[off2 - 1 : off2] != b">":
        problems.append(f"gap ends with {pdf[off2 - 1 : off2]!r}, not '>'")
    if off2 + len2 != len(pdf):
        problems.append("second range does not reach the end of the file")
    return problems


def _validate(path: Path, signer_cert: asn1_x509.Certificate) -> list[str]:
    pdf = path.read_bytes()
    problems = _check_gap(pdf)
    with path.open("rb") as handle:
        reader = PdfFileReader(handle, strict=True)
        signatures = reader.embedded_signatures
        if len(signatures) != 1:
            return [*problems, f"expected one signature, found {len(signatures)}"]
        context = ValidationContext(trust_roots=[signer_cert], allow_fetching=False)
        status = validate_pdf_signature(signatures[0], context)
    if not status.intact:
        problems.append("digest does not match the signed byte range")
    if not status.valid:
        problems.append("signature does not verify")
    if status.coverage != SignatureCoverageLevel.ENTIRE_FILE:
        problems.append(f"coverage is {status.coverage}, not the entire file")
    if not status.bottom_line:
        problems.append("pyHanko's overall verdict is not valid:\n" + status.pretty_print_details())
    return problems


def main(argv: list[str]) -> int:
    if len(argv) < 3:
        print(__doc__, file=sys.stderr)
        return 2
    signer_cert = asn1_x509.Certificate.load(Path(argv[1]).read_bytes())
    failed = False
    for name in argv[2:]:
        problems = _validate(Path(name), signer_cert)
        if problems:
            failed = True
            print(f"FAIL {name}")
            for problem in problems:
                print(f"  - {problem}")
        else:
            print(f"OK   {name}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
