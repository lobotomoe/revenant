# SPDX-License-Identifier: Apache-2.0
"""ByteRange and CMS extraction from signed PDFs."""

from __future__ import annotations

import re
from typing import NamedTuple

from ...errors import PDFError
from .asn1 import MAX_CMS_HEX_CHARS, extract_der_from_padded_hex

# Regex pattern to find ByteRange arrays in PDF
BYTERANGE_PATTERN = rb"/ByteRange\s*\[\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*\]"


class ByteRangeCoverage(NamedTuple):
    """How much of a file one signature's ByteRange actually covers.

    A ByteRange ``[a b c d]`` covers ``[a, a+b)`` and ``[c, c+d)``. The hole
    between them is the ``/Contents`` slot holding the signature itself, so it
    is not a gap in coverage. Anything at or after ``c + d`` lies outside this
    signature entirely: in an incrementally updated PDF that is usually a later
    revision, which a subsequent signature may or may not cover.
    """

    covered_bytes: int
    total_bytes: int
    coverage_end: int

    @property
    def covers_to_eof(self) -> bool:
        """Whether the signature's coverage reaches the end of the file."""
        return self.coverage_end >= self.total_bytes

    @property
    def trailing_bytes(self) -> int:
        """Bytes after this signature's coverage, if any."""
        return max(self.total_bytes - self.coverage_end, 0)


def byterange_coverage(pdf_bytes: bytes, br_match: re.Match[bytes]) -> ByteRangeCoverage:
    """Measure what portion of the file a ByteRange covers."""
    len1 = int(br_match.group(2))
    off2 = int(br_match.group(3))
    len2 = int(br_match.group(4))
    return ByteRangeCoverage(
        covered_bytes=len1 + len2,
        total_bytes=len(pdf_bytes),
        coverage_end=off2 + len2,
    )


def extract_cms_from_byterange(
    pdf_bytes: bytes,
    len1: int,
    off2: int,
) -> bytes:
    """
    Extract CMS DER blob from a PDF given ByteRange parameters.

    This is the canonical low-level extraction function used by both
    signature verification and certificate discovery.

    Args:
        pdf_bytes: Complete PDF file bytes.
        len1: Length of first chunk (from ByteRange[1]).
        off2: Offset of second chunk (from ByteRange[2]).

    Returns:
        DER-encoded CMS/PKCS#7 blob.

    Raises:
        RevenantError: If the CMS blob cannot be located or parsed.
    """
    # Bounds validation
    if len1 <= 0:
        raise PDFError(f"Invalid ByteRange: len1 must be positive, got {len1}")
    if off2 <= len1:
        raise PDFError(f"Invalid ByteRange: off2 ({off2}) must be greater than len1 ({len1})")
    if off2 > len(pdf_bytes):
        raise PDFError(f"Invalid ByteRange: off2 ({off2}) exceeds PDF size ({len(pdf_bytes)})")

    # ByteRange structure: [0 len1 off2 len2]
    # The hex signature sits between angle brackets in the gap between chunks.
    # Two layouts are in circulation:
    #   ISO 32000-1 12.8.1 (Revenant 4.3.2+, CoSign): "<" is the first gap byte
    #     at len1, hex starts at len1+1.
    #   Revenant before 4.3.2: "<" is the last byte of chunk1 at len1-1, hex
    #     starts at len1. Still read so those files keep verifying.
    # The ">" is at off2-1 in both.
    if pdf_bytes[len1 - 1 : len1] == b"<":
        # Revenant before 4.3.2: chunk1 includes "<"
        hex_start = len1
    elif pdf_bytes[len1 : len1 + 1] == b"<":
        # ISO 32000-1: "<" is outside chunk1
        hex_start = len1 + 1
    else:
        raise PDFError(f"Expected '<' near offset {len1}, got {pdf_bytes[len1 - 1 : len1 + 1]!r}")

    hex_end = off2 - 1  # Position of ">"
    if pdf_bytes[hex_end : hex_end + 1] != b">":
        raise PDFError(
            f"Expected '>' at offset {hex_end}, got {pdf_bytes[hex_end : hex_end + 1]!r}"
        )

    # Bound the gap before decoding it, not after: the /Contents span is whatever
    # the document says it is, and turning it into a string is itself the
    # allocation worth refusing.
    gap_length = hex_end - hex_start
    if gap_length > MAX_CMS_HEX_CHARS:
        raise PDFError(
            f"Signature /Contents is {gap_length // 2} bytes, exceeds maximum "
            f"({MAX_CMS_HEX_CHARS // 2} bytes)"
        )

    hex_str = pdf_bytes[hex_start:hex_end].decode("ascii").strip()

    # Determine exact CMS length from ASN.1 SEQUENCE header rather than
    # using rstrip("0") which corrupts blobs ending in 0x00 bytes.
    try:
        cms_der = extract_der_from_padded_hex(hex_str)
    except ValueError as e:
        raise PDFError(f"Invalid hex in CMS blob: {e}") from e

    return cms_der


def extract_cms_from_byterange_match(
    pdf_bytes: bytes,
    br_match: re.Match[bytes],
) -> bytes:
    """
    Extract CMS DER blob from a regex ByteRange match.

    Convenience wrapper around extract_cms_from_byterange().

    Args:
        pdf_bytes: Complete PDF file bytes.
        br_match: Regex match from BYTERANGE_PATTERN.

    Returns:
        DER-encoded CMS/PKCS#7 blob.

    Raises:
        RevenantError: If the CMS blob cannot be located or parsed.
    """
    len1 = int(br_match.group(2))
    off2 = int(br_match.group(3))
    return extract_cms_from_byterange(pdf_bytes, len1, off2)


def extract_signature_data_from_match(
    pdf_bytes: bytes, br_match: re.Match[bytes]
) -> tuple[bytes, bytes]:
    """Extract ByteRange data and CMS blob from a specific ByteRange match.

    Args:
        pdf_bytes: Complete PDF file bytes.
        br_match: Regex match from BYTERANGE_PATTERN.

    Returns:
        (signed_data, cms_der) -- the concatenated ByteRange chunks and the CMS blob.

    Raises:
        RevenantError: If the ByteRange is invalid or CMS extraction fails.
    """
    off1 = int(br_match.group(1))
    len1 = int(br_match.group(2))
    off2 = int(br_match.group(3))
    len2 = int(br_match.group(4))

    if off1 != 0:
        raise PDFError(f"ByteRange offset1 should be 0, got {off1}")
    if off2 <= len1:
        raise PDFError(f"ByteRange offset2 ({off2}) <= len1 ({len1})")
    if off2 + len2 > len(pdf_bytes):
        raise PDFError(f"ByteRange extends beyond EOF: {off2}+{len2} > {len(pdf_bytes)}")

    chunk1 = pdf_bytes[off1 : off1 + len1]
    chunk2 = pdf_bytes[off2 : off2 + len2]
    signed_data = chunk1 + chunk2

    cms_der = extract_cms_from_byterange(pdf_bytes, len1, off2)
    return signed_data, cms_der


def extract_signature_data(pdf_bytes: bytes) -> tuple[bytes, bytes]:
    """
    Extract ByteRange data and CMS blob from the last signature in a signed PDF.

    For multi-signature PDFs, returns the last (most recent) signature.

    Returns:
        (signed_data, cms_der) -- the data that was signed and the CMS signature.

    Raises:
        RevenantError: If the PDF has no valid embedded signature.
    """
    br_matches = list(re.finditer(BYTERANGE_PATTERN, pdf_bytes))
    if not br_matches:
        raise PDFError("No /ByteRange found in PDF -- not a signed PDF?")
    return extract_signature_data_from_match(pdf_bytes, br_matches[-1])
