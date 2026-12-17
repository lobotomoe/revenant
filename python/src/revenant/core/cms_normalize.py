# SPDX-License-Identifier: Apache-2.0
"""Rewriting the CoSign digest-algorithm quirk into the plain hash OID.

The EKENG CoSign appliance assembles the CMS itself and writes the signature
algorithm (``sha1WithRSAEncryption``, 1.2.840.113549.1.1.5) where RFC 5652
expects a digest algorithm (``sha1``, 1.3.14.3.2.26). Lenient verifiers map it
back; strict ones (pyHanko, the ``cryptography`` package) reject the signature
before looking any further.

Neither ``SignedData.digestAlgorithms`` nor ``SignerInfo.digestAlgorithm`` is
covered by the RSA signature (only the signed attributes are), so the OID can
be replaced after signing. The rewrite is done on the encoded bytes: only the
two algorithm identifiers and the lengths of their ancestors change, and every
other element, the certificate and the signed attributes above all, is copied
byte for byte. Decoding and re-encoding the whole structure (as asn1crypto
does with ``dump(force=True)``) would not guarantee that.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from ..errors import CertificateError

if TYPE_CHECKING:
    from collections.abc import Callable

# DER content bytes of each RSA-with-hash OID the appliance could emit, paired
# with the bare hash OID.
_RSA_WITH_HASH_TO_HASH: dict[bytes, bytes] = {
    # 1.2.840.113549.1.1.5 -> 1.3.14.3.2.26
    bytes.fromhex("2A864886F70D010105"): bytes.fromhex("2B0E03021A"),
    # 1.2.840.113549.1.1.11 -> 2.16.840.1.101.3.4.2.1
    bytes.fromhex("2A864886F70D01010B"): bytes.fromhex("608648016503040201"),
    # 1.2.840.113549.1.1.12 -> 2.16.840.1.101.3.4.2.2
    bytes.fromhex("2A864886F70D01010C"): bytes.fromhex("608648016503040202"),
    # 1.2.840.113549.1.1.13 -> 2.16.840.1.101.3.4.2.3
    bytes.fromhex("2A864886F70D01010D"): bytes.fromhex("608648016503040203"),
}

_TAG_SEQUENCE = 0x30
_TAG_SET = 0x31
_TAG_OID = 0x06
_TAG_EXPLICIT_0 = 0xA0

_SIGNED_DATA_DIGEST_ALGORITHMS = 1
_SIGNER_INFO_DIGEST_ALGORITHM = 2


@dataclass(frozen=True)
class _Element:
    tag: int
    start: int
    content_start: int
    end: int


def normalize_digest_algorithms(cms_der: bytes) -> bytes:
    """
    Replace an RSA-with-hash OID in the digest-algorithm fields with the hash OID.

    Args:
        cms_der: A definite-length DER ``ContentInfo`` wrapping a ``SignedData``.

    Returns:
        The rewritten CMS, or the input unchanged when no field carries such an OID.

    Raises:
        CertificateError: If the blob is not a definite-length DER ``SignedData``.
    """
    content_info = _read_element(cms_der, 0, len(cms_der))
    if content_info.tag != _TAG_SEQUENCE or content_info.end != len(cms_der):
        raise _malformed("ContentInfo is not a single SEQUENCE")
    info_fields = _children(cms_der, content_info)
    if len(info_fields) != 2:
        raise _malformed("ContentInfo does not have two fields")
    content_type, explicit = info_fields
    if explicit.tag != _TAG_EXPLICIT_0:
        raise _malformed("ContentInfo content is not [0] EXPLICIT")
    explicit_inner = _children(cms_der, explicit)
    if len(explicit_inner) != 1 or explicit_inner[0].tag != _TAG_SEQUENCE:
        raise _malformed("[0] EXPLICIT does not hold a SignedData SEQUENCE")

    fields = [_bytes(cms_der, field) for field in _children(cms_der, explicit_inner[0])]
    if len(fields) <= _SIGNED_DATA_DIGEST_ALGORITHMS + 1:
        raise _malformed("SignedData is missing digestAlgorithms or signerInfos")

    digest_set, set_changed = _rewrite_each(
        fields[_SIGNED_DATA_DIGEST_ALGORITHMS], _rewrite_algorithm_identifier
    )
    signer_infos, infos_changed = _rewrite_each(fields[-1], _rewrite_signer_info)
    if not (set_changed or infos_changed):
        return cms_der
    fields[_SIGNED_DATA_DIGEST_ALGORITHMS] = digest_set
    fields[-1] = signer_infos

    signed_data = _encode(_TAG_SEQUENCE, b"".join(fields))
    explicit_bytes = _encode(_TAG_EXPLICIT_0, signed_data)
    return _encode(_TAG_SEQUENCE, _bytes(cms_der, content_type) + explicit_bytes)


def _rewrite_each(
    container: bytes, rewrite: Callable[[bytes], tuple[bytes, bool]]
) -> tuple[bytes, bool]:
    """Apply ``rewrite`` to every element of a SET, re-encoding it only on change."""
    element = _read_element(container, 0, len(container))
    if element.tag != _TAG_SET or element.end != len(container):
        raise _malformed("expected a SET")
    parts: list[bytes] = []
    changed = False
    for child in _children(container, element):
        rewritten, child_changed = rewrite(_bytes(container, child))
        parts.append(rewritten)
        changed = changed or child_changed
    if not changed:
        return container, False
    return _encode(_TAG_SET, b"".join(parts)), True


def _rewrite_signer_info(signer_info: bytes) -> tuple[bytes, bool]:
    """Rewrite the ``digestAlgorithm`` of one ``SignerInfo``, keeping the rest."""
    element = _read_element(signer_info, 0, len(signer_info))
    if element.tag != _TAG_SEQUENCE:
        raise _malformed("SignerInfo is not a SEQUENCE")
    fields = [_bytes(signer_info, field) for field in _children(signer_info, element)]
    if len(fields) <= _SIGNER_INFO_DIGEST_ALGORITHM:
        raise _malformed("SignerInfo has no digestAlgorithm")
    rewritten, changed = _rewrite_algorithm_identifier(fields[_SIGNER_INFO_DIGEST_ALGORITHM])
    if not changed:
        return signer_info, False
    fields[_SIGNER_INFO_DIGEST_ALGORITHM] = rewritten
    return _encode(_TAG_SEQUENCE, b"".join(fields)), True


def _rewrite_algorithm_identifier(identifier: bytes) -> tuple[bytes, bool]:
    """Swap an RSA-with-hash OID for its hash OID, keeping the parameters."""
    element = _read_element(identifier, 0, len(identifier))
    if element.tag != _TAG_SEQUENCE:
        raise _malformed("AlgorithmIdentifier is not a SEQUENCE")
    fields = _children(identifier, element)
    if not fields:
        raise _malformed("AlgorithmIdentifier is empty")
    oid, *parameters = fields
    if oid.tag != _TAG_OID:
        raise _malformed("AlgorithmIdentifier does not start with an OID")
    hash_oid = _RSA_WITH_HASH_TO_HASH.get(identifier[oid.content_start : oid.end])
    if hash_oid is None:
        return identifier, False
    content = _encode(_TAG_OID, hash_oid) + b"".join(_bytes(identifier, p) for p in parameters)
    return _encode(_TAG_SEQUENCE, content), True


def _children(der: bytes, parent: _Element) -> list[_Element]:
    found: list[_Element] = []
    position = parent.content_start
    while position < parent.end:
        child = _read_element(der, position, parent.end)
        position = child.end
        found.append(child)
    return found


def _read_element(der: bytes, start: int, limit: int) -> _Element:
    """Read the definite-length element at ``start``, ending at or before ``limit``."""
    if start + 2 > len(der):
        raise _malformed("truncated element header")
    tag = der[start]
    if tag & 0x1F == 0x1F:
        raise _malformed("multi-byte tags are not expected in CMS")
    first_length = der[start + 1]
    if first_length < 0x80:
        length = first_length
        header_len = 2
    else:
        count = first_length & 0x7F
        if count == 0:
            raise _malformed("indefinite length is not DER")
        digits = der[start + 2 : start + 2 + count]
        if len(digits) != count:
            raise _malformed("truncated length")
        length = int.from_bytes(digits, "big")
        header_len = 2 + count
    content_start = start + header_len
    end = content_start + length
    if end > limit:
        raise _malformed("element overruns its parent")
    return _Element(tag=tag, start=start, content_start=content_start, end=end)


def _bytes(der: bytes, element: _Element) -> bytes:
    return der[element.start : element.end]


def _encode(tag: int, content: bytes) -> bytes:
    """Encode a tag and content with a minimal DER length."""
    length = len(content)
    if length < 0x80:
        header = bytes([tag, length])
    else:
        digits = length.to_bytes((length.bit_length() + 7) // 8, "big")
        header = bytes([tag, 0x80 | len(digits)]) + digits
    return header + content


def _malformed(what: str) -> CertificateError:
    return CertificateError(f"Cannot normalize CMS digest algorithm: {what}")
