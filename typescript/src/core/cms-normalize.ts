// SPDX-License-Identifier: Apache-2.0
/**
 * Rewriting the CoSign digest-algorithm quirk into the plain hash OID.
 *
 * The EKENG CoSign appliance assembles the CMS itself and writes the signature
 * algorithm (`sha1WithRSAEncryption`, 1.2.840.113549.1.1.5) where RFC 5652
 * expects a digest algorithm (`sha1`, 1.3.14.3.2.26). Lenient verifiers map it
 * back; strict ones (pyHanko, the `cryptography` package) reject the signature
 * before looking any further.
 *
 * Neither `SignedData.digestAlgorithms` nor `SignerInfo.digestAlgorithm` is
 * covered by the RSA signature (only the signed attributes are), so the OID can
 * be replaced after signing. The rewrite is done on the encoded bytes: only the
 * two algorithm identifiers and the lengths of their ancestors change, and every
 * other element, the certificate and the signed attributes above all, is copied
 * byte for byte. Decoding and re-encoding the whole structure would not
 * guarantee that.
 */

import { CertificateError } from "../errors.js";

/** DER content bytes of each RSA-with-hash OID, paired with the bare hash OID. */
const RSA_WITH_HASH_TO_HASH: ReadonlyArray<readonly [string, string]> = [
  // 1.2.840.113549.1.1.5 -> 1.3.14.3.2.26
  ["2a864886f70d010105", "2b0e03021a"],
  // 1.2.840.113549.1.1.11 -> 2.16.840.1.101.3.4.2.1
  ["2a864886f70d01010b", "608648016503040201"],
  // 1.2.840.113549.1.1.12 -> 2.16.840.1.101.3.4.2.2
  ["2a864886f70d01010c", "608648016503040202"],
  // 1.2.840.113549.1.1.13 -> 2.16.840.1.101.3.4.2.3
  ["2a864886f70d01010d", "608648016503040203"],
];

const TAG_SEQUENCE = 0x30;
const TAG_SET = 0x31;
const TAG_OID = 0x06;
const TAG_EXPLICIT_0 = 0xa0;

const SIGNED_DATA_DIGEST_ALGORITHMS = 1;
const SIGNER_INFO_DIGEST_ALGORITHM = 2;

interface Element {
  tag: number;
  start: number;
  contentStart: number;
  end: number;
}

interface Rewritten {
  bytes: Uint8Array;
  changed: boolean;
}

/**
 * Replace an RSA-with-hash OID in the digest-algorithm fields of a CMS
 * `SignedData` with the bare hash OID.
 *
 * @param cmsDer - A definite-length DER `ContentInfo` wrapping a `SignedData`.
 * @returns The rewritten CMS, or the input unchanged when no field carries such an OID.
 * @throws CertificateError if the blob is not a definite-length DER `SignedData`.
 */
export function normalizeDigestAlgorithms(cmsDer: Uint8Array): Uint8Array {
  const contentInfo = readElement(cmsDer, 0, cmsDer.length);
  if (contentInfo.tag !== TAG_SEQUENCE || contentInfo.end !== cmsDer.length) {
    throw malformed("ContentInfo is not a single SEQUENCE");
  }
  const infoFields = children(cmsDer, contentInfo);
  const [contentType, explicit] = infoFields;
  if (infoFields.length !== 2 || contentType === undefined || explicit === undefined) {
    throw malformed("ContentInfo does not have two fields");
  }
  if (explicit.tag !== TAG_EXPLICIT_0) {
    throw malformed("ContentInfo content is not [0] EXPLICIT");
  }
  const explicitInner = children(cmsDer, explicit);
  const signedData = explicitInner[0];
  if (explicitInner.length !== 1 || signedData === undefined || signedData.tag !== TAG_SEQUENCE) {
    throw malformed("[0] EXPLICIT does not hold a SignedData SEQUENCE");
  }

  const fields = children(cmsDer, signedData).map((field) => slice(cmsDer, field));
  const digestSetField = fields[SIGNED_DATA_DIGEST_ALGORITHMS];
  const signerInfosField = fields.at(-1);
  if (
    fields.length <= SIGNED_DATA_DIGEST_ALGORITHMS + 1 ||
    digestSetField === undefined ||
    signerInfosField === undefined
  ) {
    throw malformed("SignedData is missing digestAlgorithms or signerInfos");
  }

  const digestSet = rewriteEach(digestSetField, rewriteAlgorithmIdentifier);
  const signerInfos = rewriteEach(signerInfosField, rewriteSignerInfo);
  if (!digestSet.changed && !signerInfos.changed) {
    return cmsDer;
  }
  fields[SIGNED_DATA_DIGEST_ALGORITHMS] = digestSet.bytes;
  fields[fields.length - 1] = signerInfos.bytes;

  const signedDataBytes = encode(TAG_SEQUENCE, concat(fields));
  const explicitBytes = encode(TAG_EXPLICIT_0, signedDataBytes);
  return encode(TAG_SEQUENCE, concat([slice(cmsDer, contentType), explicitBytes]));
}

/** Apply `rewrite` to every element of a SET, re-encoding it only on change. */
function rewriteEach(
  container: Uint8Array,
  rewrite: (element: Uint8Array) => Rewritten,
): Rewritten {
  const element = readElement(container, 0, container.length);
  if (element.tag !== TAG_SET || element.end !== container.length) {
    throw malformed("expected a SET");
  }
  let changed = false;
  const parts = children(container, element).map((child) => {
    const rewritten = rewrite(slice(container, child));
    changed ||= rewritten.changed;
    return rewritten.bytes;
  });
  if (!changed) {
    return { bytes: container, changed: false };
  }
  return { bytes: encode(TAG_SET, concat(parts)), changed: true };
}

/** Rewrite the `digestAlgorithm` of one `SignerInfo`, keeping every other field. */
function rewriteSignerInfo(signerInfo: Uint8Array): Rewritten {
  const element = readElement(signerInfo, 0, signerInfo.length);
  if (element.tag !== TAG_SEQUENCE) {
    throw malformed("SignerInfo is not a SEQUENCE");
  }
  const fields = children(signerInfo, element).map((field) => slice(signerInfo, field));
  const digestAlgorithm = fields[SIGNER_INFO_DIGEST_ALGORITHM];
  if (digestAlgorithm === undefined) {
    throw malformed("SignerInfo has no digestAlgorithm");
  }
  const rewritten = rewriteAlgorithmIdentifier(digestAlgorithm);
  if (!rewritten.changed) {
    return { bytes: signerInfo, changed: false };
  }
  fields[SIGNER_INFO_DIGEST_ALGORITHM] = rewritten.bytes;
  return { bytes: encode(TAG_SEQUENCE, concat(fields)), changed: true };
}

/** Swap an RSA-with-hash OID for its hash OID, keeping the parameters. */
function rewriteAlgorithmIdentifier(identifier: Uint8Array): Rewritten {
  const element = readElement(identifier, 0, identifier.length);
  if (element.tag !== TAG_SEQUENCE) {
    throw malformed("AlgorithmIdentifier is not a SEQUENCE");
  }
  const [oid, ...parameters] = children(identifier, element);
  if (oid === undefined) {
    throw malformed("AlgorithmIdentifier is empty");
  }
  if (oid.tag !== TAG_OID) {
    throw malformed("AlgorithmIdentifier does not start with an OID");
  }
  const oidHex = Buffer.from(identifier.subarray(oid.contentStart, oid.end)).toString("hex");
  const mapping = RSA_WITH_HASH_TO_HASH.find(([rsaWithHash]) => rsaWithHash === oidHex);
  if (mapping === undefined) {
    return { bytes: identifier, changed: false };
  }
  const hashOid = new Uint8Array(Buffer.from(mapping[1], "hex"));
  const content = concat([
    encode(TAG_OID, hashOid),
    ...parameters.map((parameter) => slice(identifier, parameter)),
  ]);
  return { bytes: encode(TAG_SEQUENCE, content), changed: true };
}

function children(der: Uint8Array, parent: Element): Element[] {
  const found: Element[] = [];
  let position = parent.contentStart;
  while (position < parent.end) {
    const child = readElement(der, position, parent.end);
    position = child.end;
    found.push(child);
  }
  return found;
}

/** Read the definite-length element at `start`, ending at or before `limit`. */
function readElement(der: Uint8Array, start: number, limit: number): Element {
  const tag = der[start];
  const firstLength = der[start + 1];
  if (tag === undefined || firstLength === undefined) {
    throw malformed("truncated element header");
  }
  if ((tag & 0x1f) === 0x1f) {
    throw malformed("multi-byte tags are not expected in CMS");
  }
  let length: number;
  let headerLen: number;
  if (firstLength < 0x80) {
    length = firstLength;
    headerLen = 2;
  } else {
    const count = firstLength & 0x7f;
    if (count === 0) {
      throw malformed("indefinite length is not DER");
    }
    if (count > 4) {
      throw malformed("length field too wide");
    }
    length = 0;
    for (let index = 0; index < count; index++) {
      const digit = der[start + 2 + index];
      if (digit === undefined) {
        throw malformed("truncated length");
      }
      length = length * 256 + digit;
    }
    headerLen = 2 + count;
  }
  const contentStart = start + headerLen;
  const end = contentStart + length;
  if (end > limit) {
    throw malformed("element overruns its parent");
  }
  return { tag, start, contentStart, end };
}

function slice(der: Uint8Array, element: Element): Uint8Array {
  return der.subarray(element.start, element.end);
}

/** Encode a tag and content with a minimal DER length. */
function encode(tag: number, content: Uint8Array): Uint8Array {
  const length = content.length;
  const lengthBytes: number[] = [];
  if (length < 0x80) {
    lengthBytes.push(length);
  } else {
    const digits: number[] = [];
    for (let remaining = length; remaining > 0; remaining = Math.floor(remaining / 256)) {
      digits.unshift(remaining % 256);
    }
    lengthBytes.push(0x80 | digits.length, ...digits);
  }
  return concat([Uint8Array.of(tag, ...lengthBytes), content]);
}

function concat(parts: readonly Uint8Array[]): Uint8Array {
  const total = parts.reduce((sum, part) => sum + part.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

function malformed(what: string): CertificateError {
  return new CertificateError(`Cannot normalize CMS digest algorithm: ${what}`);
}
