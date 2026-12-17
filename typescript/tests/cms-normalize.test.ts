// SPDX-License-Identifier: Apache-2.0
/**
 * Tests for rewriting the CoSign digest-algorithm quirk.
 */

import { readFileSync } from "node:fs";

import * as asn1js from "asn1js";
import * as pkijs from "pkijs";
import { describe, expect, it } from "vitest";

import { normalizeDigestAlgorithms } from "../src/core/cms-normalize.js";
import { verifySignerSignature } from "../src/core/pdf/cms-signature.js";
import { CertificateError } from "../src/errors.js";

// Built by build_cosign_quirk_cms in the fixture generator: the appliance's
// shape, with sha1WithRSAEncryption in both digest-algorithm fields.
const COSIGN_QUIRK_CMS = new Uint8Array(
  readFileSync(
    new URL(
      "../../rust/crates/revenant-sign-core/src/pki/testdata/cms_cosign_digest_quirk.der",
      import.meta.url,
    ),
  ),
);
const COSIGN_QUIRK_CONTENT = new TextEncoder().encode("revenant cosign digest quirk fixture");

const SHA1_RSA = "1.2.840.113549.1.1.5";
const SHA1 = "1.3.14.3.2.26";

function signedData(cmsDer: Uint8Array): pkijs.SignedData {
  const asn1 = asn1js.fromBER(cmsDer.slice().buffer);
  const contentInfo = new pkijs.ContentInfo({ schema: asn1.result });
  return new pkijs.SignedData({ schema: contentInfo.content });
}

function digestOids(cmsDer: Uint8Array): [string[], string | undefined] {
  const parsed = signedData(cmsDer);
  return [
    parsed.digestAlgorithms.map((algorithm) => algorithm.algorithmId),
    parsed.signerInfos[0]?.digestAlgorithm.algorithmId,
  ];
}

function hex(bytes: ArrayBuffer | Uint8Array): string {
  return Buffer.from(bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes)).toString("hex");
}

describe("normalizeDigestAlgorithms", () => {
  it("rewrites both digest-algorithm fields", () => {
    expect(digestOids(COSIGN_QUIRK_CMS)).toEqual([[SHA1_RSA], SHA1_RSA]);
    const normalized = normalizeDigestAlgorithms(COSIGN_QUIRK_CMS);
    expect(digestOids(normalized)).toEqual([[SHA1], SHA1]);
    // Two 9-byte OIDs became 5-byte ones.
    expect(COSIGN_QUIRK_CMS.length - normalized.length).toBe(8);
  });

  it("keeps the certificate and signer fields byte for byte", () => {
    const before = signedData(COSIGN_QUIRK_CMS);
    const after = signedData(normalizeDigestAlgorithms(COSIGN_QUIRK_CMS));
    const certBefore = before.certificates?.[0];
    const certAfter = after.certificates?.[0];
    if (!(certBefore instanceof pkijs.Certificate) || !(certAfter instanceof pkijs.Certificate)) {
      throw new Error("fixture must embed a certificate");
    }
    expect(hex(certAfter.toSchema().toBER())).toBe(hex(certBefore.toSchema().toBER()));
    const signerBefore = before.signerInfos[0];
    const signerAfter = after.signerInfos[0];
    if (signerBefore?.signedAttrs === undefined || signerAfter?.signedAttrs === undefined) {
      throw new Error("fixture must carry signed attributes");
    }
    expect(hex(signerAfter.signedAttrs.encodedValue)).toBe(
      hex(signerBefore.signedAttrs.encodedValue),
    );
    expect(hex(signerAfter.signature.valueBlock.valueHexView)).toBe(
      hex(signerBefore.signature.valueBlock.valueHexView),
    );
  });

  it("keeps the signature valid", async () => {
    const normalized = normalizeDigestAlgorithms(COSIGN_QUIRK_CMS);
    const result = await verifySignerSignature(normalized, COSIGN_QUIRK_CONTENT);
    expect(result.valid).toBe(true);
  });

  it("leaves a plain digest OID alone", () => {
    const normalized = normalizeDigestAlgorithms(COSIGN_QUIRK_CMS);
    expect(normalizeDigestAlgorithms(normalized)).toBe(normalized);
  });

  it("refuses an indefinite length", () => {
    expect(() => normalizeDigestAlgorithms(Uint8Array.of(0x30, 0x80, 0x00, 0x00))).toThrow(
      CertificateError,
    );
  });

  it("refuses trailing bytes", () => {
    const padded = new Uint8Array(COSIGN_QUIRK_CMS.length + 1);
    padded.set(COSIGN_QUIRK_CMS);
    expect(() => normalizeDigestAlgorithms(padded)).toThrow(/single SEQUENCE/);
  });
});
