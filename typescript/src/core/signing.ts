// SPDX-License-Identifier: Apache-2.0
/**
 * Core (low-level) signing functions -- detached CMS and embedded PDF
 * signatures with an explicit `SigningTransport`.
 *
 * All exports here are suffixed `WithTransport` to mark them as the
 * low-level API and to free the unsuffixed names for transport-free
 * high-level wrappers in `api.ts`. Use these directly only when you
 * need to inject a custom transport (mocks in tests, alternative
 * appliance servers, etc.); production callers should prefer the
 * `sign` / `signDetached` / `signHash` / `signData` exports from
 * `revenant-sign` top-level, which handle profile resolution, TLS
 * registration, and transport setup automatically.
 */

import { DEFAULT_TIMEOUT_SOAP, PDF_MAGIC, SHA1_DIGEST_SIZE } from "../constants.js";
import { PDFError, RevenantError } from "../errors.js";
import type { SigningTransport } from "../network/protocol.js";
import { computeOptimalHeight, computeOptimalWidth, getFont } from "./appearance/index.js";
import { normalizeDigestAlgorithms } from "./cms-normalize.js";
import {
  byterangeData,
  computeByterangeHash,
  insertCms,
  type PrepareOptions,
  preparePdfWithSigField,
  SIG_HEIGHT,
  SIG_WIDTH,
  verifyEmbeddedSignature,
} from "./pdf/index.js";
import { checkResponseOverContent, checkResponseOverDigest } from "./signing-response.js";

// -- Helpers ------------------------------------------------------------------

function validatePdf(pdfBytes: Uint8Array): void {
  if (pdfBytes.length < PDF_MAGIC.length) {
    throw new PDFError("Input does not appear to be a PDF file.");
  }
  for (let i = 0; i < PDF_MAGIC.length; i++) {
    if (pdfBytes[i] !== PDF_MAGIC[i]) {
      throw new PDFError("Input does not appear to be a PDF file.");
    }
  }
}

// -- Detached signing ---------------------------------------------------------

/**
 * Sign a PDF document with an explicit transport — returns a detached
 * CMS/PKCS#7 signature. Low-level; production callers should prefer
 * the `signDetached` export from `revenant-sign` top-level.
 *
 * The response is verified against the submitted bytes before it is returned:
 * a signature nobody could check is not a result worth handing back.
 *
 * @throws SigningResponseError if the response is not a signature over pdfBytes.
 */
export async function signPdfDetachedWithTransport(
  pdfBytes: Uint8Array,
  transport: SigningTransport,
  username: string,
  password: string,
  timeout: number = DEFAULT_TIMEOUT_SOAP,
): Promise<Uint8Array> {
  validatePdf(pdfBytes);
  const cmsDer = await transport.signPdfDetached(pdfBytes, username, password, timeout);
  await checkResponseOverContent(cmsDer, pdfBytes, "signPdfDetached");
  return normalizeDigestAlgorithms(cmsDer);
}

// -- Hash signing -------------------------------------------------------------

/**
 * Sign a pre-computed 20-byte SHA-1 hash with an explicit transport.
 * Low-level; production callers should prefer the `signHash` export
 * from `revenant-sign` top-level.
 *
 * Signs the hash bytes themselves. What a service does with a submitted digest
 * is service-defined and observed to vary: some sign it as a pre-computed
 * digest, others hash it again and sign it as ordinary content. Only the first
 * kind yields a signature that can be attached to the document the hash came
 * from, so the response is checked to be a genuine signature and a warning is
 * logged when it does not bind the submitted digest. To sign a document, pass
 * the document to `signData`.
 *
 * @throws SigningResponseError if the response is not a verifiable signature.
 */
export async function signHashWithTransport(
  hashBytes: Uint8Array,
  transport: SigningTransport,
  username: string,
  password: string,
  timeout: number = DEFAULT_TIMEOUT_SOAP,
): Promise<Uint8Array> {
  if (hashBytes.length !== SHA1_DIGEST_SIZE) {
    throw new RevenantError(
      `Expected ${SHA1_DIGEST_SIZE}-byte SHA-1 hash, got ${hashBytes.length} bytes.`,
    );
  }
  const cmsDer = await transport.signHash(hashBytes, username, password, timeout);
  await checkResponseOverDigest(cmsDer, hashBytes, "signHash");
  return normalizeDigestAlgorithms(cmsDer);
}

// -- Data signing -------------------------------------------------------------

/**
 * Sign arbitrary data with an explicit transport. The server computes
 * SHA-1 internally. Low-level; production callers should prefer the
 * `signData` export from `revenant-sign` top-level.
 *
 * The response is verified against dataBytes before it is returned, and the
 * appliance's digest-algorithm quirk is rewritten to the plain hash OID
 * (see `normalizeDigestAlgorithms`).
 *
 * @throws SigningResponseError if the response is not a signature over dataBytes.
 */
export async function signDataWithTransport(
  dataBytes: Uint8Array,
  transport: SigningTransport,
  username: string,
  password: string,
  timeout: number = DEFAULT_TIMEOUT_SOAP,
): Promise<Uint8Array> {
  if (dataBytes.length === 0) {
    throw new RevenantError("Cannot sign empty data.");
  }
  const cmsDer = await transport.signData(dataBytes, username, password, timeout);
  await checkResponseOverContent(cmsDer, dataBytes, "signData");
  return normalizeDigestAlgorithms(cmsDer);
}

// -- Embedded PDF signing -----------------------------------------------------

/**
 * Sign a PDF with an embedded signature, using an explicit transport.
 * Low-level; production callers should prefer the `sign` export from
 * `revenant-sign` top-level.
 *
 * Uses the data-then-sign workflow:
 * 1. Prepare PDF with empty signature field
 * 2. Extract ByteRange data (everything except hex placeholder)
 * 3. Send ByteRange data to transport for signing
 * 4. Insert CMS into the PDF
 * 5. Verify the signature
 */
export async function signPdfEmbeddedWithTransport(
  pdfBytes: Uint8Array,
  transport: SigningTransport,
  username: string,
  password: string,
  timeout: number = DEFAULT_TIMEOUT_SOAP,
  options: PrepareOptions = {},
): Promise<Uint8Array> {
  validatePdf(pdfBytes);

  let w = options.width ?? SIG_WIDTH;
  let h = options.height ?? SIG_HEIGHT;
  const visible = options.visible ?? true;

  if (w <= 0 || h <= 0) {
    throw new PDFError(`Signature dimensions must be positive, got w=${w}, h=${h}`);
  }
  if (options.x != null && options.x < 0) {
    throw new PDFError(`Signature x-coordinate must be non-negative, got ${options.x}`);
  }
  if (options.y != null && options.y < 0) {
    throw new PDFError(`Signature y-coordinate must be non-negative, got ${options.y}`);
  }

  // Auto-size dimensions if fields are available (visible mode only)
  if (visible && options.fields) {
    const fontObj = await getFont(options.font);
    const hasImg = options.imagePath != null;
    if (w === SIG_WIDTH) {
      w = computeOptimalWidth(options.fields, h, hasImg, fontObj);
    }
    if (h === SIG_HEIGHT) {
      h = computeOptimalHeight(options.fields, w, hasImg, fontObj);
    }
  }

  // Step 1: Prepare PDF with signature field
  const prepareOpts: PrepareOptions = {
    ...options,
    width: w,
    height: h,
  };
  const {
    pdf: preparedPdf,
    hexStart,
    hexLen,
  } = await preparePdfWithSigField(pdfBytes, prepareOpts);

  // Step 2: Extract ByteRange data (everything except the "<hex>" value)
  const brData = byterangeData(preparedPdf, hexStart, hexLen);

  // Step 3: Send ByteRange data to transport for signing
  const cmsDer = await signDataWithTransport(brData, transport, username, password, timeout);

  // Step 4: Insert CMS into PDF
  const signedPdf = insertCms(preparedPdf, hexStart, hexLen, cmsDer);
  if (signedPdf.length !== preparedPdf.length) {
    throw new PDFError(`insertCms changed PDF size: ${preparedPdf.length} -> ${signedPdf.length}`);
  }

  // Step 5: Verify the result
  const brHash = computeByterangeHash(preparedPdf, hexStart, hexLen);
  const result = await verifyEmbeddedSignature(signedPdf, brHash);
  if (!result.valid) {
    const detailStr = result.details.join("\n  ");
    throw new PDFError(
      `Post-sign verification FAILED:\n  ${detailStr}\n` +
        "The signed PDF may be corrupt -- not saved.",
    );
  }

  return signedPdf;
}
