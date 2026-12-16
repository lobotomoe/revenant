// SPDX-License-Identifier: Apache-2.0
/**
 * Writes a PDF signed by the test signer for the CI `pades-interop` job, which
 * checks it with pyHanko: an independent verifier, so a layout mistake our own
 * verifier shares (the pre-4.3.2 ByteRange) cannot pass. Skipped unless
 * REVENANT_INTEROP_OUT names the output directory.
 */

import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

import { describe, it } from "vitest";

import { signPdfEmbeddedWithTransport } from "../src/core/signing.js";
import { createSigningTransport } from "./cms-signer.js";

const outputDir = process.env.REVENANT_INTEROP_OUT;

describe.runIf(outputDir !== undefined)("PAdES interop artifact", () => {
  it("signs the shared blank letter", async () => {
    if (outputDir === undefined) throw new Error("REVENANT_INTEROP_OUT is not set");
    const pdf = new Uint8Array(
      readFileSync(
        new URL(
          "../../rust/crates/revenant-sign-core/src/pdf/testdata/blank_letter.pdf",
          import.meta.url,
        ),
      ),
    );
    const signed = await signPdfEmbeddedWithTransport(
      pdf,
      createSigningTransport(),
      "user",
      "pass",
      undefined,
      { name: "Interop Signer", reason: "Interop" },
    );
    writeFileSync(join(outputDir, "typescript.pdf"), signed);
  });
});
