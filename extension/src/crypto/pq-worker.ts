/**
 * Dedicated Web Worker for NIST FIPS 205 SLH-DSA-SHA2-128s operations.
 * Keeps ~13s pure-JS signing completely off the extension UI thread and
 * zeroizes secret key buffers in a `finally` block immediately after use.
 */

import { slh_dsa_sha2_128s } from "@noble/post-quantum/slh-dsa.js";
import { bytesToHex, hexToBytes, SLH_DSA_SEED_BYTES } from "../../../sdk/src/index.js";

type WorkerRequest =
  | { id: string; op: "keygen"; seed48Hex?: string }
  | { id: string; op: "sign"; secretKeyHex: string; messageHex: string; hedging: "hedged" | "deterministic" }
  | { id: string; op: "verify"; publicKeyHex: string; messageHex: string; signatureHex: string };

self.onmessage = (event: MessageEvent<WorkerRequest>) => {
  const req = event.data;
  try {
    if (req.op === "keygen") {
      let seed: Uint8Array | undefined;
      if (req.seed48Hex) {
        seed = hexToBytes(req.seed48Hex, "seed48Hex");
        if (seed.length !== SLH_DSA_SEED_BYTES) {
          throw new Error(`Seed must be ${SLH_DSA_SEED_BYTES} bytes`);
        }
      }
      const { publicKey, secretKey } = seed
        ? slh_dsa_sha2_128s.keygen(seed)
        : slh_dsa_sha2_128s.keygen();
      try {
        self.postMessage({
          id: req.id,
          ok: true,
          result: {
            publicKeyHex: bytesToHex(publicKey),
            secretKeyHex: bytesToHex(secretKey),
          },
        });
      } finally {
        secretKey.fill(0);
        if (seed) seed.fill(0);
      }
      return;
    }

    if (req.op === "sign") {
      const sk = hexToBytes(req.secretKeyHex, "secretKeyHex");
      const msg = hexToBytes(req.messageHex, "messageHex");
      try {
        const t0 = performance.now();
        const sig = req.hedging === "deterministic"
          ? slh_dsa_sha2_128s.sign(msg, sk, { extraEntropy: false })
          : slh_dsa_sha2_128s.sign(msg, sk);
        const durationMs = Math.round(performance.now() - t0);
        self.postMessage({
          id: req.id,
          ok: true,
          result: {
            signatureHex: bytesToHex(sig),
            durationMs,
          },
        });
      } finally {
        sk.fill(0);
      }
      return;
    }

    if (req.op === "verify") {
      const pk = hexToBytes(req.publicKeyHex, "publicKeyHex");
      const msg = hexToBytes(req.messageHex, "messageHex");
      const sig = hexToBytes(req.signatureHex, "signatureHex");
      const t0 = performance.now();
      const valid = slh_dsa_sha2_128s.verify(sig, msg, pk);
      const durationMs = Number((performance.now() - t0).toFixed(2));
      self.postMessage({
        id: req.id,
        ok: true,
        result: { valid, durationMs },
      });
      return;
    }

    throw new Error("Unknown crypto worker op");
  } catch (err) {
    self.postMessage({
      id: req.id,
      ok: false,
      error: err instanceof Error ? err.message : "Crypto worker failure",
    });
  }
};
