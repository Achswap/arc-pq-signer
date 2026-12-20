/**
 * Dedicated Web Worker for NIST FIPS 205 (`SLH-DSA-SHA2-128s`) and
 * experimental off-chain FIPS 204 (`ML-DSA-65`, `ML-DSA-87`) operations.
 * Keeps pure-JS PQ signing completely off the extension UI thread and
 * zeroizes secret key buffers in a `finally` block immediately after use.
 */

import { ml_dsa65, ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import { slh_dsa_sha2_128s } from "@noble/post-quantum/slh-dsa.js";
import {
  bytesToHex,
  getPQAlgorithmSpec,
  hexToBytes,
  isPQAlgorithmId,
  type PQAlgorithmId,
} from "../../../sdk/src/index.js";

type WorkerRequest =
  | { id: string; op: "keygen"; algorithm?: PQAlgorithmId; seedHex?: string; seed48Hex?: string }
  | {
      id: string;
      op: "sign";
      algorithm?: PQAlgorithmId;
      secretKeyHex: string;
      messageHex: string;
      hedging: "hedged" | "deterministic";
    }
  | {
      id: string;
      op: "verify";
      algorithm?: PQAlgorithmId;
      publicKeyHex: string;
      messageHex: string;
      signatureHex: string;
    };

function resolveSigner(rawAlg?: PQAlgorithmId) {
  const algorithm: PQAlgorithmId = rawAlg ?? "SLH-DSA-SHA2-128s";
  if (!isPQAlgorithmId(algorithm)) {
    throw new Error(`Unsupported PQ algorithm: ${String(rawAlg)}`);
  }
  const spec = getPQAlgorithmSpec(algorithm);
  const signer =
    algorithm === "SLH-DSA-SHA2-128s"
      ? slh_dsa_sha2_128s
      : algorithm === "ML-DSA-65"
        ? ml_dsa65
        : ml_dsa87;
  return { algorithm, spec, signer };
}

self.onmessage = (event: MessageEvent<WorkerRequest>) => {
  const req = event.data;
  try {
    const { algorithm, spec, signer } = resolveSigner(req.algorithm);

    if (req.op === "keygen") {
      const rawSeedHex = req.seedHex ?? req.seed48Hex;
      let seed: Uint8Array | undefined;
      if (rawSeedHex) {
        seed = hexToBytes(rawSeedHex, "seedHex");
        if (seed.length !== spec.seedBytes) {
          throw new Error(`Seed for ${algorithm} must be ${spec.seedBytes} bytes`);
        }
      }
      const { publicKey, secretKey } = seed ? signer.keygen(seed) : signer.keygen();
      try {
        self.postMessage({
          id: req.id,
          ok: true,
          result: {
            algorithm,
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
        if (sk.length !== spec.secretKeyBytes) {
          throw new Error(`Invalid ${algorithm} secret key length`);
        }
        const t0 = performance.now();
        const sig =
          req.hedging === "deterministic"
            ? signer.sign(msg, sk, { extraEntropy: false })
            : signer.sign(msg, sk);
        const durationMs = Math.round(performance.now() - t0);
        self.postMessage({
          id: req.id,
          ok: true,
          result: {
            algorithm,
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
      const valid =
        pk.length === spec.publicKeyBytes &&
        sig.length === spec.signatureBytes &&
        signer.verify(sig, msg, pk);
      const durationMs = Number((performance.now() - t0).toFixed(2));
      self.postMessage({
        id: req.id,
        ok: true,
        result: { algorithm, valid, durationMs },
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
