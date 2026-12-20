#!/usr/bin/env node
/**
 * Arc PQ Signer — Offline Air-Gapped CLI Signer (v0.2.0)
 *
 * Strictly zero network calls (never imports http/https/net/tls or calls fetch).
 * Supports NIST FIPS 205 (SLH-DSA-SHA2-128s, live on Arc Mainnet 0x1800...0004)
 * and NIST FIPS 204 (ML-DSA-65, ML-DSA-87, off-chain experimental agility).
 *
 * Engine priority:
 *   - `auto` (default): prefers native Node.js OpenSSL 3.5+ (`node:crypto`) for
 *     ~570ms SLH-DSA signing and <1ms ML-DSA signing, falling back transparently
 *     to pure-JS `@noble/post-quantum@0.8.0` on older OpenSSL or when
 *     `--deterministic` is requested.
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import process from "node:process";
import { performance } from "node:perf_hooks";
import { fileURLToPath } from "node:url";

import { slh_dsa_sha2_128s } from "@noble/post-quantum/slh-dsa.js";
import { ml_dsa65, ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import {
  ACHSWAP_PQ_KEY_REGISTRY_ARC_MAINNET,
  ACHSWAP_PQ_PURPOSE_ATTEST,
  ACHSWAP_PQ_PURPOSE_REGISTER_POP,
  ARC_MAINNET_CHAIN_ID,
  buildAchSwapAttestTx,
  buildAchSwapRegisterKeyTx,
  buildCirclePQRegistryRegisterTx,
  bytesToHex,
  computeAchSwapAttestPayloadHash,
  computeAchSwapRegisterPayloadHash,
  computeArcPQDigestV1,
  computeEip712Digest,
  encodeCirclePQRegistryRevokeCalldata,
  encodeVerifySlhDsaCalldata,
  getPQAlgorithmSpec,
  hexToBytes,
  isPQAlgorithmId,
  keccak256Utf8,
} from "../sdk/dist/index.js";

const CLI_VERSION = "0.2.0";
const KEYSTORE_FORMAT = "arc-pq-cli-keystore-v1";
const PBKDF2_ITERATIONS = 600_000;
const SALT_BYTES = 32;
const IV_BYTES = 12;
const KEY_BYTES = 32;
const MIN_PASSPHRASE_LENGTH = 10;

// Standard RFC/NIST ASN.1 DER prefixes for OpenSSL 3.5+ raw key wrapping
const OPENSSL_DER = Object.freeze({
  "SLH-DSA-SHA2-128s": Object.freeze({
    algName: "slh-dsa-sha2-128s",
    spkiPrefix: Buffer.from("3030300b0609608648016503040314032100", "hex"),
    pkcs8Prefix: Buffer.from("3052020100300b06096086480165030403140440", "hex"),
    pkcs8UsesSeed: false,
  }),
  "ML-DSA-65": Object.freeze({
    algName: "ml-dsa-65",
    spkiPrefix: Buffer.from("308207b2300b0609608648016503040312038207a100", "hex"),
    pkcs8Prefix: Buffer.from("3034020100300b060960864801650304031204228020", "hex"),
    pkcs8UsesSeed: true,
  }),
  "ML-DSA-87": Object.freeze({
    algName: "ml-dsa-87",
    spkiPrefix: Buffer.from("30820a32300b060960864801650304031303820a2100", "hex"),
    pkcs8Prefix: Buffer.from("3034020100300b060960864801650304031304228020", "hex"),
    pkcs8UsesSeed: true,
  }),
});

const NOBLE_IMPL = Object.freeze({
  "SLH-DSA-SHA2-128s": slh_dsa_sha2_128s,
  "ML-DSA-65": ml_dsa65,
  "ML-DSA-87": ml_dsa87,
});

function zeroize(buf) {
  if (buf && typeof buf.fill === "function") {
    buf.fill(0);
  }
}

const openSslSupportCache = new Map();

function hasOpenSslPqSupport(algorithm) {
  if (openSslSupportCache.has(algorithm)) {
    return openSslSupportCache.get(algorithm);
  }
  const meta = OPENSSL_DER[algorithm];
  if (!meta) return false;
  try {
    // Lightweight probe via publicKey import check
    const dummyPk = Buffer.alloc(getPQAlgorithmSpec(algorithm).publicKeyBytes);
    crypto.createPublicKey({
      key: Buffer.concat([meta.spkiPrefix, dummyPk]),
      format: "der",
      type: "spki",
    });
    openSslSupportCache.set(algorithm, true);
    return true;
  } catch {
    openSslSupportCache.set(algorithm, false);
    return false;
  }
}

function resolveEngine(requested, algorithm, deterministic) {
  const engine = requested || "auto";
  if (engine !== "auto" && engine !== "openssl" && engine !== "noble") {
    throw new Error(`Invalid --engine value "${engine}" (expected auto | openssl | noble)`);
  }
  if (deterministic) {
    if (engine === "openssl") {
      throw new Error("--deterministic requires --engine noble (or auto) because OpenSSL 3.5 signs hedged by default");
    }
    return "noble-pure-js";
  }
  if (engine === "noble") return "noble-pure-js";
  const supported = hasOpenSslPqSupport(algorithm);
  if (engine === "openssl" && !supported) {
    throw new Error(
      `OpenSSL native ${algorithm} is unavailable in this Node runtime (${process.version}, OpenSSL ${process.versions.openssl}). Use --engine noble or Node 24+/OpenSSL 3.5+.`,
    );
  }
  return supported ? "openssl-native" : "noble-pure-js";
}

function generateKeyPair(algorithm, engine) {
  const spec = getPQAlgorithmSpec(algorithm);
  const impl = NOBLE_IMPL[algorithm];
  const t0 = performance.now();

  if (algorithm === "SLH-DSA-SHA2-128s") {
    if (engine === "openssl-native") {
      const meta = OPENSSL_DER[algorithm];
      const kp = crypto.generateKeyPairSync(meta.algName);
      const spki = kp.publicKey.export({ type: "spki", format: "der" });
      const pkcs8 = kp.privateKey.export({ type: "pkcs8", format: "der" });
      try {
        const publicKey = new Uint8Array(spki.subarray(spki.length - spec.publicKeyBytes));
        const secretKey = new Uint8Array(pkcs8.subarray(pkcs8.length - spec.secretKeyBytes));
        return {
          publicKey,
          secretKey,
          seed: null,
          durationMs: Math.round(performance.now() - t0),
        };
      } finally {
        zeroize(pkcs8);
      }
    }
    const kp = impl.keygen();
    return {
      publicKey: kp.publicKey,
      secretKey: kp.secretKey,
      seed: null,
      durationMs: Math.round(performance.now() - t0),
    };
  }

  // ML-DSA-65 / ML-DSA-87: generate 32-byte CSPRNG seed so BOTH OpenSSL and Noble work interchangeably.
  const seed = new Uint8Array(crypto.randomBytes(spec.seedBytes));
  const kp = impl.keygen(seed);
  return {
    publicKey: kp.publicKey,
    secretKey: kp.secretKey,
    seed,
    durationMs: Math.round(performance.now() - t0),
  };
}

function signMessage(algorithm, secretKeyBytes, seedBytes, messageBytes, engine, deterministic) {
  const meta = OPENSSL_DER[algorithm];
  const impl = NOBLE_IMPL[algorithm];
  const t0 = performance.now();

  if (engine === "openssl-native") {
    const rawMaterial = meta.pkcs8UsesSeed ? seedBytes : secretKeyBytes;
    if (!rawMaterial) {
      // Fallback transparently if an ML-DSA keystore had no seed stored
      const sigFallback = impl.sign(messageBytes, secretKeyBytes);
      return {
        signature: new Uint8Array(sigFallback),
        engineUsed: "noble-pure-js",
        durationMs: Math.round(performance.now() - t0),
      };
    }
    const pkcs8Der = Buffer.concat([meta.pkcs8Prefix, Buffer.from(rawMaterial)]);
    try {
      const privKey = crypto.createPrivateKey({
        key: pkcs8Der,
        format: "der",
        type: "pkcs8",
      });
      const sig = crypto.sign(null, Buffer.from(messageBytes), privKey);
      return {
        signature: new Uint8Array(sig),
        engineUsed: "openssl-native",
        durationMs: Math.round(performance.now() - t0),
      };
    } finally {
      zeroize(pkcs8Der);
    }
  }

  const opts = deterministic
    ? undefined
    : { extraEntropy: new Uint8Array(crypto.randomBytes(32)) };
  const sig = impl.sign(messageBytes, secretKeyBytes, opts);
  return {
    signature: new Uint8Array(sig),
    engineUsed: "noble-pure-js",
    durationMs: Math.round(performance.now() - t0),
  };
}

function verifySignature(algorithm, publicKeyBytes, messageBytes, signatureBytes, engine) {
  const meta = OPENSSL_DER[algorithm];
  const impl = NOBLE_IMPL[algorithm];
  const t0 = performance.now();

  if (engine === "openssl-native") {
    const spkiDer = Buffer.concat([meta.spkiPrefix, Buffer.from(publicKeyBytes)]);
    const pubKey = crypto.createPublicKey({
      key: spkiDer,
      format: "der",
      type: "spki",
    });
    const valid = crypto.verify(
      null,
      Buffer.from(messageBytes),
      pubKey,
      Buffer.from(signatureBytes),
    );
    return {
      valid,
      engineUsed: "openssl-native",
      durationMs: Math.round((performance.now() - t0) * 100) / 100,
    };
  }

  const valid = impl.verify(signatureBytes, messageBytes, publicKeyBytes);
  return {
    valid,
    engineUsed: "noble-pure-js",
    durationMs: Math.round((performance.now() - t0) * 100) / 100,
  };
}

function buildKeystoreAad(algorithm, publicKeyHex) {
  return Buffer.from(`${KEYSTORE_FORMAT}|${algorithm}|${publicKeyHex.toLowerCase()}`, "utf8");
}

function encryptKeystore({ algorithm, label, publicKeyHex, secretKeyHex, seedHex, passphrase }) {
  if (typeof passphrase !== "string" || passphrase.length < MIN_PASSPHRASE_LENGTH) {
    throw new Error(`Passphrase must be at least ${MIN_PASSPHRASE_LENGTH} characters`);
  }
  const salt = crypto.randomBytes(SALT_BYTES);
  const iv = crypto.randomBytes(IV_BYTES);
  const derivedKey = crypto.pbkdf2Sync(passphrase, salt, PBKDF2_ITERATIONS, KEY_BYTES, "sha256");
  const plaintext = Buffer.from(
    JSON.stringify({
      secretKeyHex,
      ...(seedHex ? { seedHex } : {}),
    }),
    "utf8",
  );
  try {
    const cipher = crypto.createCipheriv("aes-256-gcm", derivedKey, iv);
    cipher.setAAD(buildKeystoreAad(algorithm, publicKeyHex));
    const ct = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    const tag = cipher.getAuthTag();
    return {
      format: KEYSTORE_FORMAT,
      version: 1,
      algorithm,
      label: label || `${algorithm} Air-Gapped Key`,
      createdAt: new Date().toISOString(),
      publicKey: publicKeyHex.toLowerCase(),
      kdf: {
        name: "PBKDF2-HMAC-SHA256",
        iterations: PBKDF2_ITERATIONS,
        saltB64: salt.toString("base64"),
      },
      cipher: {
        name: "AES-256-GCM",
        ivB64: iv.toString("base64"),
        tagB64: tag.toString("base64"),
        ciphertextB64: ct.toString("base64"),
      },
    };
  } finally {
    zeroize(derivedKey);
    zeroize(plaintext);
  }
}

function decryptKeystore(keystore, passphrase) {
  if (!keystore || keystore.format !== KEYSTORE_FORMAT || keystore.version !== 1) {
    throw new Error(`Unsupported keystore format (expected ${KEYSTORE_FORMAT} v1)`);
  }
  if (!isPQAlgorithmId(keystore.algorithm)) {
    throw new Error(`Unsupported algorithm in keystore: ${String(keystore.algorithm)}`);
  }
  if (typeof keystore.publicKey !== "string" || !keystore.publicKey.startsWith("0x")) {
    throw new Error("Keystore missing valid publicKey");
  }
  const iterations = Number(keystore.kdf?.iterations);
  if (!Number.isInteger(iterations) || iterations < 100_000) {
    throw new Error("Keystore KDF iteration count is invalid or too low");
  }
  const salt = Buffer.from(String(keystore.kdf?.saltB64 || ""), "base64");
  const iv = Buffer.from(String(keystore.cipher?.ivB64 || ""), "base64");
  const tag = Buffer.from(String(keystore.cipher?.tagB64 || ""), "base64");
  const ct = Buffer.from(String(keystore.cipher?.ciphertextB64 || ""), "base64");
  if (salt.length !== SALT_BYTES || iv.length !== IV_BYTES || tag.length !== 16 || ct.length === 0) {
    throw new Error("Keystore cryptographic envelope is malformed");
  }

  const derivedKey = crypto.pbkdf2Sync(passphrase, salt, iterations, KEY_BYTES, "sha256");
  let pt = null;
  try {
    const decipher = crypto.createDecipheriv("aes-256-gcm", derivedKey, iv);
    decipher.setAAD(buildKeystoreAad(keystore.algorithm, keystore.publicKey));
    decipher.setAuthTag(tag);
    pt = Buffer.concat([decipher.update(ct), decipher.final()]);
    const parsed = JSON.parse(pt.toString("utf8"));
    const spec = getPQAlgorithmSpec(keystore.algorithm);
    const secretKey = hexToBytes(String(parsed.secretKeyHex || ""), "secretKeyHex");
    if (secretKey.length !== spec.secretKeyBytes) {
      zeroize(secretKey);
      throw new Error(`Decrypted secret key length mismatch for ${keystore.algorithm}`);
    }
    let seed = null;
    if (typeof parsed.seedHex === "string" && parsed.seedHex.length > 0) {
      seed = hexToBytes(parsed.seedHex, "seedHex");
      if (seed.length !== spec.seedBytes) {
        zeroize(secretKey);
        zeroize(seed);
        throw new Error(`Decrypted seed length mismatch for ${keystore.algorithm}`);
      }
    }
    return {
      algorithm: keystore.algorithm,
      publicKeyHex: keystore.publicKey.toLowerCase(),
      publicKey: hexToBytes(keystore.publicKey, "publicKey"),
      secretKey,
      seed,
    };
  } catch (err) {
    if (err instanceof Error && err.message.includes("Unsupported state")) {
      throw new Error("Failed to decrypt keystore: wrong passphrase or tampered file");
    }
    throw err;
  } finally {
    zeroize(derivedKey);
    zeroize(pt);
  }
}

function parseArgs(argv) {
  const command = argv[0] || "help";
  const flags = {};
  for (let i = 1; i < argv.length; i++) {
    const tok = argv[i];
    if (tok === "--passphrase") {
      throw new Error(
        "Refused: passing --passphrase directly leaks secrets into shell history and process lists. Use --passphrase-env <VAR>, --passphrase-file <PATH>, or interactive prompt.",
      );
    }
    if (tok.startsWith("--")) {
      const eq = tok.indexOf("=");
      if (eq !== -1) {
        const key = tok.slice(2, eq);
        if (key === "passphrase") {
          throw new Error(
            "Refused: passing --passphrase=... leaks secrets into shell history. Use --passphrase-env, --passphrase-file, or interactive prompt.",
          );
        }
        flags[key] = tok.slice(eq + 1);
      } else {
        const key = tok.slice(2);
        const next = argv[i + 1];
        if (next === undefined || next.startsWith("--")) {
          flags[key] = true;
        } else {
          flags[key] = next;
          i++;
        }
      }
    }
  }
  return { command, flags };
}

async function promptHidden(label) {
  if (!process.stdin.isTTY) {
    throw new Error("No TTY for interactive passphrase prompt. Provide --passphrase-env <VAR> or --passphrase-file <PATH>.");
  }
  return new Promise((resolve, reject) => {
    process.stderr.write(label);
    const stdin = process.stdin;
    const wasRaw = Boolean(stdin.isRaw);
    stdin.setRawMode(true);
    stdin.resume();
    stdin.setEncoding("utf8");
    let value = "";
    const cleanup = () => {
      stdin.setRawMode(wasRaw);
      stdin.pause();
      stdin.removeListener("data", onData);
    };
    const onData = (ch) => {
      if (ch === "\u0003") {
        cleanup();
        process.stderr.write("\n");
        reject(new Error("Canceled by user"));
        return;
      }
      if (ch === "\r" || ch === "\n") {
        cleanup();
        process.stderr.write("\n");
        resolve(value);
        return;
      }
      if (ch === "\u007f" || ch === "\b") {
        value = value.slice(0, -1);
        return;
      }
      value += ch;
    };
    stdin.on("data", onData);
  });
}

async function resolvePassphrase(flags, confirm = false) {
  if (typeof flags["passphrase-env"] === "string") {
    const varName = flags["passphrase-env"];
    const val = process.env[varName];
    if (typeof val !== "string" || val.length === 0) {
      throw new Error(`Environment variable "${varName}" is empty or unset`);
    }
    return val;
  }
  if (typeof flags["passphrase-file"] === "string") {
    const raw = fs.readFileSync(flags["passphrase-file"], "utf8");
    const line = raw.split(/\r?\n/)[0] ?? "";
    if (!line) throw new Error("Passphrase file is empty");
    return line;
  }
  const first = await promptHidden("Vault passphrase: ");
  if (confirm) {
    const second = await promptHidden("Confirm passphrase: ");
    if (first !== second) {
      throw new Error("Passphrases do not match");
    }
  }
  return first;
}

function writeOutput(flags, data) {
  const serialized = JSON.stringify(data, null, 2) + "\n";
  if (typeof flags.out === "string" && flags.out.length > 0) {
    fs.mkdirSync(path.dirname(path.resolve(flags.out)), { recursive: true });
    fs.writeFileSync(flags.out, serialized, "utf8");
    process.stderr.write(`Wrote output to ${flags.out}\n`);
  } else {
    process.stdout.write(serialized);
  }
}

function printHelp() {
  process.stdout.write(`Arc PQ Signer — Offline Air-Gapped CLI (v${CLI_VERSION})
Zero network calls. Supports FIPS 205 (SLH-DSA-SHA2-128s) & FIPS 204 (ML-DSA-65 / ML-DSA-87).

Usage:
  arc-pq-cli keygen --out <keystore.json> [--algorithm SLH-DSA-SHA2-128s|ML-DSA-65|ML-DSA-87]
                    [--label "..."] [--engine auto|openssl|noble] [--overwrite]
                    [--passphrase-env VAR | --passphrase-file FILE]

  arc-pq-cli inspect --keystore <keystore.json>

  arc-pq-cli sign-structured --keystore <keystore.json> --in <structured.json>
                             [--out <signed.json>] [--engine auto|openssl|noble] [--deterministic]
                             [--passphrase-env VAR | --passphrase-file FILE]

  arc-pq-cli sign-eip712 --keystore <keystore.json> --in <typed-data.json>
                         [--out <signed.json>] [--engine auto|openssl|noble] [--deterministic]
                         [--passphrase-env VAR | --passphrase-file FILE]

  arc-pq-cli sign-registry --keystore <keystore.json> --target arc|achswap
                           [--action register|attest] [--account 0x...]
                           [--nonce 0] [--key-epoch 1] [--deadline <unix>]
                           [--statement "..."] [--out <tx.json>]
                           [--engine auto|openssl|noble] [--deterministic]
                           [--passphrase-env VAR | --passphrase-file FILE]

  arc-pq-cli verify --in <signed.json> [--engine auto|openssl|noble]
  arc-pq-cli verify --algorithm <alg> --public-key <0x...> --message <0x...> --signature <0x...>
                    [--engine auto|openssl|noble]
`);
}

async function cmdKeygen(flags) {
  const outPath = typeof flags.out === "string" ? flags.out : "";
  if (!outPath) throw new Error("keygen requires --out <keystore.json>");
  if (fs.existsSync(outPath) && !flags.overwrite) {
    throw new Error(`Refusing to overwrite existing keystore ${outPath} (pass --overwrite to replace)`);
  }

  const algorithm = typeof flags.algorithm === "string" ? flags.algorithm : "SLH-DSA-SHA2-128s";
  if (!isPQAlgorithmId(algorithm)) {
    throw new Error(`Unsupported --algorithm "${algorithm}" (expected SLH-DSA-SHA2-128s | ML-DSA-65 | ML-DSA-87)`);
  }

  const engine = resolveEngine(flags.engine, algorithm, false);
  const passphrase = await resolvePassphrase(flags, true);
  const kp = generateKeyPair(algorithm, engine);
  try {
    const publicKeyHex = bytesToHex(kp.publicKey);
    const secretKeyHex = bytesToHex(kp.secretKey);
    const seedHex = kp.seed ? bytesToHex(kp.seed) : undefined;
    const keystore = encryptKeystore({
      algorithm,
      label: typeof flags.label === "string" ? flags.label : undefined,
      publicKeyHex,
      secretKeyHex,
      seedHex,
      passphrase,
    });
    const absOut = path.resolve(outPath);
    fs.mkdirSync(path.dirname(absOut), { recursive: true });
    fs.writeFileSync(absOut, JSON.stringify(keystore, null, 2) + "\n", {
      encoding: "utf8",
      mode: 0o600,
    });
    try {
      fs.chmodSync(absOut, 0o600);
    } catch {
      // Best-effort on Windows filesystems
    }

    const spec = getPQAlgorithmSpec(algorithm);
    process.stdout.write(
      JSON.stringify(
        {
          ok: true,
          keystore: absOut,
          algorithm,
          fips: spec.fips,
          onChainStatus: spec.onChainStatus,
          engine,
          keygenDurationMs: kp.durationMs,
          publicKey: publicKeyHex,
          publicKeyBytes: kp.publicKey.length,
          signatureBytes: spec.signatureBytes,
        },
        null,
        2,
      ) + "\n",
    );
  } finally {
    zeroize(kp.secretKey);
    zeroize(kp.seed);
  }
}

function cmdInspect(flags) {
  const ksPath = typeof flags.keystore === "string" ? flags.keystore : "";
  if (!ksPath) throw new Error("inspect requires --keystore <keystore.json>");
  const keystore = JSON.parse(fs.readFileSync(ksPath, "utf8"));
  if (!isPQAlgorithmId(keystore.algorithm)) {
    throw new Error(`Unsupported algorithm in keystore: ${String(keystore.algorithm)}`);
  }
  const spec = getPQAlgorithmSpec(keystore.algorithm);
  process.stdout.write(
    JSON.stringify(
      {
        format: keystore.format,
        version: keystore.version,
        algorithm: keystore.algorithm,
        fips: spec.fips,
        onChainStatus: spec.onChainStatus,
        label: keystore.label,
        createdAt: keystore.createdAt,
        publicKey: keystore.publicKey,
        publicKeyBytes: spec.publicKeyBytes,
        signatureBytes: spec.signatureBytes,
        kdf: {
          name: keystore.kdf?.name,
          iterations: keystore.kdf?.iterations,
        },
        cipher: keystore.cipher?.name,
        openSslNativeAvailable: hasOpenSslPqSupport(keystore.algorithm),
      },
      null,
      2,
    ) + "\n",
  );
}

async function signDigestWithKeystore(flags, digestHex) {
  const ksPath = typeof flags.keystore === "string" ? flags.keystore : "";
  if (!ksPath) throw new Error("Missing --keystore <keystore.json>");
  const keystore = JSON.parse(fs.readFileSync(ksPath, "utf8"));
  const passphrase = await resolvePassphrase(flags, false);
  const opened = decryptKeystore(keystore, passphrase);
  const deterministic = Boolean(flags.deterministic);
  const engine = resolveEngine(flags.engine, opened.algorithm, deterministic);

  try {
    const digestBytes = hexToBytes(digestHex, "digest");
    const signed = signMessage(
      opened.algorithm,
      opened.secretKey,
      opened.seed,
      digestBytes,
      engine,
      deterministic,
    );
    const verified = verifySignature(
      opened.algorithm,
      opened.publicKey,
      digestBytes,
      signed.signature,
      signed.engineUsed,
    );
    if (!verified.valid) {
      throw new Error(`Self-verification failed for ${opened.algorithm} signature`);
    }
    const spec = getPQAlgorithmSpec(opened.algorithm);
    const signatureHex = bytesToHex(signed.signature);
    const calldataHex =
      opened.algorithm === "SLH-DSA-SHA2-128s"
        ? bytesToHex(encodeVerifySlhDsaCalldata(opened.publicKeyHex, digestHex, signatureHex))
        : null;
    return {
      algorithm: opened.algorithm,
      fips: spec.fips,
      framing: spec.framing,
      onChainStatus: spec.onChainStatus,
      engine: signed.engineUsed,
      hedging: deterministic ? "deterministic" : "hedged",
      signDurationMs: signed.durationMs,
      localVerifyMs: verified.durationMs,
      publicKey: opened.publicKeyHex,
      digest: digestHex,
      signature: signatureHex,
      signatureBytes: signed.signature.length,
      calldata: calldataHex,
      calldataBytes: calldataHex ? (calldataHex.length - 2) / 2 : 0,
      precompile: spec.precompile ? spec.precompile.address : null,
      selector: spec.precompile ? spec.precompile.selector : null,
    };
  } finally {
    zeroize(opened.secretKey);
    zeroize(opened.seed);
  }
}

async function cmdSignStructured(flags) {
  const inPath = typeof flags.in === "string" ? flags.in : "";
  if (!inPath) throw new Error("sign-structured requires --in <structured.json>");
  const raw = JSON.parse(fs.readFileSync(inPath, "utf8"));
  const structuredInput = raw && typeof raw === "object" && "structured" in raw ? raw.structured : raw;
  const computed = computeArcPQDigestV1(structuredInput);
  const signed = await signDigestWithKeystore(flags, computed.digestHex);
  writeOutput(flags, {
    version: CLI_VERSION,
    kind: "ArcPQDigestV1",
    ...signed,
    structured: computed.normalized,
  });
}

async function cmdSignEip712(flags) {
  const inPath = typeof flags.in === "string" ? flags.in : "";
  if (!inPath) throw new Error("sign-eip712 requires --in <typed-data.json>");
  const raw = JSON.parse(fs.readFileSync(inPath, "utf8"));
  const tdInput = raw && typeof raw === "object" && "typedData" in raw ? raw.typedData : raw;
  const computed = computeEip712Digest(tdInput);
  const signed = await signDigestWithKeystore(flags, computed.digestHex);
  writeOutput(flags, {
    version: CLI_VERSION,
    kind: "EIP-712",
    ...signed,
    primaryType: computed.primaryType,
    domain: computed.domain,
    domainSeparator: computed.domainSeparatorHex,
    structHash: computed.structHashHex,
  });
}

async function cmdSignRegistry(flags) {
  const ksPath = typeof flags.keystore === "string" ? flags.keystore : "";
  if (!ksPath) throw new Error("sign-registry requires --keystore <keystore.json>");
  const target = typeof flags.target === "string" ? flags.target.toLowerCase() : "arc";
  if (target !== "arc" && target !== "achswap") {
    throw new Error(`Invalid --target "${target}" (expected arc | achswap)`);
  }

  const keystore = JSON.parse(fs.readFileSync(ksPath, "utf8"));
  if (keystore.algorithm !== "SLH-DSA-SHA2-128s") {
    throw new Error(
      `Arc Mainnet on-chain registries currently require SLH-DSA-SHA2-128s (keystore is ${String(keystore.algorithm)})`,
    );
  }

  if (target === "arc") {
    const tx = buildCirclePQRegistryRegisterTx(keystore.publicKey);
    writeOutput(flags, {
      version: CLI_VERSION,
      kind: "CirclePQRegistryRegister",
      target: "arc",
      algorithm: "SLH-DSA-SHA2-128s",
      publicKey: keystore.publicKey.toLowerCase(),
      chainId: ARC_MAINNET_CHAIN_ID,
      to: tx.to,
      value: "0x0",
      data: tx.data,
      dataBytes: (tx.data.length - 2) / 2,
      revokeData: encodeCirclePQRegistryRevokeCalldata(),
    });
    return;
  }

  const action = typeof flags.action === "string" ? flags.action.toLowerCase() : "register";
  if (action !== "register" && action !== "attest") {
    throw new Error(`Invalid --action "${action}" (expected register | attest)`);
  }
  const account = typeof flags.account === "string" ? flags.account.trim() : "";
  if (!/^0x[0-9a-fA-F]{40}$/.test(account)) {
    throw new Error("sign-registry --target achswap requires --account <0x 20-byte EVM address>");
  }
  const nonce = String(flags.nonce ?? "0");
  const keyEpoch = String(flags["key-epoch"] ?? (action === "register" ? "1" : "1"));
  const deadline = BigInt(flags.deadline ?? Math.floor(Date.now() / 1000) + 3600);

  if (action === "register") {
    const payloadHash = computeAchSwapRegisterPayloadHash(account, keystore.publicKey);
    const digest = computeArcPQDigestV1({
      chainId: ARC_MAINNET_CHAIN_ID,
      verifyingContract: ACHSWAP_PQ_KEY_REGISTRY_ARC_MAINNET,
      purpose: ACHSWAP_PQ_PURPOSE_REGISTER_POP,
      nonce,
      deadline: deadline.toString(),
      payloadHash,
      keyEpoch,
    });
    const signed = await signDigestWithKeystore(flags, digest.digestHex);
    const tx = buildAchSwapRegisterKeyTx(keystore.publicKey, deadline, signed.signature);
    writeOutput(flags, {
      version: CLI_VERSION,
      kind: "AchSwapRegisterKeyPoP",
      target: "achswap",
      account,
      chainId: ARC_MAINNET_CHAIN_ID,
      nonce,
      keyEpoch,
      deadline: deadline.toString(),
      to: tx.to,
      value: "0x0",
      data: tx.data,
      dataBytes: (tx.data.length - 2) / 2,
      ...signed,
    });
    return;
  }

  const statement = typeof flags.statement === "string" ? flags.statement : "";
  const explicitHash = typeof flags["payload-hash"] === "string" ? flags["payload-hash"] : "";
  if (!statement && !explicitHash) {
    throw new Error("sign-registry --target achswap --action attest requires --statement \"...\" or --payload-hash 0x...");
  }
  const userPayloadHash = explicitHash || keccak256Utf8(statement);
  const boundPayloadHash = computeAchSwapAttestPayloadHash(
    account,
    keystore.publicKey,
    userPayloadHash,
  );
  const digest = computeArcPQDigestV1({
    chainId: ARC_MAINNET_CHAIN_ID,
    verifyingContract: ACHSWAP_PQ_KEY_REGISTRY_ARC_MAINNET,
    purpose: ACHSWAP_PQ_PURPOSE_ATTEST,
    nonce,
    deadline: deadline.toString(),
    payloadHash: boundPayloadHash,
    keyEpoch,
  });
  const signed = await signDigestWithKeystore(flags, digest.digestHex);
  const tx = buildAchSwapAttestTx(account, userPayloadHash, deadline, signed.signature);
  writeOutput(flags, {
    version: CLI_VERSION,
    kind: "AchSwapAttestation",
    target: "achswap",
    account,
    chainId: ARC_MAINNET_CHAIN_ID,
    nonce,
    keyEpoch,
    deadline: deadline.toString(),
    statement: statement || null,
    userPayloadHash,
    to: tx.to,
    value: "0x0",
    data: tx.data,
    dataBytes: (tx.data.length - 2) / 2,
    ...signed,
  });
}

function cmdVerify(flags) {
  let algorithm;
  let publicKeyHex;
  let messageHex;
  let signatureHex;

  if (typeof flags.in === "string" && flags.in.length > 0) {
    const doc = JSON.parse(fs.readFileSync(flags.in, "utf8"));
    algorithm = doc.algorithm || "SLH-DSA-SHA2-128s";
    publicKeyHex = doc.publicKey;
    messageHex = doc.digest || doc.message;
    signatureHex = doc.signature;
  } else {
    algorithm = typeof flags.algorithm === "string" ? flags.algorithm : "SLH-DSA-SHA2-128s";
    publicKeyHex = typeof flags["public-key"] === "string" ? flags["public-key"] : "";
    messageHex = typeof flags.message === "string" ? flags.message : "";
    signatureHex = typeof flags.signature === "string" ? flags.signature : "";
  }

  if (!isPQAlgorithmId(algorithm)) {
    throw new Error(`Unsupported algorithm: ${String(algorithm)}`);
  }
  const spec = getPQAlgorithmSpec(algorithm);
  const pk = hexToBytes(String(publicKeyHex || ""), "publicKey");
  const msg = hexToBytes(String(messageHex || ""), "message");
  const sig = hexToBytes(String(signatureHex || ""), "signature");
  if (pk.length !== spec.publicKeyBytes) {
    throw new Error(`Expected ${spec.publicKeyBytes}-byte publicKey for ${algorithm}, got ${pk.length}`);
  }
  if (sig.length !== spec.signatureBytes) {
    throw new Error(`Expected ${spec.signatureBytes}-byte signature for ${algorithm}, got ${sig.length}`);
  }

  const engine = resolveEngine(flags.engine, algorithm, false);
  const res = verifySignature(algorithm, pk, msg, sig, engine);
  process.stdout.write(
    JSON.stringify(
      {
        valid: res.valid,
        algorithm,
        fips: spec.fips,
        engine: res.engineUsed,
        durationMs: res.durationMs,
        publicKeyBytes: pk.length,
        messageBytes: msg.length,
        signatureBytes: sig.length,
      },
      null,
      2,
    ) + "\n",
  );
  if (!res.valid) {
    process.exitCode = 1;
  }
}

export async function main(argv = process.argv.slice(2)) {
  const { command, flags } = parseArgs(argv);
  if (command === "help" || command === "--help" || command === "-h") {
    printHelp();
    return;
  }
  if (command === "--version" || command === "-v" || command === "version") {
    process.stdout.write(`${CLI_VERSION}\n`);
    return;
  }
  if (command === "keygen") {
    await cmdKeygen(flags);
    return;
  }
  if (command === "inspect") {
    cmdInspect(flags);
    return;
  }
  if (command === "sign-structured") {
    await cmdSignStructured(flags);
    return;
  }
  if (command === "sign-eip712") {
    await cmdSignEip712(flags);
    return;
  }
  if (command === "sign-registry") {
    await cmdSignRegistry(flags);
    return;
  }
  if (command === "verify") {
    cmdVerify(flags);
    return;
  }
  throw new Error(`Unknown command "${command}". Run "arc-pq-cli help" for usage.`);
}

const isDirectRun =
  process.argv[1] &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isDirectRun) {
  main().catch((err) => {
    process.stderr.write(`Error: ${err instanceof Error ? err.message : String(err)}\n`);
    process.exit(1);
  });
}
