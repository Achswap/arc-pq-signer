/**
 * Authenticated encrypted vault for Arc PQ Signer (MV3 Extension).
 *
 * Cryptography:
 *   - KDF:    PBKDF2-SHA-256, 600,000 iterations, 16-byte CSPRNG salt
 *   - Cipher: AES-256-GCM, 12-byte CSPRNG IV per write, versioned AAD
 *   - Keys:   NIST FIPS 205 SLH-DSA-SHA2-128s (32 B pk, 64 B sk)
 *
 * Honest limitation: JavaScript engines cannot guarantee physical memory
 * erasure after GC copies. `zeroizeBytes()` overwrites Uint8Array buffers
 * immediately as best-effort hygiene.
 */

import { slh_dsa_sha2_128s } from "@noble/post-quantum/slh-dsa.js";
import {
  SLH_DSA_PUBLIC_KEY_BYTES,
  SLH_DSA_SECRET_KEY_BYTES,
  SLH_DSA_SEED_BYTES,
  bytesToHex,
  hexToBytes,
  type ArcPQAccount,
  type HexString,
} from "../../../sdk/src/index.js";

export const VAULT_VERSION = 1 as const;
export const VAULT_PBKDF2_ITERATIONS = 600_000 as const;
export const VAULT_SALT_BYTES = 16 as const;
export const VAULT_IV_BYTES = 12 as const;
export const MIN_PASSPHRASE_LENGTH = 10 as const;

const VAULT_AAD = new TextEncoder().encode("arc-pq-signer-vault-v1");
const utf8Enc = new TextEncoder();
const utf8Dec = new TextDecoder();

export interface VaultKeyRecord {
  readonly keyId: string;
  readonly label: string;
  readonly algorithm: "SLH-DSA-SHA2-128s";
  readonly publicKeyHex: HexString;
  readonly secretKeyHex: HexString;
  readonly isDevTestKey: boolean;
  readonly createdAt: string;
}

export interface VaultSettings {
  idleLockMinutes: number;
  developerMode: boolean;
}

export interface VaultPlaintext {
  readonly version: typeof VAULT_VERSION;
  activeKeyId: string | null;
  keys: VaultKeyRecord[];
  settings: VaultSettings;
}

export interface EncryptedVaultBlob {
  readonly version: typeof VAULT_VERSION;
  readonly kdf: {
    readonly name: "PBKDF2";
    readonly hash: "SHA-256";
    readonly iterations: number;
    readonly saltB64: string;
  };
  readonly cipher: {
    readonly name: "AES-GCM";
    readonly ivB64: string;
  };
  readonly ciphertextB64: string;
  readonly updatedAt: string;
}

function toBase64(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]!);
  }
  return btoa(bin);
}

function fromBase64(b64: string): Uint8Array {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

export function zeroizeBytes(buf: Uint8Array | null | undefined): void {
  if (buf && buf.byteLength > 0) {
    buf.fill(0);
  }
}

export function randomBytes(len: number): Uint8Array {
  const out = new Uint8Array(len);
  globalThis.crypto.getRandomValues(out);
  return out;
}

export function generateKeyId(): string {
  return `pqk_${bytesToHex(randomBytes(8)).slice(2)}`;
}

export function toPublicAccount(record: VaultKeyRecord): ArcPQAccount {
  return {
    keyId: record.keyId,
    label: record.label,
    algorithm: record.algorithm,
    publicKey: record.publicKeyHex,
    isDevTestKey: record.isDevTestKey,
    createdAt: record.createdAt,
  };
}

export function createEmptyVaultPlaintext(): VaultPlaintext {
  return {
    version: VAULT_VERSION,
    activeKeyId: null,
    keys: [],
    settings: {
      idleLockMinutes: 15,
      developerMode: false,
    },
  };
}

export function assertValidPassphrase(passphrase: string): void {
  if (typeof passphrase !== "string" || passphrase.length < MIN_PASSPHRASE_LENGTH) {
    throw new Error(`Passphrase must be at least ${MIN_PASSPHRASE_LENGTH} characters`);
  }
}

export async function deriveVaultAesKey(
  passphrase: string,
  salt: Uint8Array,
  iterations: number = VAULT_PBKDF2_ITERATIONS,
  extractable = false,
): Promise<CryptoKey> {
  assertValidPassphrase(passphrase);
  if (salt.length !== VAULT_SALT_BYTES) {
    throw new Error("Invalid vault salt length");
  }
  if (!Number.isInteger(iterations) || iterations < 100_000 || iterations > 2_000_000) {
    throw new Error("Invalid PBKDF2 iteration count");
  }
  const passBytes = utf8Enc.encode(passphrase);
  try {
    const baseKey = await globalThis.crypto.subtle.importKey(
      "raw",
      passBytes,
      "PBKDF2",
      false,
      ["deriveKey"],
    );
    return await globalThis.crypto.subtle.deriveKey(
      {
        name: "PBKDF2",
        salt: salt as BufferSource,
        iterations,
        hash: "SHA-256",
      },
      baseKey,
      { name: "AES-GCM", length: 256 },
      extractable,
      ["encrypt", "decrypt"],
    );
  } finally {
    zeroizeBytes(passBytes);
  }
}

export async function exportDerivedKeyBytes(
  passphrase: string,
  salt: Uint8Array,
  iterations: number = VAULT_PBKDF2_ITERATIONS,
): Promise<Uint8Array> {
  const key = await deriveVaultAesKey(passphrase, salt, iterations, true);
  const raw = await globalThis.crypto.subtle.exportKey("raw", key);
  return new Uint8Array(raw);
}

export async function encryptVaultWithRawKey(
  plaintext: VaultPlaintext,
  rawKeyBytes: Uint8Array,
  salt: Uint8Array,
  iterations: number = VAULT_PBKDF2_ITERATIONS,
): Promise<EncryptedVaultBlob> {
  if (rawKeyBytes.length !== 32) {
    throw new Error("Invalid derived key length");
  }
  const iv = randomBytes(VAULT_IV_BYTES);
  const key = await globalThis.crypto.subtle.importKey(
    "raw",
    rawKeyBytes as BufferSource,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt"],
  );
  const encoded = utf8Enc.encode(JSON.stringify(plaintext));
  try {
    const ciphertext = await globalThis.crypto.subtle.encrypt(
      {
        name: "AES-GCM",
        iv: iv as BufferSource,
        additionalData: VAULT_AAD as BufferSource,
      },
      key,
      encoded as BufferSource,
    );
    return {
      version: VAULT_VERSION,
      kdf: {
        name: "PBKDF2",
        hash: "SHA-256",
        iterations,
        saltB64: toBase64(salt),
      },
      cipher: {
        name: "AES-GCM",
        ivB64: toBase64(iv),
      },
      ciphertextB64: toBase64(new Uint8Array(ciphertext)),
      updatedAt: new Date().toISOString(),
    };
  } finally {
    zeroizeBytes(encoded);
  }
}

export async function decryptVaultWithKeyExport(
  blob: EncryptedVaultBlob,
  passphrase: string,
): Promise<{ plaintext: VaultPlaintext; rawKeyBytes: Uint8Array; salt: Uint8Array; iterations: number }> {
  if (!blob || blob.version !== VAULT_VERSION) {
    throw new Error("Unsupported vault format version");
  }
  if (blob.kdf?.name !== "PBKDF2" || blob.kdf?.hash !== "SHA-256") {
    throw new Error("Unsupported vault KDF");
  }
  if (blob.cipher?.name !== "AES-GCM") {
    throw new Error("Unsupported vault cipher");
  }
  const salt = fromBase64(blob.kdf.saltB64);
  const iv = fromBase64(blob.cipher.ivB64);
  if (iv.length !== VAULT_IV_BYTES) {
    throw new Error("Invalid vault IV length");
  }
  const ciphertext = fromBase64(blob.ciphertextB64);
  const rawKeyBytes = await exportDerivedKeyBytes(passphrase, salt, blob.kdf.iterations);
  const key = await globalThis.crypto.subtle.importKey(
    "raw",
    rawKeyBytes as BufferSource,
    { name: "AES-GCM", length: 256 },
    false,
    ["decrypt"],
  );

  let rawPlain: ArrayBuffer;
  try {
    rawPlain = await globalThis.crypto.subtle.decrypt(
      {
        name: "AES-GCM",
        iv: iv as BufferSource,
        additionalData: VAULT_AAD as BufferSource,
      },
      key,
      ciphertext as BufferSource,
    );
  } catch {
    zeroizeBytes(rawKeyBytes);
    throw new Error("Invalid passphrase or corrupted vault ciphertext");
  }

  const plainBytes = new Uint8Array(rawPlain);
  try {
    const parsed = JSON.parse(utf8Dec.decode(plainBytes)) as VaultPlaintext;
    if (parsed.version !== VAULT_VERSION || !Array.isArray(parsed.keys)) {
      zeroizeBytes(rawKeyBytes);
      throw new Error("Corrupted vault payload");
    }
    return { plaintext: parsed, rawKeyBytes, salt, iterations: blob.kdf.iterations };
  } finally {
    zeroizeBytes(plainBytes);
  }
}

export async function encryptVault(
  plaintext: VaultPlaintext,
  passphrase: string,
  iterations: number = VAULT_PBKDF2_ITERATIONS,
): Promise<EncryptedVaultBlob> {
  const salt = randomBytes(VAULT_SALT_BYTES);
  const rawKeyBytes = await exportDerivedKeyBytes(passphrase, salt, iterations);
  try {
    return await encryptVaultWithRawKey(plaintext, rawKeyBytes, salt, iterations);
  } finally {
    zeroizeBytes(rawKeyBytes);
  }
}

export async function decryptVault(
  blob: EncryptedVaultBlob,
  passphrase: string,
): Promise<VaultPlaintext> {
  const res = await decryptVaultWithKeyExport(blob, passphrase);
  zeroizeBytes(res.rawKeyBytes);
  return res.plaintext;
}

export function createKeyRecordFromRaw(params: {
  label: string;
  publicKey: Uint8Array;
  secretKey: Uint8Array;
  isDevTestKey: boolean;
}): VaultKeyRecord {
  const trimmed = params.label.trim().slice(0, 48);
  if (!trimmed) {
    throw new Error("Key label cannot be empty");
  }
  if (params.publicKey.length !== SLH_DSA_PUBLIC_KEY_BYTES) {
    throw new Error("Invalid SLH-DSA public key length");
  }
  if (params.secretKey.length !== SLH_DSA_SECRET_KEY_BYTES) {
    throw new Error("Invalid SLH-DSA secret key length");
  }
  return {
    keyId: generateKeyId(),
    label: trimmed,
    algorithm: "SLH-DSA-SHA2-128s",
    publicKeyHex: bytesToHex(params.publicKey),
    secretKeyHex: bytesToHex(params.secretKey),
    isDevTestKey: params.isDevTestKey,
    createdAt: new Date().toISOString(),
  };
}

export function generateRandomKeyRecord(label: string): VaultKeyRecord {
  const { publicKey, secretKey } = slh_dsa_sha2_128s.keygen();
  try {
    return createKeyRecordFromRaw({
      label,
      publicKey,
      secretKey,
      isDevTestKey: false,
    });
  } finally {
    zeroizeBytes(secretKey);
  }
}

export function deriveDevTestKeyRecord(label: string, seed48Hex: string): VaultKeyRecord {
  const seed = hexToBytes(seed48Hex, "devSeed48");
  if (seed.length !== SLH_DSA_SEED_BYTES) {
    throw new Error(`Developer test seed must be exactly ${SLH_DSA_SEED_BYTES} bytes (96 hex chars)`);
  }
  const { publicKey, secretKey } = slh_dsa_sha2_128s.keygen(seed);
  try {
    return createKeyRecordFromRaw({
      label,
      publicKey,
      secretKey,
      isDevTestKey: true,
    });
  } finally {
    zeroizeBytes(seed);
    zeroizeBytes(secretKey);
  }
}

export function signWithSecretKeyHex(
  secretKeyHex: HexString,
  message: Uint8Array,
  hedging: "hedged" | "deterministic" = "hedged",
): Uint8Array {
  const sk = hexToBytes(secretKeyHex, "secretKey");
  try {
    if (sk.length !== SLH_DSA_SECRET_KEY_BYTES) {
      throw new Error("Corrupted secret key length in vault");
    }
    return hedging === "deterministic"
      ? slh_dsa_sha2_128s.sign(message, sk, { extraEntropy: false })
      : slh_dsa_sha2_128s.sign(message, sk);
  } finally {
    zeroizeBytes(sk);
  }
}
