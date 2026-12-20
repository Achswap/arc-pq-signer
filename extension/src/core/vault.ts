/**
 * Authenticated encrypted vault for Arc PQ Signer (MV3 Extension).
 *
 * Cryptography:
 *   - Primary KDF:  PBKDF2-SHA-256, 600,000 iterations, 16-byte CSPRNG salt
 *   - Passkey Wrap: Optional WebAuthn PRF 32-byte output -> HKDF-SHA-256 -> AES-256-GCM
 *                   wrapping of the vault's 32-byte encryption key (passphrase always
 *                   remains active as recovery fallback)
 *   - Cipher:       AES-256-GCM, 12-byte CSPRNG IV per write, versioned AAD
 *   - Algorithms:   NIST FIPS 205 SLH-DSA-SHA2-128s (live on Arc Mainnet 0x1800...0004)
 *                   + experimental off-chain FIPS 204 ML-DSA-65 / ML-DSA-87 agility
 *
 * Honest limitation: JavaScript engines cannot guarantee physical memory
 * erasure after GC copies. `zeroizeBytes()` overwrites Uint8Array buffers
 * immediately as best-effort hygiene.
 */

import { ml_dsa65, ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import { slh_dsa_sha2_128s } from "@noble/post-quantum/slh-dsa.js";
import {
  bytesToHex,
  getPQAlgorithmSpec,
  hexToBytes,
  isPQAlgorithmId,
  type ArcPQAccount,
  type HexString,
  type PQAlgorithmId,
} from "../../../sdk/src/index.js";

export const VAULT_VERSION = 1 as const;
export const VAULT_PBKDF2_ITERATIONS = 600_000 as const;
export const VAULT_SALT_BYTES = 16 as const;
export const VAULT_IV_BYTES = 12 as const;
export const MIN_PASSPHRASE_LENGTH = 10 as const;
export const PASSKEY_WRAP_VERSION = 1 as const;

const VAULT_AAD = new TextEncoder().encode("arc-pq-signer-vault-v1");
const PASSKEY_WRAP_AAD = new TextEncoder().encode("arc-pq-signer-prf-wrap-v1");
const PASSKEY_HKDF_INFO = new TextEncoder().encode("arc-pq-signer-webauthn-prf-v1");
const utf8Enc = new TextEncoder();
const utf8Dec = new TextDecoder();

export interface VaultKeyRecord {
  readonly keyId: string;
  readonly label: string;
  readonly algorithm: PQAlgorithmId;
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

export interface PasskeyWrappedVaultKey {
  readonly version: typeof PASSKEY_WRAP_VERSION;
  readonly credentialIdB64: string;
  readonly prfSaltB64: string;
  readonly hkdfSaltB64: string;
  readonly ivB64: string;
  readonly wrappedKeyB64: string;
  readonly createdAt: string;
  readonly label: string;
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

function getNobleSigner(algorithm: PQAlgorithmId) {
  if (algorithm === "SLH-DSA-SHA2-128s") return slh_dsa_sha2_128s;
  if (algorithm === "ML-DSA-65") return ml_dsa65;
  if (algorithm === "ML-DSA-87") return ml_dsa87;
  throw new Error(`Unsupported algorithm: ${String(algorithm)}`);
}

export function normalizeVaultKeyRecord(raw: VaultKeyRecord): VaultKeyRecord {
  const algorithm: PQAlgorithmId = isPQAlgorithmId(raw.algorithm)
    ? raw.algorithm
    : "SLH-DSA-SHA2-128s";
  return {
    ...raw,
    algorithm,
  };
}

export function toPublicAccount(record: VaultKeyRecord): ArcPQAccount {
  const normalized = normalizeVaultKeyRecord(record);
  return {
    keyId: normalized.keyId,
    label: normalized.label,
    algorithm: normalized.algorithm,
    publicKey: normalized.publicKeyHex,
    isDevTestKey: normalized.isDevTestKey,
    createdAt: normalized.createdAt,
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

async function derivePasskeyWrappingKey(
  prfOutputBytes: Uint8Array,
  hkdfSalt: Uint8Array,
): Promise<CryptoKey> {
  if (prfOutputBytes.length !== 32) {
    throw new Error("WebAuthn PRF output must be exactly 32 bytes");
  }
  if (hkdfSalt.length !== 32) {
    throw new Error("Invalid passkey HKDF salt length");
  }
  const ikm = await globalThis.crypto.subtle.importKey(
    "raw",
    prfOutputBytes as BufferSource,
    "HKDF",
    false,
    ["deriveKey"],
  );
  return globalThis.crypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: hkdfSalt as BufferSource,
      info: PASSKEY_HKDF_INFO as BufferSource,
    },
    ikm,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

/**
 * Wraps the vault's 32-byte AES-256-GCM encryption key using a 32-byte
 * WebAuthn PRF secret derived via HKDF-SHA-256 + AES-256-GCM.
 */
export async function wrapVaultKeyWithPrf(params: {
  vaultRawKeyBytes: Uint8Array;
  prfOutputBytes: Uint8Array;
  credentialIdB64: string;
  prfSaltB64: string;
  label?: string;
}): Promise<PasskeyWrappedVaultKey> {
  if (params.vaultRawKeyBytes.length !== 32) {
    throw new Error("Invalid vault raw key length");
  }
  if (!params.credentialIdB64 || !params.prfSaltB64) {
    throw new Error("Missing passkey credential metadata");
  }
  const hkdfSalt = randomBytes(32);
  const iv = randomBytes(VAULT_IV_BYTES);
  const wrapKey = await derivePasskeyWrappingKey(params.prfOutputBytes, hkdfSalt);
  const wrapped = await globalThis.crypto.subtle.encrypt(
    {
      name: "AES-GCM",
      iv: iv as BufferSource,
      additionalData: PASSKEY_WRAP_AAD as BufferSource,
    },
    wrapKey,
    params.vaultRawKeyBytes as BufferSource,
  );
  return {
    version: PASSKEY_WRAP_VERSION,
    credentialIdB64: params.credentialIdB64,
    prfSaltB64: params.prfSaltB64,
    hkdfSaltB64: toBase64(hkdfSalt),
    ivB64: toBase64(iv),
    wrappedKeyB64: toBase64(new Uint8Array(wrapped)),
    createdAt: new Date().toISOString(),
    label: (params.label || "Device Passkey").trim().slice(0, 48) || "Device Passkey",
  };
}

/**
 * Unwraps the vault's 32-byte AES-256-GCM encryption key from a stored
 * WebAuthn PRF envelope. Throws on wrong authenticator secret or tampering.
 */
export async function unwrapVaultKeyWithPrf(
  envelope: PasskeyWrappedVaultKey,
  prfOutputBytes: Uint8Array,
): Promise<Uint8Array> {
  if (!envelope || envelope.version !== PASSKEY_WRAP_VERSION) {
    throw new Error("Unsupported passkey wrap format version");
  }
  const hkdfSalt = fromBase64(envelope.hkdfSaltB64);
  const iv = fromBase64(envelope.ivB64);
  if (iv.length !== VAULT_IV_BYTES) {
    throw new Error("Invalid passkey wrap IV length");
  }
  const wrapped = fromBase64(envelope.wrappedKeyB64);
  const wrapKey = await derivePasskeyWrappingKey(prfOutputBytes, hkdfSalt);
  let rawBuf: ArrayBuffer;
  try {
    rawBuf = await globalThis.crypto.subtle.decrypt(
      {
        name: "AES-GCM",
        iv: iv as BufferSource,
        additionalData: PASSKEY_WRAP_AAD as BufferSource,
      },
      wrapKey,
      wrapped as BufferSource,
    );
  } catch {
    throw new Error("Passkey authentication failed or wrapped vault key is corrupted");
  }
  const out = new Uint8Array(rawBuf);
  if (out.length !== 32) {
    zeroizeBytes(out);
    throw new Error("Corrupted unwrapped vault key length");
  }
  return out;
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

export async function decryptVaultWithRawKey(
  blob: EncryptedVaultBlob,
  rawKeyBytes: Uint8Array,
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
  if (rawKeyBytes.length !== 32) {
    throw new Error("Invalid derived key length");
  }
  const salt = fromBase64(blob.kdf.saltB64);
  const iv = fromBase64(blob.cipher.ivB64);
  if (iv.length !== VAULT_IV_BYTES) {
    throw new Error("Invalid vault IV length");
  }
  const ciphertext = fromBase64(blob.ciphertextB64);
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
    throw new Error("Invalid passphrase or corrupted vault ciphertext");
  }

  const plainBytes = new Uint8Array(rawPlain);
  try {
    const parsed = JSON.parse(utf8Dec.decode(plainBytes)) as VaultPlaintext;
    if (parsed.version !== VAULT_VERSION || !Array.isArray(parsed.keys)) {
      throw new Error("Corrupted vault payload");
    }
    const normalized: VaultPlaintext = {
      ...parsed,
      keys: parsed.keys.map(normalizeVaultKeyRecord),
    };
    return { plaintext: normalized, rawKeyBytes, salt, iterations: blob.kdf.iterations };
  } finally {
    zeroizeBytes(plainBytes);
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
  const salt = fromBase64(blob.kdf.saltB64);
  const rawKeyBytes = await exportDerivedKeyBytes(passphrase, salt, blob.kdf.iterations);
  try {
    return await decryptVaultWithRawKey(blob, rawKeyBytes);
  } catch (err) {
    zeroizeBytes(rawKeyBytes);
    throw err;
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
  algorithm?: PQAlgorithmId;
  publicKey: Uint8Array;
  secretKey: Uint8Array;
  isDevTestKey: boolean;
}): VaultKeyRecord {
  const algorithm: PQAlgorithmId = params.algorithm ?? "SLH-DSA-SHA2-128s";
  const spec = getPQAlgorithmSpec(algorithm);
  const trimmed = params.label.trim().slice(0, 48);
  if (!trimmed) {
    throw new Error("Key label cannot be empty");
  }
  if (params.publicKey.length !== spec.publicKeyBytes) {
    throw new Error(`Invalid ${algorithm} public key length (expected ${spec.publicKeyBytes} bytes)`);
  }
  if (params.secretKey.length !== spec.secretKeyBytes) {
    throw new Error(`Invalid ${algorithm} secret key length (expected ${spec.secretKeyBytes} bytes)`);
  }
  return {
    keyId: generateKeyId(),
    label: trimmed,
    algorithm,
    publicKeyHex: bytesToHex(params.publicKey),
    secretKeyHex: bytesToHex(params.secretKey),
    isDevTestKey: params.isDevTestKey,
    createdAt: new Date().toISOString(),
  };
}

export function generateRandomKeyRecord(
  label: string,
  algorithm: PQAlgorithmId = "SLH-DSA-SHA2-128s",
): VaultKeyRecord {
  const signer = getNobleSigner(algorithm);
  const { publicKey, secretKey } = signer.keygen();
  try {
    return createKeyRecordFromRaw({
      label,
      algorithm,
      publicKey,
      secretKey,
      isDevTestKey: false,
    });
  } finally {
    zeroizeBytes(secretKey);
  }
}

export function deriveDevTestKeyRecord(
  label: string,
  seedHex: string,
  algorithm: PQAlgorithmId = "SLH-DSA-SHA2-128s",
): VaultKeyRecord {
  const spec = getPQAlgorithmSpec(algorithm);
  const seed = hexToBytes(seedHex, "devSeed");
  if (seed.length !== spec.seedBytes) {
    throw new Error(
      `Developer test seed for ${algorithm} must be exactly ${spec.seedBytes} bytes (${spec.seedBytes * 2} hex chars)`,
    );
  }
  const signer = getNobleSigner(algorithm);
  const { publicKey, secretKey } = signer.keygen(seed);
  try {
    return createKeyRecordFromRaw({
      label,
      algorithm,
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
  algorithm: PQAlgorithmId = "SLH-DSA-SHA2-128s",
): Uint8Array {
  const spec = getPQAlgorithmSpec(algorithm);
  const signer = getNobleSigner(algorithm);
  const sk = hexToBytes(secretKeyHex, "secretKey");
  try {
    if (sk.length !== spec.secretKeyBytes) {
      throw new Error(`Corrupted ${algorithm} secret key length in vault`);
    }
    return hedging === "deterministic"
      ? signer.sign(message, sk, { extraEntropy: false })
      : signer.sign(message, sk);
  } finally {
    zeroizeBytes(sk);
  }
}
