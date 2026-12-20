/**
 * WebAuthn Passkey PRF (Pseudo-Random Function) browser helper for Arc PQ Signer.
 *
 * Security model:
 *   - Uses WebAuthn `prf` extension (`eval.first` over a random 32-byte per-vault salt)
 *     to derive a 32-byte authenticator-bound secret after user verification (biometric/PIN/hardware key).
 *   - The 32-byte PRF secret is sent ONLY over trusted `chrome-extension://` runtime
 *     messaging to the background worker, which HKDF-SHA-256 wraps/unwraps the vault's
 *     32-byte AES-256-GCM key. The vault key NEVER enters the popup UI.
 *   - Passphrase ALWAYS remains active as the primary recovery fallback.
 */

import { bytesToHex, type HexString } from "../../../sdk/src/index.js";

export interface PasskeyEnrollResult {
  readonly credentialIdB64: string;
  readonly prfSaltB64: string;
  readonly prfOutputHex: HexString;
}

export interface PasskeyUnlockResult {
  readonly prfOutputHex: HexString;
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

function randomBytes(len: number): Uint8Array {
  const out = new Uint8Array(len);
  globalThis.crypto.getRandomValues(out);
  return out;
}

export function isWebAuthnAvailable(): boolean {
  return (
    typeof window !== "undefined" &&
    typeof window.PublicKeyCredential !== "undefined" &&
    typeof navigator !== "undefined" &&
    Boolean(navigator.credentials) &&
    typeof navigator.credentials.create === "function" &&
    typeof navigator.credentials.get === "function"
  );
}

type PrfExtensionOutputs = {
  prf?: {
    enabled?: boolean;
    results?: {
      first?: ArrayBuffer | Uint8Array;
    };
  };
};

function extractPrfFirstBytes(cred: PublicKeyCredential): Uint8Array | null {
  const ext = (cred.getClientExtensionResults?.() ?? {}) as PrfExtensionOutputs;
  const first = ext.prf?.results?.first;
  if (!first) return null;
  const bytes = first instanceof Uint8Array ? new Uint8Array(first) : new Uint8Array(first);
  return bytes.length === 32 ? bytes : null;
}

/**
 * Enrolls a WebAuthn passkey with the PRF extension enabled and evaluates the
 * 32-byte PRF secret for wrapping the local vault key.
 */
export async function enrollPasskeyPrf(): Promise<PasskeyEnrollResult> {
  if (!isWebAuthnAvailable()) {
    throw new Error("WebAuthn is unavailable in this browser context");
  }

  const prfSalt = randomBytes(32);
  const userId = randomBytes(16);
  const challenge = randomBytes(32);

  const created = (await navigator.credentials.create({
    publicKey: {
      challenge: challenge as BufferSource,
      rp: { name: "Arc PQ Signer (Local Vault)" },
      user: {
        id: userId as BufferSource,
        name: "arc-pq-signer-vault",
        displayName: "Arc PQ Signer Local Vault",
      },
      pubKeyCredParams: [
        { type: "public-key", alg: -7 },   // ES256
        { type: "public-key", alg: -257 }, // RS256
      ],
      authenticatorSelection: {
        residentKey: "preferred",
        userVerification: "required",
      },
      timeout: 60_000,
      attestation: "none",
      extensions: {
        prf: {
          eval: {
            first: prfSalt as BufferSource,
          },
        },
      } as AuthenticationExtensionsClientInputs,
    },
  })) as PublicKeyCredential | null;

  if (!created) {
    throw new Error("Passkey enrollment was canceled");
  }

  const credId = new Uint8Array(created.rawId);
  const credentialIdB64 = toBase64(credId);
  const prfSaltB64 = toBase64(prfSalt);

  // Some Chrome/authenticator combos evaluate PRF directly during create();
  // others report `prf.enabled: true` and require a follow-up get() assertion.
  let prfBytes = extractPrfFirstBytes(created);
  if (!prfBytes) {
    const ext = (created.getClientExtensionResults?.() ?? {}) as PrfExtensionOutputs;
    if (ext.prf?.enabled === false) {
      throw new Error(
        "This authenticator does not support the WebAuthn PRF extension. Your passphrase remains active.",
      );
    }
    const unlocked = await assertPasskeyPrf(credentialIdB64, prfSaltB64);
    return {
      credentialIdB64,
      prfSaltB64,
      prfOutputHex: unlocked.prfOutputHex,
    };
  }

  try {
    return {
      credentialIdB64,
      prfSaltB64,
      prfOutputHex: bytesToHex(prfBytes),
    };
  } finally {
    prfBytes.fill(0);
  }
}

/**
 * Prompts the user's passkey/authenticator to evaluate the PRF secret for vault unlock.
 */
export async function assertPasskeyPrf(
  credentialIdB64: string,
  prfSaltB64: string,
): Promise<PasskeyUnlockResult> {
  if (!isWebAuthnAvailable()) {
    throw new Error("WebAuthn is unavailable in this browser context");
  }

  const credId = fromBase64(credentialIdB64);
  const prfSalt = fromBase64(prfSaltB64);
  const challenge = randomBytes(32);

  const assertion = (await navigator.credentials.get({
    publicKey: {
      challenge: challenge as BufferSource,
      allowCredentials: [
        {
          id: credId as BufferSource,
          type: "public-key",
        },
      ],
      userVerification: "required",
      timeout: 60_000,
      extensions: {
        prf: {
          eval: {
            first: prfSalt as BufferSource,
          },
        },
      } as AuthenticationExtensionsClientInputs,
    },
  })) as PublicKeyCredential | null;

  if (!assertion) {
    throw new Error("Passkey unlock was canceled");
  }

  const prfBytes = extractPrfFirstBytes(assertion);
  if (!prfBytes) {
    throw new Error(
      "Authenticator did not return a 32-byte WebAuthn PRF output. Unlock with your passphrase instead.",
    );
  }

  try {
    return { prfOutputHex: bytesToHex(prfBytes) };
  } finally {
    prfBytes.fill(0);
  }
}
