/**
 * Arc PQ Signer — MV3 Background Service Worker
 *
 * Security invariants enforced here:
 *   1. chrome.storage.local & chrome.storage.session locked to TRUSTED_CONTEXTS
 *   2. Page RPC messages strictly validated via Chrome MessageSender (no iframes, no bad origins)
 *   3. Internal UI commands strictly restricted to trusted chrome-extension:// pages (no sender.tab)
 *   4. Pending approvals invalidated immediately on tab close, navigation, TTL expiry, or vault lock
 *   5. Secret keys and vault ciphertext NEVER sent over content/page messaging channels
 */

import {
  ARC_PQ_ALGORITHM_ID,
  ARC_PQ_ERROR_CODES,
  ARC_PQ_FRAMING,
  ARC_PQ_PRECOMPILE_ADDRESS,
  ARC_PQ_VERIFY_SELECTOR,
  bytesToHex,
  encodeVerifySlhDsaCalldata,
  hexToBytes,
  verifyOnArcPrecompile,
  type ArcPQAccount,
  type HexString,
} from "../../../sdk/src/index.js";
import { ArcPQRpcError } from "../core/origin-guard.js";
import { PendingRequestRegistry, type PendingRequestRecord } from "../core/request-registry.js";
import { handlePageRpcRequest } from "../core/rpc-handler.js";
import {
  VAULT_PBKDF2_ITERATIONS,
  VAULT_SALT_BYTES,
  createEmptyVaultPlaintext,
  createKeyRecordFromRaw,
  decryptVaultWithKeyExport,
  encryptVaultWithRawKey,
  exportDerivedKeyBytes,
  randomBytes,
  toPublicAccount,
  zeroizeBytes,
  type EncryptedVaultBlob,
  type VaultPlaintext,
} from "../core/vault.js";

const STORAGE_VAULT_BLOB = "arc_pq_vault_v1";
const STORAGE_PERMISSIONS = "arc_pq_permissions_v1";
const SESSION_UNLOCKED_VAULT = "arc_pq_session_vault_v1";
const SESSION_DERIVED_KEY = "arc_pq_session_dkey_v1";
const SESSION_PENDING_REQS = "arc_pq_session_pending_v1";
const IDLE_LOCK_ALARM = "arc_pq_idle_lock";

interface OriginPermission {
  readonly origin: string;
  readonly connectedAt: string;
}

interface SessionDerivedKeyMeta {
  readonly keyHex: HexString;
  readonly saltHex: HexString;
  readonly iterations: number;
}

const registry = new PendingRequestRegistry();
let cachedVault: VaultPlaintext | null = null;
let cachedDerivedKey: Uint8Array | null = null;
let cachedSalt: Uint8Array | null = null;
let cachedIterations: number = VAULT_PBKDF2_ITERATIONS;
let initializedPromise: Promise<void> | null = null;

async function enforceTrustedStorageAccess(): Promise<void> {
  try {
    await chrome.storage.local.setAccessLevel({ accessLevel: "TRUSTED_CONTEXTS" });
  } catch {
    // Supported in Chrome 102+; ignore only if browser lacks API
  }
  try {
    await chrome.storage.session.setAccessLevel({ accessLevel: "TRUSTED_CONTEXTS" });
  } catch {
    // Supported in Chrome 102+
  }
}

async function ensureInitialized(): Promise<void> {
  if (!initializedPromise) {
    initializedPromise = (async () => {
      await enforceTrustedStorageAccess();
      const session = await chrome.storage.session.get([
        SESSION_UNLOCKED_VAULT,
        SESSION_DERIVED_KEY,
        SESSION_PENDING_REQS,
      ]);
      const dk = session[SESSION_DERIVED_KEY] as SessionDerivedKeyMeta | undefined;
      if (session[SESSION_UNLOCKED_VAULT] && dk?.keyHex && dk?.saltHex) {
        cachedVault = session[SESSION_UNLOCKED_VAULT] as VaultPlaintext;
        cachedDerivedKey = hexToBytes(dk.keyHex, "sessionKey");
        cachedSalt = hexToBytes(dk.saltHex, "sessionSalt");
        cachedIterations = dk.iterations || VAULT_PBKDF2_ITERATIONS;
      }
      if (Array.isArray(session[SESSION_PENDING_REQS])) {
        registry.restoreSnapshot(session[SESSION_PENDING_REQS] as PendingRequestRecord[]);
      }
    })();
  }
  return initializedPromise;
}

async function persistPendingSnapshot(): Promise<void> {
  await chrome.storage.session.set({
    [SESSION_PENDING_REQS]: registry.toSnapshot(),
  });
}

async function persistSessionUnlocked(): Promise<void> {
  if (!cachedVault || !cachedDerivedKey || !cachedSalt) return;
  const meta: SessionDerivedKeyMeta = {
    keyHex: bytesToHex(cachedDerivedKey),
    saltHex: bytesToHex(cachedSalt),
    iterations: cachedIterations,
  };
  await chrome.storage.session.set({
    [SESSION_UNLOCKED_VAULT]: cachedVault,
    [SESSION_DERIVED_KEY]: meta,
  });
  await resetIdleLockAlarm(cachedVault.settings.idleLockMinutes);
}

async function persistEncryptedVault(): Promise<void> {
  if (!cachedVault || !cachedDerivedKey || !cachedSalt) {
    throw new Error("Vault is locked");
  }
  const blob = await encryptVaultWithRawKey(
    cachedVault,
    cachedDerivedKey,
    cachedSalt,
    cachedIterations,
  );
  await chrome.storage.local.set({ [STORAGE_VAULT_BLOB]: blob });
  await persistSessionUnlocked();
}

async function resetIdleLockAlarm(minutes: number): Promise<void> {
  await chrome.alarms.clear(IDLE_LOCK_ALARM);
  const clamped = Math.max(1, Math.min(120, Math.round(minutes || 15)));
  chrome.alarms.create(IDLE_LOCK_ALARM, { delayInMinutes: clamped });
}

async function lockVault(reason = "Vault locked"): Promise<void> {
  cachedVault = null;
  zeroizeBytes(cachedDerivedKey);
  zeroizeBytes(cachedSalt);
  cachedDerivedKey = null;
  cachedSalt = null;
  registry.invalidateAll(reason);
  await chrome.alarms.clear(IDLE_LOCK_ALARM);
  await chrome.storage.session.remove([
    SESSION_UNLOCKED_VAULT,
    SESSION_DERIVED_KEY,
    SESSION_PENDING_REQS,
  ]);
}

async function getVaultBlob(): Promise<EncryptedVaultBlob | null> {
  const data = await chrome.storage.local.get(STORAGE_VAULT_BLOB);
  return (data[STORAGE_VAULT_BLOB] as EncryptedVaultBlob | undefined) ?? null;
}

async function getPermittedOrigins(): Promise<Record<string, OriginPermission>> {
  const data = await chrome.storage.local.get(STORAGE_PERMISSIONS);
  return (data[STORAGE_PERMISSIONS] as Record<string, OriginPermission> | undefined) ?? {};
}

async function grantOrigin(origin: string): Promise<void> {
  const perms = await getPermittedOrigins();
  perms[origin] = { origin, connectedAt: new Date().toISOString() };
  await chrome.storage.local.set({ [STORAGE_PERMISSIONS]: perms });
}

async function revokeOrigin(origin: string): Promise<void> {
  const perms = await getPermittedOrigins();
  if (perms[origin]) {
    delete perms[origin];
    await chrome.storage.local.set({ [STORAGE_PERMISSIONS]: perms });
  }
}

async function ensureOffscreenWorker(): Promise<void> {
  const offscreenUrl = chrome.runtime.getURL("offscreen.html");
  if (typeof chrome.offscreen?.createDocument !== "function") {
    throw new Error("Chrome offscreen API unavailable");
  }
  const existingContexts =
    typeof chrome.runtime.getContexts === "function"
      ? await chrome.runtime.getContexts({
          contextTypes: ["OFFSCREEN_DOCUMENT" as chrome.runtime.ContextType],
          documentUrls: [offscreenUrl],
        })
      : [];
  if (existingContexts.length > 0) return;
  try {
    await chrome.offscreen.createDocument({
      url: "offscreen.html",
      reasons: [chrome.offscreen.Reason.WORKERS],
      justification: "Run FIPS 205 SLH-DSA-SHA2-128s signing off the UI thread",
    });
  } catch (err) {
    // Ignore benign race if another call just created the single offscreen doc
    if (!(err instanceof Error) || !err.message.includes("Only a single offscreen")) {
      throw err;
    }
  }
}

async function callCryptoWorker<T>(payload: Record<string, unknown>): Promise<T> {
  await ensureOffscreenWorker();
  const resp = (await chrome.runtime.sendMessage({
    target: "ARC_PQ_OFFSCREEN",
    payload,
  })) as { ok: boolean; result?: T; error?: string } | undefined;
  if (!resp || !resp.ok) {
    throw new Error(resp?.error || "Offscreen crypto worker failed");
  }
  return resp.result as T;
}

async function openApprovalPopup(request: PendingRequestRecord): Promise<void> {
  const url = chrome.runtime.getURL(`approve.html?requestId=${encodeURIComponent(request.requestId)}`);
  await chrome.windows.create({
    url,
    type: "popup",
    width: 440,
    height: 680,
    focused: true,
  });
}

function getVisibleAccounts(vault: VaultPlaintext): ArcPQAccount[] {
  const list = vault.settings.developerMode
    ? vault.keys
    : vault.keys.filter((k) => !k.isDevTestKey);
  return list.map(toPublicAccount);
}

function isTrustedUiSender(sender: chrome.runtime.MessageSender): boolean {
  if (sender.id !== chrome.runtime.id) return false;
  if (sender.tab !== undefined) return false;
  const extPrefix = chrome.runtime.getURL("");
  return typeof sender.url === "string" && sender.url.startsWith(extPrefix);
}

async function buildUiState() {
  const blob = await getVaultBlob();
  const perms = await getPermittedOrigins();
  const pending = registry.list();
  return {
    hasVault: Boolean(blob),
    unlocked: Boolean(cachedVault),
    activeKeyId: cachedVault?.activeKeyId ?? null,
    accounts: cachedVault ? cachedVault.keys.map(toPublicAccount) : [],
    settings: cachedVault?.settings ?? { idleLockMinutes: 15, developerMode: false },
    permissions: Object.values(perms),
    pendingRequests: pending,
  };
}

async function handleUiCommand(cmd: Record<string, unknown>): Promise<unknown> {
  const action = String(cmd.action || "");

  if (action === "GET_STATE") {
    return buildUiState();
  }

  if (action === "INIT_VAULT") {
    const passphrase = String(cmd.passphrase || "");
    const existing = await getVaultBlob();
    if (existing) throw new Error("Vault already exists");
    const salt = randomBytes(VAULT_SALT_BYTES);
    const derivedKey = await exportDerivedKeyBytes(passphrase, salt, VAULT_PBKDF2_ITERATIONS);
    const vault = createEmptyVaultPlaintext();
    const keypair = await callCryptoWorker<{ publicKeyHex: HexString; secretKeyHex: HexString }>({
      op: "keygen",
    });
    const rec = createKeyRecordFromRaw({
      label: String(cmd.initialLabel || "Primary Arc PQ Key"),
      publicKey: hexToBytes(keypair.publicKeyHex, "pk"),
      secretKey: hexToBytes(keypair.secretKeyHex, "sk"),
      isDevTestKey: false,
    });
    vault.keys.push(rec);
    vault.activeKeyId = rec.keyId;
    cachedVault = vault;
    cachedDerivedKey = derivedKey;
    cachedSalt = salt;
    cachedIterations = VAULT_PBKDF2_ITERATIONS;
    await persistEncryptedVault();
    return buildUiState();
  }

  if (action === "UNLOCK_VAULT") {
    const passphrase = String(cmd.passphrase || "");
    const blob = await getVaultBlob();
    if (!blob) throw new Error("No vault initialized");
    const opened = await decryptVaultWithKeyExport(blob, passphrase);
    cachedVault = opened.plaintext;
    cachedDerivedKey = opened.rawKeyBytes;
    cachedSalt = opened.salt;
    cachedIterations = opened.iterations;
    await persistSessionUnlocked();
    return buildUiState();
  }

  if (action === "LOCK_VAULT") {
    await lockVault("Vault manually locked");
    return buildUiState();
  }

  if (action === "RESET_VAULT") {
    await lockVault("Vault reset");
    await chrome.storage.local.remove([STORAGE_VAULT_BLOB, STORAGE_PERMISSIONS]);
    return buildUiState();
  }

  // All commands below require an unlocked vault
  if (!cachedVault) {
    throw new Error("Vault is locked");
  }
  await resetIdleLockAlarm(cachedVault.settings.idleLockMinutes);

  if (action === "GENERATE_KEY") {
    const label = String(cmd.label || `Arc PQ Key #${cachedVault.keys.length + 1}`);
    const keypair = await callCryptoWorker<{ publicKeyHex: HexString; secretKeyHex: HexString }>({
      op: "keygen",
    });
    const rec = createKeyRecordFromRaw({
      label,
      publicKey: hexToBytes(keypair.publicKeyHex, "pk"),
      secretKey: hexToBytes(keypair.secretKeyHex, "sk"),
      isDevTestKey: false,
    });
    cachedVault.keys.push(rec);
    cachedVault.activeKeyId = rec.keyId;
    await persistEncryptedVault();
    return buildUiState();
  }

  if (action === "IMPORT_DEV_SEED_KEY") {
    if (!cachedVault.settings.developerMode) {
      throw new Error("Enable Developer Mode before deriving deterministic test-seed keys");
    }
    const label = String(cmd.label || "DEV TEST SEED KEY");
    const seed48Hex = String(cmd.seed48Hex || "").trim();
    const keypair = await callCryptoWorker<{ publicKeyHex: HexString; secretKeyHex: HexString }>({
      op: "keygen",
      seed48Hex,
    });
    const rec = createKeyRecordFromRaw({
      label,
      publicKey: hexToBytes(keypair.publicKeyHex, "pk"),
      secretKey: hexToBytes(keypair.secretKeyHex, "sk"),
      isDevTestKey: true,
    });
    cachedVault.keys.push(rec);
    cachedVault.activeKeyId = rec.keyId;
    await persistEncryptedVault();
    return buildUiState();
  }

  if (action === "SET_ACTIVE_KEY") {
    const keyId = String(cmd.keyId || "");
    const match = cachedVault.keys.find((k) => k.keyId === keyId);
    if (!match) throw new Error("Unknown keyId");
    cachedVault.activeKeyId = match.keyId;
    await persistEncryptedVault();
    return buildUiState();
  }

  if (action === "UPDATE_SETTINGS") {
    if (typeof cmd.developerMode === "boolean") {
      cachedVault.settings.developerMode = cmd.developerMode;
    }
    if (typeof cmd.idleLockMinutes === "number" && Number.isFinite(cmd.idleLockMinutes)) {
      cachedVault.settings.idleLockMinutes = Math.max(1, Math.min(120, Math.round(cmd.idleLockMinutes)));
    }
    await persistEncryptedVault();
    return buildUiState();
  }

  if (action === "REVOKE_ORIGIN") {
    const origin = String(cmd.origin || "");
    await revokeOrigin(origin);
    registry.invalidateByOrigin(origin, "Permission revoked by user");
    await persistPendingSnapshot();
    return buildUiState();
  }

  if (action === "PLAYGROUND_SIGN_AND_VERIFY") {
    const keyId = String(cmd.keyId || cachedVault.activeKeyId || "");
    const keyRec = cachedVault.keys.find((k) => k.keyId === keyId);
    if (!keyRec) throw new Error("No active key selected");
    const messageHex = String(cmd.messageHex || "0x") as HexString;
    const hedging = cmd.hedging === "deterministic" ? "deterministic" : "hedged";
    const verifyLive = Boolean(cmd.verifyLive);

    const signed = await callCryptoWorker<{ signatureHex: HexString; durationMs: number }>({
      op: "sign",
      secretKeyHex: keyRec.secretKeyHex,
      messageHex,
      hedging,
    });

    const localVerify = await callCryptoWorker<{ valid: boolean; durationMs: number }>({
      op: "verify",
      publicKeyHex: keyRec.publicKeyHex,
      messageHex,
      signatureHex: signed.signatureHex,
    });

    const calldata = encodeVerifySlhDsaCalldata(
      keyRec.publicKeyHex,
      messageHex,
      signed.signatureHex,
    );

    let liveVerify = null;
    if (verifyLive) {
      liveVerify = await verifyOnArcPrecompile({
        publicKey: keyRec.publicKeyHex,
        message: messageHex,
        signature: signed.signatureHex,
      });
    }

    return {
      publicKey: keyRec.publicKeyHex,
      isDevTestKey: keyRec.isDevTestKey,
      messageHex,
      signatureHex: signed.signatureHex,
      calldataHex: bytesToHex(calldata),
      calldataBytes: calldata.length,
      signDurationMs: signed.durationMs,
      localVerify,
      liveVerify,
    };
  }

  if (action === "GET_PENDING_REQUEST") {
    const requestId = String(cmd.requestId || "");
    return { request: registry.get(requestId), unlocked: Boolean(cachedVault) };
  }

  if (action === "REJECT_REQUEST") {
    const requestId = String(cmd.requestId || "");
    registry.reject(requestId, ARC_PQ_ERROR_CODES.USER_REJECTED, "User rejected request");
    await persistPendingSnapshot();
    return { rejected: true };
  }

  if (action === "APPROVE_REQUEST") {
    const requestId = String(cmd.requestId || "");
    const blindAck = Boolean(cmd.blindSignAcknowledged);
    const req = registry.get(requestId);
    if (!req) {
      throw new Error("Request expired, already resolved, or invalidated by tab navigation");
    }
    if (!registry.hasLiveResolver(requestId)) {
      registry.reject(
        requestId,
        ARC_PQ_ERROR_CODES.REQUEST_INVALIDATED,
        "Service worker restarted before approval; please retry from the page",
      );
      await persistPendingSnapshot();
      throw new Error("Extension service worker restarted before approval. Please retry the request from the page.");
    }

    const payload = req.payload;
    if (payload.kind === "connect") {
      await grantOrigin(req.origin);
      const result = {
        origin: req.origin,
        accounts: getVisibleAccounts(cachedVault),
      };
      registry.resolve(requestId, result, req.origin);
      await persistPendingSnapshot();
      return { approved: true, result };
    }

    if (payload.kind === "signRaw" && !blindAck) {
      throw new Error("Explicit blind-signing acknowledgement is required");
    }

    const keyRec = cachedVault.keys.find((k) => k.keyId === payload.keyId);
    if (!keyRec) {
      registry.reject(requestId, ARC_PQ_ERROR_CODES.VAULT_LOCKED, "Signing key no longer exists");
      await persistPendingSnapshot();
      throw new Error("Signing key no longer exists");
    }

    const messageHex =
      payload.kind === "signStructured"
        ? payload.computedDigestHex
        : payload.messageHex;

    const signed = await callCryptoWorker<{ signatureHex: HexString; durationMs: number }>({
      op: "sign",
      secretKeyHex: keyRec.secretKeyHex,
      messageHex,
      hedging: payload.hedging,
    });

    // Re-check pending validity after ~13s signing in case user closed/navigated tab!
    const stillValid = registry.get(requestId);
    if (!stillValid || stillValid.origin !== req.origin) {
      throw new Error("Originating tab navigated or expired while signing; signature discarded");
    }

    const calldata = encodeVerifySlhDsaCalldata(
      keyRec.publicKeyHex,
      messageHex,
      signed.signatureHex,
    );

    const result =
      payload.kind === "signStructured"
        ? {
            algorithm: ARC_PQ_ALGORITHM_ID,
            framing: ARC_PQ_FRAMING,
            publicKey: keyRec.publicKeyHex,
            digest: payload.computedDigestHex,
            signature: signed.signatureHex,
            calldata: bytesToHex(calldata),
            precompile: ARC_PQ_PRECOMPILE_ADDRESS,
            selector: ARC_PQ_VERIFY_SELECTOR,
            isDevTestKey: keyRec.isDevTestKey,
          }
        : {
            algorithm: ARC_PQ_ALGORITHM_ID,
            framing: ARC_PQ_FRAMING,
            publicKey: keyRec.publicKeyHex,
            messageHex: payload.messageHex,
            signature: signed.signatureHex,
            calldata: bytesToHex(calldata),
            precompile: ARC_PQ_PRECOMPILE_ADDRESS,
            selector: ARC_PQ_VERIFY_SELECTOR,
            isDevTestKey: keyRec.isDevTestKey,
          };

    registry.resolve(requestId, result, req.origin);
    await persistPendingSnapshot();
    return { approved: true, durationMs: signed.durationMs };
  }

  throw new Error(`Unknown UI command: ${action}`);
}

chrome.runtime.onInstalled.addListener(() => {
  void enforceTrustedStorageAccess();
});

chrome.runtime.onStartup.addListener(() => {
  void enforceTrustedStorageAccess();
});

chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === IDLE_LOCK_ALARM) {
    void lockVault("Vault locked after idle timeout");
  }
});

chrome.tabs.onRemoved.addListener((tabId) => {
  if (registry.invalidateByTab(tabId, "Originating tab closed").length > 0) {
    void persistPendingSnapshot();
  }
});

chrome.tabs.onUpdated.addListener((tabId, changeInfo) => {
  if (changeInfo.status === "loading" || changeInfo.url) {
    if (registry.invalidateByTab(tabId, "Originating tab navigated before approval").length > 0) {
      void persistPendingSnapshot();
    }
  }
});

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (!message || typeof message !== "object") return false;

  if (message.type === "ARC_PQ_PAGE_RPC") {
    void (async () => {
      try {
        await ensureInitialized();
        const result = await handlePageRpcRequest({
          requestId: String(message.requestId || ""),
          method: String(message.method || ""),
          params: message.params,
          sender,
          registry,
          host: {
            getUnlockedVault: () => cachedVault,
            getPermittedOrigins,
            revokeOrigin,
            openApprovalPopup,
            onPendingChanged: persistPendingSnapshot,
          },
        });
        sendResponse({ ok: true, result });
      } catch (err) {
        if (err instanceof ArcPQRpcError) {
          sendResponse({ ok: false, error: { code: err.code, message: err.message } });
        } else {
          sendResponse({
            ok: false,
            error: {
              code: ARC_PQ_ERROR_CODES.INVALID_PARAMS,
              message: err instanceof Error ? err.message : "Request failed",
            },
          });
        }
      }
    })();
    return true;
  }

  if (message.type === "ARC_PQ_UI_CMD") {
    if (!isTrustedUiSender(sender)) {
      sendResponse({ ok: false, error: "Untrusted sender rejected" });
      return false;
    }
    void (async () => {
      try {
        await ensureInitialized();
        const result = await handleUiCommand(message as Record<string, unknown>);
        sendResponse({ ok: true, result });
      } catch (err) {
        sendResponse({
          ok: false,
          error: err instanceof Error ? err.message : "Internal UI error",
        });
      }
    })();
    return true;
  }

  return false;
});

void ensureInitialized();
