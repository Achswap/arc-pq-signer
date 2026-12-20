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
  ARC_PQ_ERROR_CODES,
  bytesToHex,
  encodeVerifySlhDsaCalldata,
  getPQAlgorithmSpec,
  hexToBytes,
  isPQAlgorithmId,
  verifyOnArcPrecompile,
  type ArcPQAccount,
  type HexString,
  type PQAlgorithmId,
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
  decryptVaultWithRawKey,
  encryptVaultWithRawKey,
  exportDerivedKeyBytes,
  randomBytes,
  toPublicAccount,
  unwrapVaultKeyWithPrf,
  wrapVaultKeyWithPrf,
  zeroizeBytes,
  type EncryptedVaultBlob,
  type PasskeyWrappedVaultKey,
  type VaultKeyRecord,
  type VaultPlaintext,
} from "../core/vault.js";

const STORAGE_VAULT_BLOB = "arc_pq_vault_v1";
const STORAGE_PASSKEY_WRAP = "arc_pq_passkey_wrap_v1";
const STORAGE_PERMISSIONS = "arc_pq_permissions_v1";
const STORAGE_UI_PREFS = "arc_pq_ui_prefs_v1";
const SESSION_UNLOCKED_VAULT = "arc_pq_session_vault_v1";
const SESSION_DERIVED_KEY = "arc_pq_session_dkey_v1";
const SESSION_PENDING_REQS = "arc_pq_session_pending_v1";
const IDLE_LOCK_ALARM = "arc_pq_idle_lock";

interface UiPrefs {
  readonly registryTarget: "arc" | "achswap";
  readonly evmAddress: string;
}

const DEFAULT_UI_PREFS: UiPrefs = {
  registryTarget: "arc",
  evmAddress: "",
};

const EVM_ADDRESS_RE = /^0x[0-9a-fA-F]{40}$/;
const DIGEST_32B_RE = /^0x[0-9a-fA-F]{64}$/;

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
let vaultGeneration = 0;
let initializedPromise: Promise<void> | null = null;

// Serialized approval popup management (EXT-04 & EXT-05): at most one popup open at a time.
let activePopupWindowId: number | null = null;
let openingPopupRequestId: string | null = null;
const popupRequestMap = new Map<number, string>();
const approvalPopupQueue: string[] = [];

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
      const initGen = vaultGeneration;
      await enforceTrustedStorageAccess();
      const session = await chrome.storage.session.get([
        SESSION_UNLOCKED_VAULT,
        SESSION_DERIVED_KEY,
        SESSION_PENDING_REQS,
      ]);
      // EXT-02: Never overwrite state with stale wakeup hydration if lockVault/RESET_VAULT ran concurrently.
      if (vaultGeneration !== initGen) {
        return;
      }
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

async function closeOffscreenDocumentSafely(): Promise<void> {
  if (typeof chrome.offscreen?.closeDocument === "function") {
    await chrome.offscreen.closeDocument().catch(() => {});
  }
}

async function lockVault(reason = "Vault locked"): Promise<void> {
  vaultGeneration++;
  cachedVault = null;
  zeroizeBytes(cachedDerivedKey);
  zeroizeBytes(cachedSalt);
  cachedDerivedKey = null;
  cachedSalt = null;
  registry.invalidateAll(reason);

  approvalPopupQueue.length = 0;
  const openWinIds = Array.from(popupRequestMap.keys());
  popupRequestMap.clear();
  activePopupWindowId = null;
  openingPopupRequestId = null;

  await closeOffscreenDocumentSafely();
  for (const winId of openWinIds) {
    if (typeof chrome.windows?.remove === "function") {
      await chrome.windows.remove(winId).catch(() => {});
    }
  }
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

async function getPasskeyWrap(): Promise<PasskeyWrappedVaultKey | null> {
  const data = await chrome.storage.local.get(STORAGE_PASSKEY_WRAP);
  return (data[STORAGE_PASSKEY_WRAP] as PasskeyWrappedVaultKey | undefined) ?? null;
}

function toPublicPasskeyMeta(wrap: PasskeyWrappedVaultKey | null) {
  if (!wrap) return { enabled: false as const };
  return {
    enabled: true as const,
    credentialIdB64: wrap.credentialIdB64,
    prfSaltB64: wrap.prfSaltB64,
    createdAt: wrap.createdAt,
    label: wrap.label,
  };
}

async function hasInitializedVault(): Promise<boolean> {
  if (cachedVault) return true;
  return Boolean(await getVaultBlob());
}

async function getPermittedOrigins(): Promise<Record<string, OriginPermission>> {
  const data = await chrome.storage.local.get(STORAGE_PERMISSIONS);
  return (data[STORAGE_PERMISSIONS] as Record<string, OriginPermission> | undefined) ?? {};
}

async function getUiPrefs(): Promise<UiPrefs> {
  const data = await chrome.storage.local.get(STORAGE_UI_PREFS);
  const raw = data[STORAGE_UI_PREFS] as Partial<UiPrefs> | undefined;
  const registryTarget = raw?.registryTarget === "achswap" ? "achswap" : "arc";
  const evmAddress =
    typeof raw?.evmAddress === "string" && EVM_ADDRESS_RE.test(raw.evmAddress)
      ? raw.evmAddress
      : "";
  return { registryTarget, evmAddress };
}

async function saveUiPrefs(patch: Partial<UiPrefs>): Promise<UiPrefs> {
  const cur = await getUiPrefs();
  const registryTarget =
    patch.registryTarget === "achswap" || patch.registryTarget === "arc"
      ? patch.registryTarget
      : cur.registryTarget;
  let evmAddress = cur.evmAddress;
  if (typeof patch.evmAddress === "string") {
    const trimmed = patch.evmAddress.trim();
    if (trimmed === "") {
      evmAddress = "";
    } else if (EVM_ADDRESS_RE.test(trimmed)) {
      evmAddress = trimmed;
    } else {
      throw new Error("Invalid EVM address format (expected 0x followed by 40 hex chars)");
    }
  }
  const next: UiPrefs = { registryTarget, evmAddress };
  await chrome.storage.local.set({ [STORAGE_UI_PREFS]: next });
  return next;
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

async function launchPopupForRequest(internalRequestId: string): Promise<void> {
  const rec = registry.get(internalRequestId);
  if (!rec) return;
  openingPopupRequestId = internalRequestId;
  const url = chrome.runtime.getURL(`approve.html?requestId=${encodeURIComponent(internalRequestId)}`);
  try {
    const win = await chrome.windows.create({
      url,
      type: "popup",
      width: 440,
      height: 680,
      focused: true,
    });
    if (typeof win?.id !== "number") {
      throw new Error("Approval popup window did not return a valid ID");
    }
    if (!registry.get(internalRequestId)) {
      if (typeof chrome.windows?.remove === "function") {
        await chrome.windows.remove(win.id).catch(() => {});
      }
      if (openingPopupRequestId === internalRequestId) {
        openingPopupRequestId = null;
      }
      void pumpApprovalPopupQueue();
      return;
    }
    activePopupWindowId = win.id;
    popupRequestMap.set(win.id, internalRequestId);
  } catch (err) {
    if (openingPopupRequestId === internalRequestId) {
      openingPopupRequestId = null;
    }
    void pumpApprovalPopupQueue();
    throw err;
  } finally {
    if (openingPopupRequestId === internalRequestId) {
      openingPopupRequestId = null;
    }
  }
}

async function openApprovalPopup(request: PendingRequestRecord): Promise<void> {
  if (activePopupWindowId !== null || openingPopupRequestId !== null) {
    if (!approvalPopupQueue.includes(request.requestId)) {
      approvalPopupQueue.push(request.requestId);
    }
    return;
  }
  await launchPopupForRequest(request.requestId);
}

async function pumpApprovalPopupQueue(): Promise<void> {
  while (
    activePopupWindowId === null &&
    openingPopupRequestId === null &&
    approvalPopupQueue.length > 0
  ) {
    const nextId = approvalPopupQueue.shift()!;
    const rec = registry.get(nextId);
    if (!rec) continue;
    try {
      await launchPopupForRequest(nextId);
      return;
    } catch (err) {
      registry.reject(
        nextId,
        ARC_PQ_ERROR_CODES.REQUEST_INVALIDATED,
        err instanceof Error ? err.message : "Failed to open approval popup",
      );
      await persistPendingSnapshot();
    }
  }
}

async function handleRequestFinished(internalRequestId: string): Promise<void> {
  const qIdx = approvalPopupQueue.indexOf(internalRequestId);
  if (qIdx >= 0) {
    approvalPopupQueue.splice(qIdx, 1);
  }
  for (const [winId, reqId] of popupRequestMap.entries()) {
    if (reqId === internalRequestId) {
      popupRequestMap.delete(winId);
      if (activePopupWindowId === winId) {
        activePopupWindowId = null;
      }
    }
  }
  await pumpApprovalPopupQueue();
}

async function handleInvalidatedRequests(invalidatedIds: string[]): Promise<void> {
  if (invalidatedIds.length === 0) return;
  const idSet = new Set(invalidatedIds);
  for (let i = approvalPopupQueue.length - 1; i >= 0; i--) {
    if (idSet.has(approvalPopupQueue[i]!)) {
      approvalPopupQueue.splice(i, 1);
    }
  }
  const staleWindowIds: number[] = [];
  for (const [winId, reqId] of popupRequestMap.entries()) {
    if (idSet.has(reqId)) {
      popupRequestMap.delete(winId);
      if (activePopupWindowId === winId) {
        activePopupWindowId = null;
      }
      staleWindowIds.push(winId);
    }
  }
  for (const winId of staleWindowIds) {
    if (typeof chrome.windows?.remove === "function") {
      await chrome.windows.remove(winId).catch(() => {});
    }
  }
  await pumpApprovalPopupQueue();
}

async function handleApprovalPopupClosed(windowId: number): Promise<void> {
  const mappedRequestId = popupRequestMap.get(windowId);
  popupRequestMap.delete(windowId);
  if (activePopupWindowId === windowId) {
    activePopupWindowId = null;
  }
  if (mappedRequestId) {
    const rec = registry.get(mappedRequestId);
    if (rec && !rec.inFlight) {
      registry.reject(
        mappedRequestId,
        ARC_PQ_ERROR_CODES.USER_REJECTED,
        "Approval popup closed by user",
      );
      await persistPendingSnapshot();
    }
  }
  await pumpApprovalPopupQueue();
}

function getVisibleAccounts(vault: VaultPlaintext): ArcPQAccount[] {
  const list = vault.settings.developerMode
    ? vault.keys
    : vault.keys.filter((k) => !k.isDevTestKey);
  return list.map(toPublicAccount);
}

function isTrustedUiSender(sender: chrome.runtime.MessageSender): boolean {
  if (sender.id !== chrome.runtime.id) return false;
  if (sender.frameId !== undefined && sender.frameId !== 0) return false;
  if (typeof sender.url !== "string" || sender.url.length === 0) return false;

  const extPrefix = chrome.runtime.getURL("");
  if (!extPrefix.endsWith("/") || !sender.url.startsWith(extPrefix)) return false;

  const extOrigin = extPrefix.slice(0, -1);
  if (sender.origin && sender.origin !== extOrigin) return false;

  // Extension action popups have sender.tab === undefined (`popup.html`).
  // Approval popup windows created via chrome.windows.create({ type: "popup" })
  // carry a top-level extension tab (`approve.html?requestId=...`).
  // Web content scripts NEVER have a chrome-extension://<our-id>/ sender.url.
  const relPath = sender.url.slice(extPrefix.length).split(/[?#]/, 1)[0];
  if (relPath === "popup.html") {
    return sender.tab === undefined;
  }
  if (relPath === "approve.html") {
    if (sender.tab !== undefined) {
      const approvePrefix = chrome.runtime.getURL("approve.html");
      if (typeof sender.tab.url === "string" && !sender.tab.url.startsWith(approvePrefix)) {
        return false;
      }
    }
    return true;
  }
  return false;
}

async function buildUiState() {
  const blob = await getVaultBlob();
  const passkeyWrap = await getPasskeyWrap();
  const perms = await getPermittedOrigins();
  const uiPrefs = await getUiPrefs();
  const pending = registry.list();
  return {
    hasVault: Boolean(blob),
    unlocked: Boolean(cachedVault),
    activeKeyId: cachedVault?.activeKeyId ?? null,
    accounts: cachedVault ? cachedVault.keys.map(toPublicAccount) : [],
    settings: cachedVault?.settings ?? { idleLockMinutes: 15, developerMode: false },
    passkeyMeta: toPublicPasskeyMeta(passkeyWrap),
    uiPrefs,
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
    const startGen = vaultGeneration;
    const passphrase = String(cmd.passphrase || "");
    const existing = await getVaultBlob();
    if (existing) throw new Error("Vault already exists");
    const salt = randomBytes(VAULT_SALT_BYTES);
    const derivedKey = await exportDerivedKeyBytes(passphrase, salt, VAULT_PBKDF2_ITERATIONS);
    try {
      const vault = createEmptyVaultPlaintext();
      const keypair = await callCryptoWorker<{ publicKeyHex: HexString; secretKeyHex: HexString }>({
        op: "keygen",
      });
      const pkBytes = hexToBytes(keypair.publicKeyHex, "pk");
      const skBytes = hexToBytes(keypair.secretKeyHex, "sk");
      let rec: VaultKeyRecord;
      try {
        rec = createKeyRecordFromRaw({
          label: String(cmd.initialLabel || "Primary Arc PQ Key"),
          publicKey: pkBytes,
          secretKey: skBytes,
          isDevTestKey: false,
        });
      } finally {
        zeroizeBytes(skBytes);
      }
      if (vaultGeneration !== startGen) {
        throw new Error("Vault state changed while initializing");
      }
      vault.keys.push(rec);
      vault.activeKeyId = rec.keyId;
      cachedVault = vault;
      cachedDerivedKey = derivedKey;
      cachedSalt = salt;
      cachedIterations = VAULT_PBKDF2_ITERATIONS;
      await persistEncryptedVault();
      return buildUiState();
    } catch (err) {
      if (cachedDerivedKey !== derivedKey) zeroizeBytes(derivedKey);
      if (cachedSalt !== salt) zeroizeBytes(salt);
      throw err;
    }
  }

  if (action === "UNLOCK_VAULT") {
    const startGen = vaultGeneration;
    const passphrase = String(cmd.passphrase || "");
    const blob = await getVaultBlob();
    if (!blob) throw new Error("No vault initialized");
    const opened = await decryptVaultWithKeyExport(blob, passphrase);
    if (vaultGeneration !== startGen) {
      zeroizeBytes(opened.rawKeyBytes);
      zeroizeBytes(opened.salt);
      throw new Error("Vault state changed while unlocking");
    }
    cachedVault = opened.plaintext;
    cachedDerivedKey = opened.rawKeyBytes;
    cachedSalt = opened.salt;
    cachedIterations = opened.iterations;
    await persistSessionUnlocked();
    return buildUiState();
  }

  if (action === "UNLOCK_VAULT_WITH_PASSKEY") {
    const startGen = vaultGeneration;
    const prfOutputHex = String(cmd.prfOutputHex || "");
    const blob = await getVaultBlob();
    if (!blob) throw new Error("No vault initialized");
    const wrap = await getPasskeyWrap();
    if (!wrap) throw new Error("Passkey unlock is not enabled for this vault");
    const prfBytes = hexToBytes(prfOutputHex, "prfOutputHex");
    let rawKeyBytes: Uint8Array | null = null;
    try {
      rawKeyBytes = await unwrapVaultKeyWithPrf(wrap, prfBytes);
    } finally {
      zeroizeBytes(prfBytes);
    }
    try {
      const opened = await decryptVaultWithRawKey(blob, rawKeyBytes);
      if (vaultGeneration !== startGen) {
        zeroizeBytes(opened.rawKeyBytes);
        zeroizeBytes(opened.salt);
        throw new Error("Vault state changed while unlocking");
      }
      cachedVault = opened.plaintext;
      cachedDerivedKey = opened.rawKeyBytes;
      cachedSalt = opened.salt;
      cachedIterations = opened.iterations;
      await persistSessionUnlocked();
      return buildUiState();
    } catch (err) {
      if (cachedDerivedKey !== rawKeyBytes) zeroizeBytes(rawKeyBytes);
      throw err;
    }
  }

  if (action === "LOCK_VAULT") {
    await lockVault("Vault manually locked");
    return buildUiState();
  }

  if (action === "RESET_VAULT") {
    vaultGeneration++;
    await lockVault("Vault reset");
    await closeOffscreenDocumentSafely();
    await chrome.storage.local.remove([
      STORAGE_VAULT_BLOB,
      STORAGE_PASSKEY_WRAP,
      STORAGE_PERMISSIONS,
      STORAGE_UI_PREFS,
    ]);
    return buildUiState();
  }

  // EXT-05: Allow viewing/rejecting pending requests while locked so approve.html can render unlock/reject UI.
  if (action === "GET_PENDING_REQUEST") {
    const requestId = String(cmd.requestId || "");
    const passkeyWrap = await getPasskeyWrap();
    return {
      request: registry.get(requestId),
      unlocked: Boolean(cachedVault),
      passkeyMeta: toPublicPasskeyMeta(passkeyWrap),
    };
  }

  if (action === "REJECT_REQUEST") {
    const requestId = String(cmd.requestId || "");
    registry.reject(requestId, ARC_PQ_ERROR_CODES.USER_REJECTED, "User rejected request");
    await handleRequestFinished(requestId);
    await persistPendingSnapshot();
    return { rejected: true };
  }

  if (action === "OPEN_PENDING_POPUP") {
    const requestId = String(cmd.requestId || "");
    const req = registry.get(requestId);
    if (!req) {
      throw new Error("Pending request no longer exists");
    }
    if (activePopupWindowId !== null) {
      if (typeof chrome.windows?.update === "function") {
        await chrome.windows.update(activePopupWindowId, { focused: true }).catch(() => {});
      }
      return { focusedExisting: true };
    }
    await openApprovalPopup(req);
    return { opened: true };
  }

  // All commands below require an unlocked vault
  if (!cachedVault) {
    throw new Error("Vault is locked");
  }
  await resetIdleLockAlarm(cachedVault.settings.idleLockMinutes);
  if (!cachedVault) {
    throw new Error("Vault is locked");
  }

  if (action === "ENABLE_PASSKEY_UNLOCK") {
    if (!cachedDerivedKey) {
      throw new Error("Vault encryption key unavailable; unlock with passphrase first");
    }
    const credentialIdB64 = String(cmd.credentialIdB64 || "");
    const prfSaltB64 = String(cmd.prfSaltB64 || "");
    const prfOutputHex = String(cmd.prfOutputHex || "");
    const label = typeof cmd.label === "string" ? cmd.label : "Device Passkey";
    const prfBytes = hexToBytes(prfOutputHex, "prfOutputHex");
    try {
      const wrapped = await wrapVaultKeyWithPrf({
        vaultRawKeyBytes: cachedDerivedKey,
        prfOutputBytes: prfBytes,
        credentialIdB64,
        prfSaltB64,
        label,
      });
      await chrome.storage.local.set({ [STORAGE_PASSKEY_WRAP]: wrapped });
      return buildUiState();
    } finally {
      zeroizeBytes(prfBytes);
    }
  }

  if (action === "DISABLE_PASSKEY_UNLOCK") {
    await chrome.storage.local.remove([STORAGE_PASSKEY_WRAP]);
    return buildUiState();
  }

  if (action === "GENERATE_KEY") {
    const startGen = vaultGeneration;
    const rawAlg = cmd.algorithm === undefined ? "SLH-DSA-SHA2-128s" : cmd.algorithm;
    if (!isPQAlgorithmId(rawAlg)) {
      throw new Error(`Unsupported PQ algorithm: ${String(rawAlg)}`);
    }
    const algorithm: PQAlgorithmId = rawAlg;
    const label = String(cmd.label || `Arc PQ Key #${cachedVault.keys.length + 1}`);
    const keypair = await callCryptoWorker<{ publicKeyHex: HexString; secretKeyHex: HexString }>({
      op: "keygen",
      algorithm,
    });
    const pkBytes = hexToBytes(keypair.publicKeyHex, "pk");
    const skBytes = hexToBytes(keypair.secretKeyHex, "sk");
    let rec: VaultKeyRecord;
    try {
      rec = createKeyRecordFromRaw({
        label,
        algorithm,
        publicKey: pkBytes,
        secretKey: skBytes,
        isDevTestKey: false,
      });
    } finally {
      zeroizeBytes(skBytes);
    }
    if (vaultGeneration !== startGen || !cachedVault) {
      throw new Error("Vault locked while generating key");
    }
    cachedVault.keys.push(rec);
    cachedVault.activeKeyId = rec.keyId;
    await persistEncryptedVault();
    return buildUiState();
  }

  if (action === "IMPORT_DEV_SEED_KEY") {
    const startGen = vaultGeneration;
    if (!cachedVault.settings.developerMode) {
      throw new Error("Enable Developer Mode before deriving deterministic test-seed keys");
    }
    const label = String(cmd.label || "DEV TEST SEED KEY");
    const seed48Hex = String(cmd.seed48Hex || "").trim();
    const keypair = await callCryptoWorker<{ publicKeyHex: HexString; secretKeyHex: HexString }>({
      op: "keygen",
      seed48Hex,
    });
    const pkBytes = hexToBytes(keypair.publicKeyHex, "pk");
    const skBytes = hexToBytes(keypair.secretKeyHex, "sk");
    let rec: VaultKeyRecord;
    try {
      rec = createKeyRecordFromRaw({
        label,
        publicKey: pkBytes,
        secretKey: skBytes,
        isDevTestKey: true,
      });
    } finally {
      zeroizeBytes(skBytes);
    }
    if (vaultGeneration !== startGen || !cachedVault || !cachedVault.settings.developerMode) {
      throw new Error("Vault locked or Developer Mode disabled while deriving test-seed key");
    }
    cachedVault.keys.push(rec);
    cachedVault.activeKeyId = rec.keyId;
    await persistEncryptedVault();
    return buildUiState();
  }

  if (action === "SET_ACTIVE_KEY") {
    const keyId = String(cmd.keyId || "");
    const match = cachedVault.keys.find((k) => k.keyId === keyId);
    if (!match) throw new Error("Unknown keyId");
    if (match.isDevTestKey && !cachedVault.settings.developerMode) {
      throw new Error("Enable Developer Mode before activating a deterministic test-seed key");
    }
    cachedVault.activeKeyId = match.keyId;
    await persistEncryptedVault();
    return buildUiState();
  }

  if (action === "UPDATE_SETTINGS") {
    let disabledDevMode = false;
    if (typeof cmd.developerMode === "boolean") {
      if (cmd.developerMode === false) {
        disabledDevMode = true;
      }
      cachedVault.settings.developerMode = cmd.developerMode;
    }
    if (typeof cmd.idleLockMinutes === "number" && Number.isFinite(cmd.idleLockMinutes)) {
      cachedVault.settings.idleLockMinutes = Math.max(1, Math.min(120, Math.round(cmd.idleLockMinutes)));
    }
    // EXT-03: Disabling Developer Mode immediately rejects pending raw/dev-key requests and switches activeKeyId off dev keys.
    if (disabledDevMode) {
      const invalidated = registry.invalidateDeveloperModeRequests(
        "Developer Mode disabled; pending raw/dev-key requests rejected",
      );
      if (invalidated.length > 0) {
        await handleInvalidatedRequests(invalidated);
        await persistPendingSnapshot();
      }
      const activeKey = cachedVault.keys.find((k) => k.keyId === cachedVault!.activeKeyId);
      if (activeKey?.isDevTestKey) {
        const firstNonDev = cachedVault.keys.find((k) => !k.isDevTestKey);
        cachedVault.activeKeyId = firstNonDev ? firstNonDev.keyId : null;
      }
    }
    await persistEncryptedVault();
    return buildUiState();
  }

  if (action === "REVOKE_ORIGIN") {
    const origin = String(cmd.origin || "");
    await revokeOrigin(origin);
    const invalidated = registry.invalidateByOrigin(origin, "Permission revoked by user");
    if (invalidated.length > 0) {
      await handleInvalidatedRequests(invalidated);
    }
    await persistPendingSnapshot();
    return buildUiState();
  }

  if (action === "PLAYGROUND_SIGN_AND_VERIFY") {
    const keyId = String(cmd.keyId || cachedVault.activeKeyId || "");
    const keyRec = cachedVault.keys.find((k) => k.keyId === keyId);
    if (!keyRec) throw new Error("No active key selected");
    const spec = getPQAlgorithmSpec(keyRec.algorithm);
    const messageHex = String(cmd.messageHex || "0x") as HexString;
    const hedging = cmd.hedging === "deterministic" ? "deterministic" : "hedged";
    const verifyLive = Boolean(cmd.verifyLive) && spec.onChainStatus === "live";

    const signed = await callCryptoWorker<{ signatureHex: HexString; durationMs: number }>({
      op: "sign",
      algorithm: keyRec.algorithm,
      secretKeyHex: keyRec.secretKeyHex,
      messageHex,
      hedging,
    });

    const localVerify = await callCryptoWorker<{ valid: boolean; durationMs: number }>({
      op: "verify",
      algorithm: keyRec.algorithm,
      publicKeyHex: keyRec.publicKeyHex,
      messageHex,
      signatureHex: signed.signatureHex,
    });

    const calldata =
      keyRec.algorithm === "SLH-DSA-SHA2-128s"
        ? encodeVerifySlhDsaCalldata(
            keyRec.publicKeyHex,
            messageHex,
            signed.signatureHex,
          )
        : null;

    let liveVerify = null;
    if (verifyLive && keyRec.algorithm === "SLH-DSA-SHA2-128s") {
      liveVerify = await verifyOnArcPrecompile({
        publicKey: keyRec.publicKeyHex,
        message: messageHex,
        signature: signed.signatureHex,
      });
    }

    return {
      algorithm: keyRec.algorithm,
      publicKey: keyRec.publicKeyHex,
      isDevTestKey: keyRec.isDevTestKey,
      messageHex,
      signatureHex: signed.signatureHex,
      calldataHex: calldata ? bytesToHex(calldata) : null,
      calldataBytes: calldata ? calldata.length : 0,
      signDurationMs: signed.durationMs,
      localVerify,
      liveVerify,
    };
  }

  if (action === "SET_UI_PREFS") {
    await saveUiPrefs({
      ...(cmd.registryTarget === "arc" || cmd.registryTarget === "achswap"
        ? { registryTarget: cmd.registryTarget }
        : {}),
      ...(typeof cmd.evmAddress === "string" ? { evmAddress: cmd.evmAddress } : {}),
    });
    return buildUiState();
  }

  if (action === "SIGN_REGISTRY_DIGEST") {
    const startGen = vaultGeneration;
    const keyId = String(cmd.keyId || cachedVault.activeKeyId || "");
    const keyRec = cachedVault.keys.find((k) => k.keyId === keyId);
    if (!keyRec) throw new Error("No active key selected");
    if (keyRec.isDevTestKey) {
      throw new Error("Refusing to sign a mainnet registry transaction with a deterministic DEV TEST KEY");
    }
    if (keyRec.algorithm !== "SLH-DSA-SHA2-128s") {
      throw new Error(
        `Arc Mainnet on-chain registries currently require SLH-DSA-SHA2-128s (active key is ${keyRec.algorithm}). Switch to an SLH-DSA-SHA2-128s key first.`,
      );
    }
    const digestHex = String(cmd.digestHex || "");
    if (!DIGEST_32B_RE.test(digestHex)) {
      throw new Error("digestHex must be a 32-byte 0x-prefixed hex digest");
    }

    const signed = await callCryptoWorker<{ signatureHex: HexString; durationMs: number }>({
      op: "sign",
      algorithm: keyRec.algorithm,
      secretKeyHex: keyRec.secretKeyHex,
      messageHex: digestHex,
      hedging: "hedged",
    });

    if (vaultGeneration !== startGen || !cachedVault) {
      throw new Error("Vault locked while signing registry digest");
    }

    const localVerify = await callCryptoWorker<{ valid: boolean; durationMs: number }>({
      op: "verify",
      algorithm: keyRec.algorithm,
      publicKeyHex: keyRec.publicKeyHex,
      messageHex: digestHex,
      signatureHex: signed.signatureHex,
    });

    if (!localVerify.valid) {
      throw new Error("Local SLH-DSA-SHA2-128s self-verification failed");
    }

    return {
      publicKey: keyRec.publicKeyHex,
      digestHex: digestHex.toLowerCase() as HexString,
      signatureHex: signed.signatureHex,
      signDurationMs: signed.durationMs,
      localVerifyMs: localVerify.durationMs,
    };
  }

  if (action === "APPROVE_REQUEST") {
    const internalRequestId = String(cmd.requestId || "");
    const blindAck = Boolean(cmd.blindSignAcknowledged);
    const req = registry.get(internalRequestId);
    if (!req) {
      throw new Error("Request expired, already resolved, or invalidated by tab navigation");
    }
    if (req.inFlight) {
      throw new Error("Approval is already in progress for this request");
    }
    if (!registry.hasLiveResolver(internalRequestId)) {
      registry.reject(
        internalRequestId,
        ARC_PQ_ERROR_CODES.REQUEST_INVALIDATED,
        "Service worker restarted before approval; please retry from the page",
      );
      await handleRequestFinished(internalRequestId);
      await persistPendingSnapshot();
      throw new Error("Extension service worker restarted before approval. Please retry the request from the page.");
    }

    const payload = req.payload;
    if (payload.kind === "signRaw" && !blindAck) {
      throw new Error("Explicit blind-signing acknowledgement is required");
    }

    if (payload.kind === "connect") {
      const marked = registry.markInFlight(internalRequestId);
      if (!marked || marked !== req) {
        throw new Error("Approval is already in progress or request expired");
      }
      const startGen = vaultGeneration;
      await grantOrigin(req.origin);
      if (
        vaultGeneration !== startGen ||
        cachedVault === null ||
        registry.get(internalRequestId) !== req
      ) {
        await revokeOrigin(req.origin).catch(() => {});
        throw new Error("Vault locked or request invalidated during connection approval");
      }
      const result = {
        origin: req.origin,
        accounts: getVisibleAccounts(cachedVault),
      };
      const resolved = registry.resolve(internalRequestId, result, req.origin, req);
      if (!resolved) {
        await revokeOrigin(req.origin).catch(() => {});
        throw new Error("Request invalidated before connection approval could complete");
      }
      await handleRequestFinished(internalRequestId);
      await persistPendingSnapshot();
      return { approved: true, result };
    }

    const keyRec = cachedVault.keys.find((k) => k.keyId === payload.keyId);
    if (!keyRec) {
      registry.reject(internalRequestId, ARC_PQ_ERROR_CODES.VAULT_LOCKED, "Signing key no longer exists");
      await handleRequestFinished(internalRequestId);
      await persistPendingSnapshot();
      throw new Error("Signing key no longer exists");
    }

    // EXT-03: Enforce Developer Mode BEFORE signing for signRaw and dev test keys.
    if ((payload.kind === "signRaw" || keyRec.isDevTestKey) && !cachedVault.settings.developerMode) {
      registry.reject(
        internalRequestId,
        ARC_PQ_ERROR_CODES.BLIND_SIGNING_DISABLED,
        "Developer Mode is disabled",
      );
      await handleRequestFinished(internalRequestId);
      await persistPendingSnapshot();
      throw new Error("Developer Mode is disabled");
    }

    // EXT-01: Mark inFlight synchronously BEFORE any await to reject duplicate APPROVE_REQUEST calls.
    const marked = registry.markInFlight(internalRequestId);
    if (!marked || marked !== req) {
      throw new Error("Approval is already in progress or request expired");
    }
    const startGen = vaultGeneration;

    const permsBefore = await getPermittedOrigins();
    if (!permsBefore[req.origin]) {
      if (registry.get(internalRequestId) === req) {
        registry.reject(
          internalRequestId,
          ARC_PQ_ERROR_CODES.UNAUTHORIZED,
          "Origin permission was revoked",
        );
        await handleRequestFinished(internalRequestId);
        await persistPendingSnapshot();
      }
      throw new Error("Origin permission was revoked");
    }
    if (
      vaultGeneration !== startGen ||
      cachedVault === null ||
      registry.get(internalRequestId) !== req
    ) {
      throw new Error("Vault locked or request invalidated before signing");
    }
    if ((payload.kind === "signRaw" || keyRec.isDevTestKey) && !cachedVault.settings.developerMode) {
      registry.reject(
        internalRequestId,
        ARC_PQ_ERROR_CODES.BLIND_SIGNING_DISABLED,
        "Developer Mode was disabled before signing",
      );
      await handleRequestFinished(internalRequestId);
      await persistPendingSnapshot();
      throw new Error("Developer Mode was disabled before signing");
    }

    const messageHex =
      payload.kind === "signStructured" || payload.kind === "signTypedData"
        ? payload.computedDigestHex
        : payload.messageHex;

    const algSpec = getPQAlgorithmSpec(keyRec.algorithm);
    let signed: { signatureHex: HexString; durationMs: number };
    try {
      signed = await callCryptoWorker<{ signatureHex: HexString; durationMs: number }>({
        op: "sign",
        algorithm: keyRec.algorithm,
        secretKeyHex: keyRec.secretKeyHex,
        messageHex,
        hedging: payload.hedging,
      });
    } catch (err) {
      if (registry.get(internalRequestId) === req) {
        registry.reject(
          internalRequestId,
          ARC_PQ_ERROR_CODES.REQUEST_INVALIDATED,
          err instanceof Error ? err.message : "Offscreen signing worker failed",
        );
        await handleRequestFinished(internalRequestId);
        await persistPendingSnapshot();
      }
      throw err;
    }

    // EXT-01 & EXT-03: Strict post-sign revalidation after offscreen signing across ALL security invariants.
    const permsAfter = await getPermittedOrigins();
    const originStillPermitted = Boolean(permsAfter[req.origin]);
    const stillSameRecord = registry.get(internalRequestId) === req;
    const devModeStillAllowed =
      !(payload.kind === "signRaw" || keyRec.isDevTestKey) ||
      Boolean(cachedVault?.settings.developerMode);

    if (
      vaultGeneration !== startGen ||
      cachedVault === null ||
      !stillSameRecord ||
      !originStillPermitted ||
      !devModeStillAllowed
    ) {
      // Discard signature without calling registry.resolve(...)
      if (stillSameRecord) {
        const rejectCode = !originStillPermitted
          ? ARC_PQ_ERROR_CODES.UNAUTHORIZED
          : !devModeStillAllowed
            ? ARC_PQ_ERROR_CODES.BLIND_SIGNING_DISABLED
            : ARC_PQ_ERROR_CODES.REQUEST_INVALIDATED;
        registry.reject(
          internalRequestId,
          rejectCode,
          "Approval state changed while signing; signature discarded",
        );
        await handleRequestFinished(internalRequestId);
        await persistPendingSnapshot();
      }
      throw new Error("Approval state changed while signing; signature discarded");
    }

    const calldataHex: HexString | null =
      keyRec.algorithm === "SLH-DSA-SHA2-128s"
        ? bytesToHex(
            encodeVerifySlhDsaCalldata(
              keyRec.publicKeyHex,
              messageHex,
              signed.signatureHex,
            ),
          )
        : null;
    const precompileAddr = algSpec.precompile ? algSpec.precompile.address : null;
    const precompileSel = algSpec.precompile ? algSpec.precompile.selector : null;

    const result =
      payload.kind === "signStructured"
        ? {
            algorithm: algSpec.id,
            framing: algSpec.framing,
            publicKey: keyRec.publicKeyHex,
            digest: payload.computedDigestHex,
            signature: signed.signatureHex,
            calldata: calldataHex,
            precompile: precompileAddr,
            selector: precompileSel,
            isDevTestKey: keyRec.isDevTestKey,
          }
        : payload.kind === "signTypedData"
          ? {
              algorithm: algSpec.id,
              framing: algSpec.framing,
              publicKey: keyRec.publicKeyHex,
              primaryType: payload.primaryType,
              domainSeparator: payload.domainSeparatorHex,
              structHash: payload.structHashHex,
              digest: payload.computedDigestHex,
              signature: signed.signatureHex,
              calldata: calldataHex,
              precompile: precompileAddr,
              selector: precompileSel,
              isDevTestKey: keyRec.isDevTestKey,
            }
          : {
              algorithm: algSpec.id,
              framing: algSpec.framing,
              publicKey: keyRec.publicKeyHex,
              messageHex: payload.messageHex,
              signature: signed.signatureHex,
              calldata: calldataHex,
              precompile: precompileAddr,
              selector: precompileSel,
              isDevTestKey: keyRec.isDevTestKey,
            };

    const resolved = registry.resolve(internalRequestId, result, req.origin, req);
    if (!resolved) {
      throw new Error("Request invalidated before signature delivery; signature discarded");
    }
    await handleRequestFinished(internalRequestId);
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
    vaultGeneration++;
    void (async () => {
      await ensureInitialized();
      await lockVault("Vault locked after idle timeout");
    })();
  }
});

chrome.tabs.onRemoved.addListener((tabId) => {
  void (async () => {
    await ensureInitialized();
    const invalidated = registry.invalidateByTab(tabId, "Originating tab closed");
    if (invalidated.length > 0) {
      await handleInvalidatedRequests(invalidated);
      await persistPendingSnapshot();
    }
  })();
});

chrome.tabs.onUpdated.addListener((tabId, changeInfo) => {
  if (changeInfo.status === "loading" || changeInfo.url) {
    void (async () => {
      await ensureInitialized();
      const invalidated = registry.invalidateByTab(
        tabId,
        "Originating tab navigated before approval",
      );
      if (invalidated.length > 0) {
        await handleInvalidatedRequests(invalidated);
        await persistPendingSnapshot();
      }
    })();
  }
});

chrome.windows.onRemoved.addListener((windowId) => {
  void (async () => {
    await ensureInitialized();
    await handleApprovalPopupClosed(windowId);
  })();
});

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (!message || typeof message !== "object") return false;

  if (message.type === "ARC_PQ_PAGE_RPC") {
    const pageRequestId = typeof message.requestId === "string" ? message.requestId : "";
    const internalRequestId = crypto.randomUUID();
    void (async () => {
      try {
        await ensureInitialized();
        const result = await handlePageRpcRequest({
          internalRequestId,
          method: String(message.method || ""),
          params: message.params,
          sender,
          registry,
          host: {
            getUnlockedVault: () => cachedVault,
            hasInitializedVault,
            getPermittedOrigins,
            revokeOrigin,
            openApprovalPopup,
            onPendingChanged: persistPendingSnapshot,
          },
        });
        sendResponse({ ok: true, requestId: pageRequestId, result });
      } catch (err) {
        if (err instanceof ArcPQRpcError) {
          sendResponse({
            ok: false,
            requestId: pageRequestId,
            error: { code: err.code, message: err.message },
          });
        } else {
          sendResponse({
            ok: false,
            requestId: pageRequestId,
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
    if (message.action === "LOCK_VAULT" || message.action === "RESET_VAULT") {
      vaultGeneration++;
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
