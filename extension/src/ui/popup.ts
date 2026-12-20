/**
 * Arc PQ Signer — Main Extension Popup UI
 *
 * Strictly zero innerHTML on any data (DOM node builders + textContent + createElementNS SVG only).
 * Strict MV3 CSP compliant (zero inline scripts, zero inline styles, zero remote assets).
 */

import {
  ACHSWAP_PQ_KEY_REGISTRY_ARC_MAINNET,
  ACHSWAP_PQ_PURPOSE_ATTEST,
  ACHSWAP_PQ_PURPOSE_REGISTER_POP,
  ARC_MAINNET_CHAIN_ID,
  ARC_PQ_PRECOMPILE_ADDRESS,
  ARC_PQ_VERIFY_SELECTOR,
  CIRCLE_PQ_REGISTRY_MAINNET,
  CIRCLE_PQ_SCHEME_SLH_DSA_SHA2_128S,
  SUPPORTED_PQ_ALGORITHM_IDS,
  buildAchSwapAttestTx,
  buildAchSwapRegisterKeyTx,
  buildCirclePQRegistryRegisterTx,
  bytesToHex,
  computeAchSwapAttestPayloadHash,
  computeAchSwapRegisterPayloadHash,
  computeArcPQDigestV1,
  computeEip712Digest,
  encodeCirclePQRegistryRevokeCalldata,
  getPQAlgorithmSpec,
  keccak256Utf8,
  readAchSwapPQRegistryOnArc,
  readCirclePQRegistryOnArc,
  simulateCallOnArc,
  type AchSwapPQRegistryStatus,
  type ArcPQAccount,
  type ArcPQRegistryTarget,
  type ArcRpcSimulationResult,
  type CirclePQRegistryStatus,
  type HexString,
  type PQAlgorithmId,
} from "../../../sdk/src/index.js";
import { assertPasskeyPrf, enrollPasskeyPrf, isWebAuthnAvailable } from "../core/webauthn-prf.js";
import { createAchSwapMark, createBrandEmblem, createIcon } from "./icons.js";

type PasskeyMeta =
  | { readonly enabled: false }
  | {
      readonly enabled: true;
      readonly credentialIdB64: string;
      readonly prfSaltB64: string;
      readonly createdAt: string;
      readonly label: string;
    };

interface UiPrefs {
  registryTarget: ArcPQRegistryTarget;
  evmAddress: string;
}

interface UiState {
  hasVault: boolean;
  unlocked: boolean;
  activeKeyId: string | null;
  accounts: ArcPQAccount[];
  settings: { idleLockMinutes: number; developerMode: boolean };
  passkeyMeta?: PasskeyMeta;
  uiPrefs?: UiPrefs;
  permissions: Array<{ origin: string; connectedAt: string }>;
  pendingRequests: Array<{ requestId: string; origin: string; payload: { kind: string } }>;
}

interface PlaygroundResult {
  algorithm: PQAlgorithmId;
  publicKey: HexString;
  isDevTestKey: boolean;
  messageHex: HexString;
  signatureHex: HexString;
  calldataHex: HexString | null;
  calldataBytes: number;
  signDurationMs: number;
  localVerify: { valid: boolean; durationMs: number };
  liveVerify: {
    verified: boolean;
    mode: string;
    isOnChainAttestation: false;
    precompile: string;
    selector: string;
    calldataBytes: number;
    revertReason?: string;
  } | null;
}

interface BuiltRegistryTx {
  registryTarget: ArcPQRegistryTarget;
  actionLabel: string;
  to: HexString;
  data: HexString;
  dataBytes: number;
  revokeData?: HexString;
  signatureHex?: HexString;
  digestHex?: HexString;
  signDurationMs?: number;
  simulation: ArcRpcSimulationResult | null;
  note?: string;
}

const PHASE0_DEMO_SEED_48 =
  "0x2a3b4c5d6e7f90a1b2c3d4e5f60718293a4b5c6d7e8fa0b1c2d3e4f5061728394a5b6c7d8e9fb0c1d2e3f40516273849";
const EVM_ADDRESS_RE = /^0x[0-9a-fA-F]{40}$/;
const SIM_FALLBACK_FROM = "0x000000000000000000000000000000000000dEaD" as HexString;

let state: UiState | null = null;
let activeTab: "keys" | "register" | "verify" | "settings" = "keys";
let registryTarget: ArcPQRegistryTarget = "arc";
let achSwapMode: "registerKey" | "attest" = "registerKey";
let evmAddressDraft = "";
let attestStatementDraft = "Post-quantum verified on Arc Mainnet";
let circleStatus: CirclePQRegistryStatus | null = null;
let achSwapStatus: AchSwapPQRegistryStatus | null = null;
let builtRegistryTx: BuiltRegistryTx | null = null;
let statusMsg: { text: string; tone: "info" | "error" | "ok" } | null = null;
let busyText: string | null = null;
let playgroundResult: PlaygroundResult | null = null;
let resetArmed = false;
let newKeyAlgorithmDraft: PQAlgorithmId = "SLH-DSA-SHA2-128s";

function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  attrs?: Record<string, string | boolean>,
  ...children: Array<Node | string | null | undefined>
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  if (attrs) {
    for (const [k, v] of Object.entries(attrs)) {
      if (v === false) continue;
      if (v === true) node.setAttribute(k, "");
      else node.setAttribute(k, v);
    }
  }
  for (const child of children) {
    if (child === null || child === undefined) continue;
    node.appendChild(typeof child === "string" ? document.createTextNode(child) : child);
  }
  return node;
}

function shortHex(hex: string, head = 10, tail = 8): string {
  if (hex.length <= head + tail + 3) return hex;
  return `${hex.slice(0, head)}…${hex.slice(-tail)}`;
}

function getActiveAccount(): ArcPQAccount | null {
  if (!state || state.accounts.length === 0) return null;
  return state.accounts.find((a) => a.keyId === state?.activeKeyId) ?? state.accounts[0] ?? null;
}

async function sendUiCmd<T = UiState>(action: string, extra: Record<string, unknown> = {}): Promise<T> {
  const resp = (await chrome.runtime.sendMessage({
    type: "ARC_PQ_UI_CMD",
    action,
    ...extra,
  })) as { ok: boolean; result?: T; error?: string } | undefined;
  if (!resp || !resp.ok) {
    const errMsg = resp?.error || "Extension background error";
    if (errMsg.startsWith("Unknown UI command:")) {
      throw new Error(
        "Background service worker is still on an older build — click Reload (↻) on Arc PQ Signer in chrome://extensions and retry.",
      );
    }
    throw new Error(errMsg);
  }
  return resp.result as T;
}

function setStatus(text: string | null, tone: "info" | "error" | "ok" = "info") {
  statusMsg = text ? { text, tone } : null;
  render();
}

async function copyText(text: string, label: string) {
  await navigator.clipboard.writeText(text);
  setStatus(`Copied ${label}`, "ok");
}

function syncPrefsFromState(nextState: UiState) {
  if (nextState.uiPrefs) {
    registryTarget = nextState.uiPrefs.registryTarget === "achswap" ? "achswap" : "arc";
    if (!evmAddressDraft && nextState.uiPrefs.evmAddress) {
      evmAddressDraft = nextState.uiPrefs.evmAddress;
    }
  }
}

async function persistPrefs(patch: Partial<UiPrefs>) {
  try {
    state = await sendUiCmd<UiState>("SET_UI_PREFS", patch as Record<string, unknown>);
  } catch {
    // Non-fatal UI convenience save
  }
}

function buildHeader(): HTMLElement {
  const lockBtn = state?.unlocked
    ? el("button", { class: "btn btn-ghost btn-sm", type: "button", title: "Lock vault" }, createIcon("lock", 12), "Lock")
    : null;
  if (lockBtn) {
    lockBtn.addEventListener("click", async () => {
      try {
        state = await sendUiCmd<UiState>("LOCK_VAULT");
        playgroundResult = null;
        builtRegistryTx = null;
        circleStatus = null;
        achSwapStatus = null;
        setStatus("Vault locked", "info");
      } catch (e) {
        setStatus(e instanceof Error ? e.message : "Lock failed", "error");
      }
    });
  }

  return el(
    "div",
    { class: "header" },
    el(
      "div",
      { class: "brand-lockup" },
      createBrandEmblem(34),
      el(
        "div",
        { class: "brand-meta" },
        el(
          "div",
          { class: "brand-title-row" },
          el("span", { class: "brand-title" }, "Arc PQ Signer"),
          el("span", { class: "pill pill-cyan" }, "FIPS 205"),
          state?.settings.developerMode ? el("span", { class: "pill pill-danger" }, "Dev") : null,
        ),
        el(
          "div",
          { class: "brand-sub" },
          el("span", {}, "by AchSwap · Arc Mainnet (5042)"),
        ),
      ),
    ),
    el("div", { class: "header-actions" }, lockBtn),
  );
}

function buildInitView(): HTMLElement {
  const passInput = el("input", {
    type: "password",
    placeholder: "Minimum 10 characters",
    autocomplete: "new-password",
  });
  const confirmInput = el("input", {
    type: "password",
    placeholder: "Repeat passphrase",
    autocomplete: "new-password",
  });
  const labelInput = el("input", {
    type: "text",
    value: "Primary Arc PQ Key",
  });
  const submitBtn = el(
    "button",
    { class: "btn btn-primary btn-block", type: "submit" },
    createIcon("spark", 14),
    "Create Encrypted Vault & First Key",
  );

  const form = el(
    "form",
    { class: "card card-hero" },
    el("div", { class: "section-title" }, createIcon("shield", 13), "Initialize Non-Custodial Vault"),
    el(
      "div",
      { class: "muted" },
      "Generates a local NIST FIPS 205 SLH-DSA-SHA2-128s key encrypted with PBKDF2-SHA-256 (600,000 iterations) + AES-256-GCM. Keys never leave this extension.",
    ),
    el("label", { class: "field" }, "Initial Key Label", labelInput),
    el("label", { class: "field" }, "Vault Passphrase (min 10 chars)", passInput),
    el("label", { class: "field" }, "Confirm Passphrase", confirmInput),
    submitBtn,
  );

  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    if (passInput.value.length < 10) {
      setStatus("Passphrase must be at least 10 characters", "error");
      return;
    }
    if (passInput.value !== confirmInput.value) {
      setStatus("Passphrases do not match", "error");
      return;
    }
    busyText = "Deriving AES-256-GCM key & generating SLH-DSA-SHA2-128s keypair (~0.3s)...";
    render();
    try {
      state = await sendUiCmd<UiState>("INIT_VAULT", {
        passphrase: passInput.value,
        initialLabel: labelInput.value || "Primary Arc PQ Key",
      });
      syncPrefsFromState(state);
      busyText = null;
      setStatus("Encrypted vault created", "ok");
    } catch (e) {
      busyText = null;
      setStatus(e instanceof Error ? e.message : "Vault init failed", "error");
    }
  });

  return form;
}

function buildUnlockView(): HTMLElement {
  const wrap = el("div", { class: "stack" });
  const passkeyMeta = state?.passkeyMeta;
  if (passkeyMeta?.enabled && isWebAuthnAvailable()) {
    const passkeyBtn = el(
      "button",
      { class: "btn btn-cyan btn-block", type: "button", disabled: Boolean(busyText) },
      createIcon("shield", 14),
      `Unlock with Passkey (${passkeyMeta.label})`,
    );
    passkeyBtn.addEventListener("click", async () => {
      busyText = "Waiting for WebAuthn passkey verification...";
      render();
      try {
        const res = await assertPasskeyPrf(passkeyMeta.credentialIdB64, passkeyMeta.prfSaltB64);
        state = await sendUiCmd<UiState>("UNLOCK_VAULT_WITH_PASSKEY", {
          prfOutputHex: res.prfOutputHex,
        });
        syncPrefsFromState(state);
        busyText = null;
        setStatus("Vault unlocked with passkey", "ok");
      } catch (e) {
        busyText = null;
        setStatus(e instanceof Error ? e.message : "Passkey unlock failed", "error");
      }
    });
    wrap.appendChild(
      el(
        "div",
        { class: "card card-hero" },
        el("div", { class: "section-title" }, createIcon("shield", 13), "Passkey Unlock (WebAuthn PRF)"),
        el(
          "div",
          { class: "muted" },
          "Unlock your local vault with your enrolled passkey/biometric. Your passphrase below always remains active as recovery fallback.",
        ),
        passkeyBtn,
      ),
    );
  }

  const passInput = el("input", {
    type: "password",
    placeholder: "Enter vault passphrase",
    autocomplete: "current-password",
  });
  const form = el(
    "form",
    { class: passkeyMeta?.enabled ? "card" : "card card-hero" },
    el("div", { class: "section-title" }, createIcon("lock", 13), passkeyMeta?.enabled ? "Passphrase Fallback" : "Vault Locked"),
    el(
      "div",
      { class: "muted" },
      "Unlock locally to manage keys, register on Arc Official or AchSwap registries, approve dApp requests, or verify signatures.",
    ),
    el("label", { class: "field" }, "Passphrase", passInput),
    el("button", { class: "btn btn-primary btn-block", type: "submit" }, "Unlock Vault"),
  );

  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    busyText = "Unlocking vault (PBKDF2-600k)...";
    render();
    try {
      state = await sendUiCmd<UiState>("UNLOCK_VAULT", { passphrase: passInput.value });
      syncPrefsFromState(state);
      busyText = null;
      setStatus(null);
    } catch (e) {
      busyText = null;
      setStatus(e instanceof Error ? e.message : "Unlock failed", "error");
    }
  });

  wrap.appendChild(form);
  return wrap;
}

function buildKeysTab(): HTMLElement {
  const wrap = el("div", { class: "stack" });

  if (state && state.pendingRequests.length > 0) {
    const pendingCard = el(
      "div",
      { class: "card card-warn" },
      el("div", { class: "section-title" }, createIcon("alert", 13), `Pending Approvals (${state.pendingRequests.length})`),
    );
    for (const p of state.pendingRequests) {
      const openBtn = el("button", { class: "btn btn-sm btn-primary", type: "button" }, "Review");
      openBtn.addEventListener("click", () => {
        void sendUiCmd("OPEN_PENDING_POPUP", { requestId: p.requestId }).catch((e) => {
          setStatus(e instanceof Error ? e.message : "Failed to open approval popup", "error");
        });
      });
      pendingCard.appendChild(
        el(
          "div",
          { class: "row" },
          el("div", {}, el("div", {}, p.payload.kind), el("div", { class: "muted" }, p.origin)),
          openBtn,
        ),
      );
    }
    wrap.appendChild(pendingCard);
  }

  // Active Key Hero Card
  const activeAcct = getActiveAccount();
  if (activeAcct) {
    const activeAlg: PQAlgorithmId = activeAcct.algorithm ?? "SLH-DSA-SHA2-128s";
    const activeSpec = getPQAlgorithmSpec(activeAlg);
    const isArcLive = activeSpec.onChainStatus === "live";

    const copyPkBtn = el(
      "button",
      { class: "btn btn-sm", type: "button" },
      createIcon("copy", 12),
      `Copy ${activeSpec.publicKeyBytes.toLocaleString()}B Key`,
    );
    copyPkBtn.addEventListener("click", () =>
      void copyText(activeAcct.publicKey, `${activeSpec.publicKeyBytes}-byte ${activeAlg} public key`),
    );

    const goRegBtn = el(
      "button",
      { class: "btn btn-sm btn-primary", type: "button", disabled: !isArcLive },
      createIcon("layers", 12),
      isArcLive ? "Register On-Chain" : "Off-Chain Only",
      isArcLive ? createIcon("arrowRight", 12) : null,
    );
    goRegBtn.addEventListener("click", () => {
      activeTab = "register";
      render();
    });

    const goVerifyBtn = el("button", { class: "btn btn-sm btn-ghost", type: "button" }, createIcon("shield", 12), "Verify");
    goVerifyBtn.addEventListener("click", () => {
      activeTab = "verify";
      render();
    });

    const pkDisplay =
      activeAcct.publicKey.length > 74 ? shortHex(activeAcct.publicKey, 34, 24) : activeAcct.publicKey;

    wrap.appendChild(
      el(
        "div",
        { class: "card card-hero" },
        el(
          "div",
          { class: "row" },
          el("span", { class: "section-title" }, el("span", { class: "dot" }), "Active Post-Quantum Key"),
          el(
            "div",
            { class: "pills" },
            activeAcct.isDevTestKey
              ? el("span", { class: "pill pill-danger" }, "DEV TEST KEY")
              : isArcLive
                ? el("span", { class: "pill pill-ok" }, "SLH-DSA-128s · Arc Live")
                : el("span", { class: "pill pill-warn" }, `${activeAlg} · Off-chain`),
          ),
        ),
        el("div", { class: "hero-key-name" }, activeAcct.label),
        el("div", { class: "mono-well" }, pkDisplay),
        activeAcct.isDevTestKey
          ? el("div", { class: "muted" }, "Deterministic test-seed key — isolated for testing only. Never register on mainnet.")
          : !isArcLive
            ? el(
                "div",
                { class: "muted" },
                `Experimental ${activeSpec.fips} key (${activeSpec.publicKeyBytes.toLocaleString()}B pk / ${activeSpec.signatureBytes.toLocaleString()}B sig). Local & EIP-712 off-chain signing only; Arc 0x1800…0004 currently verifies SLH-DSA-SHA2-128s.`,
              )
            : null,
        el("div", { class: "row-wrap" }, goRegBtn, copyPkBtn, goVerifyBtn),
      ),
    );
  }

  // All Vault Keys + Add Random Key
  const listCard = el(
    "div",
    { class: "card" },
    el(
      "div",
      { class: "row" },
      el("span", { class: "section-title" }, createIcon("key", 12), `Vault Keys (${state?.accounts.length ?? 0})`),
      el("span", { class: "pill pill-muted" }, "AES-256-GCM"),
    ),
  );

  for (const acct of state?.accounts ?? []) {
    const isActive = acct.keyId === state?.activeKeyId;
    const acctAlg: PQAlgorithmId = acct.algorithm ?? "SLH-DSA-SHA2-128s";
    const acctSpec = getPQAlgorithmSpec(acctAlg);
    const item = el("div", { class: `key-item${isActive ? " active" : ""}` });

    const actions = el("div", { class: "row-wrap" });
    const copyBtn = el("button", { class: "btn btn-sm btn-ghost", type: "button" }, createIcon("copy", 11), "Copy");
    copyBtn.addEventListener("click", () =>
      void copyText(acct.publicKey, `${acctSpec.publicKeyBytes}-byte ${acctAlg} public key`),
    );
    actions.appendChild(copyBtn);

    if (!isActive) {
      const useBtn = el("button", { class: "btn btn-sm", type: "button" }, "Use Key");
      useBtn.addEventListener("click", async () => {
        try {
          state = await sendUiCmd<UiState>("SET_ACTIVE_KEY", { keyId: acct.keyId });
          builtRegistryTx = null;
          setStatus(`Active key: ${acct.label}`, "ok");
        } catch (e) {
          setStatus(e instanceof Error ? e.message : "Failed", "error");
        }
      });
      actions.appendChild(useBtn);
    }

    item.appendChild(
      el(
        "div",
        { class: "row" },
        el(
          "div",
          { class: "row-wrap" },
          el("strong", {}, acct.label),
          isActive ? el("span", { class: "pill pill-ok" }, "Active") : null,
          acctSpec.onChainStatus === "live"
            ? el("span", { class: "pill pill-cyan" }, "SLH-DSA")
            : el("span", { class: "pill pill-warn" }, `${acctAlg} · Off-chain`),
          acct.isDevTestKey ? el("span", { class: "pill pill-danger" }, "DEV TEST KEY") : null,
        ),
        actions,
      ),
    );
    item.appendChild(el("div", { class: "mono" }, shortHex(acct.publicKey, 18, 12)));
    listCard.appendChild(item);
  }

  const algSelect = el("select", {});
  for (const id of SUPPORTED_PQ_ALGORITHM_IDS) {
    const sp = getPQAlgorithmSpec(id);
    const opt = el(
      "option",
      { value: id, selected: id === newKeyAlgorithmDraft },
      sp.onChainStatus === "live"
        ? `${id} (Arc Live · ${sp.fips})`
        : `${id} (Off-chain Experimental · ${sp.fips})`,
    );
    algSelect.appendChild(opt);
  }
  algSelect.addEventListener("change", () => {
    newKeyAlgorithmDraft = algSelect.value as PQAlgorithmId;
  });

  const newLabel = el("input", { type: "text", placeholder: "New key label (optional)" });
  const genBtn = el("button", { class: "btn btn-sm btn-primary", type: "button" }, createIcon("plus", 13), "New Key");
  genBtn.addEventListener("click", async () => {
    const selectedAlg = newKeyAlgorithmDraft;
    busyText =
      selectedAlg === "SLH-DSA-SHA2-128s"
        ? "Generating random SLH-DSA-SHA2-128s key in worker (~0.2s)..."
        : `Generating random ${selectedAlg} key in worker (<50ms)...`;
    render();
    try {
      state = await sendUiCmd<UiState>("GENERATE_KEY", {
        algorithm: selectedAlg,
        label: newLabel.value.trim() || `${selectedAlg} Key #${(state?.accounts.length ?? 0) + 1}`,
      });
      builtRegistryTx = null;
      busyText = null;
      setStatus(`Generated new ${selectedAlg} key`, "ok");
    } catch (e) {
      busyText = null;
      setStatus(e instanceof Error ? e.message : "Keygen failed", "error");
    }
  });
  listCard.appendChild(el("div", { class: "divider" }));
  listCard.appendChild(el("label", { class: "field" }, "New Key Algorithm", algSelect));
  listCard.appendChild(el("div", { class: "input-row" }, newLabel, genBtn));
  wrap.appendChild(listCard);

  if (state?.settings.developerMode) {
    const seedInput = el("input", {
      type: "text",
      class: "input-mono",
      placeholder: "0x... (48 bytes / 96 hex chars)",
    });
    const fillVectorBtn = el("button", { class: "btn btn-sm", type: "button" }, "Load Phase 0 Seed");
    fillVectorBtn.addEventListener("click", () => {
      seedInput.value = PHASE0_DEMO_SEED_48;
    });
    const deriveBtn = el("button", { class: "btn btn-sm btn-danger", type: "button" }, "Derive Dev Test Key");
    deriveBtn.addEventListener("click", async () => {
      busyText = "Deriving deterministic test-seed key in worker...";
      render();
      try {
        state = await sendUiCmd<UiState>("IMPORT_DEV_SEED_KEY", {
          label: "DEV TEST SEED KEY",
          seed48Hex: seedInput.value.trim(),
        });
        builtRegistryTx = null;
        busyText = null;
        setStatus("Derived isolated DEV TEST KEY", "info");
      } catch (e) {
        busyText = null;
        setStatus(e instanceof Error ? e.message : "Dev seed derivation failed", "error");
      }
    });

    wrap.appendChild(
      el(
        "div",
        { class: "card card-danger" },
        el("div", { class: "section-title" }, "Developer Mode · Isolated Test Seed"),
        el(
          "div",
          { class: "muted" },
          "Deterministic seed keys are strictly isolated for test vectors and debugging. Never use them for real funds.",
        ),
        seedInput,
        el("div", { class: "row-wrap" }, fillVectorBtn, deriveBtn),
      ),
    );
  }

  return wrap;
}

async function checkSelectedRegistryOnChain(): Promise<void> {
  const addr = evmAddressDraft.trim();
  if (!EVM_ADDRESS_RE.test(addr)) {
    setStatus("Enter a valid 0x EVM address (40 hex chars) to check on-chain status", "error");
    return;
  }
  await persistPrefs({ evmAddress: addr, registryTarget });

  busyText =
    registryTarget === "arc"
      ? "Querying Arc Official PQRegistry (0x8782…2BD8) on Arc Mainnet..."
      : "Querying AchSwap AchPQKeyRegistry (0xd360…b5cf) on Arc Mainnet...";
  render();

  try {
    if (registryTarget === "arc") {
      circleStatus = await readCirclePQRegistryOnArc(addr as HexString);
      busyText = null;
      setStatus(
        circleStatus.latest && !circleStatus.latest.isRevocation
          ? `Arc Official: Registered (entry #${circleStatus.count.toString()})`
          : "Arc Official: Checked on-chain status",
        "ok",
      );
    } else {
      achSwapStatus = await readAchSwapPQRegistryOnArc(addr as HexString);
      const activeAcct = getActiveAccount();
      if (
        achSwapStatus.registered &&
        activeAcct &&
        achSwapStatus.activeKey === activeAcct.publicKey.toLowerCase()
      ) {
        achSwapMode = "attest";
      }
      busyText = null;
      setStatus(
        achSwapStatus.registered
          ? `AchSwap: Enrolled (Epoch ${achSwapStatus.keyEpoch.toString()} · Nonce ${achSwapStatus.nonce.toString()})`
          : "AchSwap: Checked on-chain status",
        "ok",
      );
    }
  } catch (e) {
    busyText = null;
    setStatus(e instanceof Error ? e.message : "Arc Mainnet RPC lookup failed", "error");
  }
}

async function buildAndSimulateArcOfficialTx(): Promise<void> {
  const activeAcct = getActiveAccount();
  if (!activeAcct) {
    setStatus("No active PQ key selected", "error");
    return;
  }
  if (activeAcct.isDevTestKey) {
    setStatus("Refused: Never register a deterministic DEV TEST KEY in Circle's mainnet PQRegistry", "error");
    return;
  }

  const trimmedAddr = evmAddressDraft.trim();
  const fromAddr = EVM_ADDRESS_RE.test(trimmedAddr) ? (trimmedAddr as HexString) : SIM_FALLBACK_FROM;
  if (EVM_ADDRESS_RE.test(trimmedAddr)) {
    await persistPrefs({ evmAddress: trimmedAddr, registryTarget: "arc" });
  }

  busyText = "Encoding Circle PQRegistry.register() & simulating on Arc Mainnet...";
  render();
  try {
    const tx = buildCirclePQRegistryRegisterTx(activeAcct.publicKey);
    const sim = await simulateCallOnArc({ to: tx.to, data: tx.data, from: fromAddr });
    builtRegistryTx = {
      registryTarget: "arc",
      actionLabel: "PQRegistry.register(SLH-DSA-SHA2-128s, pk32)",
      to: tx.to,
      data: tx.data,
      dataBytes: (tx.data.length - 2) / 2,
      revokeData: encodeCirclePQRegistryRevokeCalldata(),
      simulation: sim,
      note: "Send 0 USDC with this calldata from MetaMask / Rabby on Arc Mainnet (5042), Base (8453), or Ethereum — or use the Demo dApp / AchSwap Preferences for 1-click MetaMask send.",
    };
    busyText = null;
    setStatus(
      sim.ok
        ? `Arc Official calldata ready · Live simulation PASS${sim.estimatedGas ? ` (~${sim.estimatedGas.toString()} gas)` : ""}`
        : `Calldata encoded, simulation reverted: ${sim.error || "unknown error"}`,
      sim.ok ? "ok" : "error",
    );
  } catch (e) {
    busyText = null;
    setStatus(e instanceof Error ? e.message : "Failed to build Circle PQRegistry transaction", "error");
  }
}

async function buildAndSimulateAchSwapTx(): Promise<void> {
  const activeAcct = getActiveAccount();
  if (!activeAcct) {
    setStatus("No active PQ key selected", "error");
    return;
  }
  if (activeAcct.isDevTestKey) {
    setStatus("Refused: Never sign a mainnet AchPQKeyRegistry transaction with a deterministic DEV TEST KEY", "error");
    return;
  }

  const trimmedAddr = evmAddressDraft.trim();
  if (!EVM_ADDRESS_RE.test(trimmedAddr)) {
    setStatus("Enter your Arc 0x EVM address first — AchPQKeyRegistry cryptographically binds your address, nonce, and epoch", "error");
    return;
  }
  const account = trimmedAddr as HexString;
  await persistPrefs({ evmAddress: account, registryTarget: "achswap" });

  busyText = "Reading live nonce & epoch from AchPQKeyRegistry on Arc Mainnet...";
  render();

  try {
    const live = await readAchSwapPQRegistryOnArc(account);
    achSwapStatus = live;

    const deadline = BigInt(Math.floor(Date.now() / 1000) + 3600);

    if (achSwapMode === "registerKey") {
      if (live.registered) {
        busyText = null;
        if (live.activeKey === activeAcct.publicKey.toLowerCase()) {
          achSwapMode = "attest";
          setStatus(
            `Already enrolled with this key (Epoch ${live.keyEpoch.toString()}). Switched to On-Chain Attestation!`,
            "info",
          );
        } else {
          setStatus(
            `Address already has a different PQ key enrolled (Epoch ${live.keyEpoch.toString()}). Registration is one-time ECDSA.`,
            "error",
          );
        }
        return;
      }
      if (live.tombstoned) {
        busyText = null;
        setStatus("This address was permanently revoked on AchPQKeyRegistry (irrevocable PQ tombstone).", "error");
        return;
      }

      const payloadHash = computeAchSwapRegisterPayloadHash(account, activeAcct.publicKey);
      const nextEpoch = live.keyEpoch + 1n;
      const digest = computeArcPQDigestV1({
        chainId: ARC_MAINNET_CHAIN_ID,
        verifyingContract: ACHSWAP_PQ_KEY_REGISTRY_ARC_MAINNET,
        purpose: ACHSWAP_PQ_PURPOSE_REGISTER_POP,
        nonce: live.nonce.toString(),
        deadline: deadline.toString(),
        payloadHash,
        keyEpoch: nextEpoch.toString(),
      });

      busyText = "Signing 7,856-byte FIPS 205 Proof of Possession in worker (~1-2s)...";
      render();

      const signed = await sendUiCmd<{
        publicKey: HexString;
        digestHex: HexString;
        signatureHex: HexString;
        signDurationMs: number;
      }>("SIGN_REGISTRY_DIGEST", { keyId: activeAcct.keyId, digestHex: digest.digestHex });

      busyText = "Simulating registerKey() live through Arc 0x1800…0004 precompile...";
      render();

      const tx = buildAchSwapRegisterKeyTx(activeAcct.publicKey, deadline, signed.signatureHex);
      const sim = await simulateCallOnArc({ to: tx.to, data: tx.data, from: account });

      builtRegistryTx = {
        registryTarget: "achswap",
        actionLabel: "AchPQKeyRegistry.registerKey(pk, deadline, popSig)",
        to: tx.to,
        data: tx.data,
        dataBytes: (tx.data.length - 2) / 2,
        signatureHex: signed.signatureHex,
        digestHex: signed.digestHex,
        signDurationMs: signed.signDurationMs,
        simulation: sim,
        note: `Valid until ${new Date(Number(deadline) * 1000).toLocaleTimeString()} · Nonce ${live.nonce.toString()} · Epoch ${nextEpoch.toString()}. Send 0 USDC from ${shortHex(account, 8, 6)} on Arc Mainnet (5042).`,
      };
      busyText = null;
      setStatus(
        sim.ok
          ? `AchSwap registerKey() verified live via 0x1800…0004${sim.estimatedGas ? ` (~${sim.estimatedGas.toString()} gas)` : ""}`
          : `Simulation reverted: ${sim.error || "unknown error"}`,
        sim.ok ? "ok" : "error",
      );
    } else {
      // On-Chain Attestation (`attest`)
      const statement = attestStatementDraft.trim();
      if (!statement) {
        busyText = null;
        setStatus("Enter a short attestation statement to sign", "error");
        return;
      }
      if (!live.registered || !live.activeKey) {
        busyText = null;
        achSwapMode = "registerKey";
        setStatus("Enroll your PQ key on AchPQKeyRegistry first before posting an attestation", "error");
        return;
      }
      if (live.activeKey !== activeAcct.publicKey.toLowerCase()) {
        busyText = null;
        setStatus(
          `Active vault key (${shortHex(activeAcct.publicKey, 8, 6)}) does not match on-chain AchSwap key (${shortHex(live.activeKey, 8, 6)}). Switch active key on the Keys tab.`,
          "error",
        );
        return;
      }

      const userPayloadHash = keccak256Utf8(statement);
      const boundPayloadHash = computeAchSwapAttestPayloadHash(account, activeAcct.publicKey, userPayloadHash);
      const digest = computeArcPQDigestV1({
        chainId: ARC_MAINNET_CHAIN_ID,
        verifyingContract: ACHSWAP_PQ_KEY_REGISTRY_ARC_MAINNET,
        purpose: ACHSWAP_PQ_PURPOSE_ATTEST,
        nonce: live.nonce.toString(),
        deadline: deadline.toString(),
        payloadHash: boundPayloadHash,
        keyEpoch: live.keyEpoch.toString(),
      });

      busyText = "Signing 7,856-byte FIPS 205 attestation in worker (~1-2s)...";
      render();

      const signed = await sendUiCmd<{
        publicKey: HexString;
        digestHex: HexString;
        signatureHex: HexString;
        signDurationMs: number;
      }>("SIGN_REGISTRY_DIGEST", { keyId: activeAcct.keyId, digestHex: digest.digestHex });

      busyText = "Simulating attest() live through Arc 0x1800…0004 precompile...";
      render();

      const tx = buildAchSwapAttestTx(account, userPayloadHash, deadline, signed.signatureHex);
      const sim = await simulateCallOnArc({ to: tx.to, data: tx.data, from: account });

      builtRegistryTx = {
        registryTarget: "achswap",
        actionLabel: "AchPQKeyRegistry.attest(account, payloadHash, deadline, sig)",
        to: tx.to,
        data: tx.data,
        dataBytes: (tx.data.length - 2) / 2,
        signatureHex: signed.signatureHex,
        digestHex: signed.digestHex,
        signDurationMs: signed.signDurationMs,
        simulation: sim,
        note: `Statement hash: ${shortHex(userPayloadHash, 12, 8)} · Nonce ${live.nonce.toString()} · Epoch ${live.keyEpoch.toString()}. Any Arc wallet can relay this transaction.`,
      };
      busyText = null;
      setStatus(
        sim.ok
          ? `AchSwap attest() verified live via 0x1800…0004${sim.estimatedGas ? ` (~${sim.estimatedGas.toString()} gas)` : ""}`
          : `Simulation reverted: ${sim.error || "unknown error"}`,
        sim.ok ? "ok" : "error",
      );
    }
  } catch (e) {
    busyText = null;
    setStatus(e instanceof Error ? e.message : "AchSwap registry action failed", "error");
  }
}

function buildRegisterTab(): HTMLElement {
  const wrap = el("div", { class: "stack" });
  const activeAcct = getActiveAccount();
  const activeIsSlhDsa = (activeAcct?.algorithm ?? "SLH-DSA-SHA2-128s") === "SLH-DSA-SHA2-128s";

  if (activeAcct && !activeIsSlhDsa) {
    wrap.appendChild(
      el(
        "div",
        { class: "card card-warn" },
        el("div", { class: "section-title" }, createIcon("alert", 13), "SLH-DSA-SHA2-128s Key Required"),
        el(
          "div",
          { class: "muted" },
          `Your active key uses ${activeAcct.algorithm} (off-chain experimental). Both Arc Official (Circle PQRegistry) and AchSwap (AchPQKeyRegistry) currently require an SLH-DSA-SHA2-128s (FIPS 205) key. Switch keys on the Keys tab to register on-chain.`,
        ),
      ),
    );
  }

  // Prominent Dual-Registry Segmented Toggle (Arc Official | AchSwap)
  const arcOpt = el(
    "button",
    {
      class: `reg-option${registryTarget === "arc" ? " active-arc" : ""}`,
      type: "button",
      disabled: Boolean(busyText),
    },
    el("div", { class: "reg-option-title" }, "Arc Official", registryTarget === "arc" ? el("span", { class: "dot" }) : null),
    el("div", { class: "reg-option-sub" }, "0x8782…2BD8 · Circle"),
  );
  arcOpt.addEventListener("click", () => {
    if (registryTarget === "arc") return;
    registryTarget = "arc";
    builtRegistryTx = null;
    statusMsg = null;
    void persistPrefs({ registryTarget: "arc" });
    render();
  });

  const achOpt = el(
    "button",
    {
      class: `reg-option${registryTarget === "achswap" ? " active-achswap" : ""}`,
      type: "button",
      disabled: Boolean(busyText),
    },
    el("div", { class: "reg-option-title" }, createAchSwapMark(12), "AchSwap", registryTarget === "achswap" ? el("span", { class: "dot" }) : null),
    el("div", { class: "reg-option-sub" }, "0xd360…b5cf · 0x1800…04"),
  );
  achOpt.addEventListener("click", () => {
    if (registryTarget === "achswap") return;
    registryTarget = "achswap";
    builtRegistryTx = null;
    statusMsg = null;
    void persistPrefs({ registryTarget: "achswap" });
    render();
  });

  wrap.appendChild(el("div", { class: "registry-switch" }, arcOpt, achOpt));

  // Selected Registry Info Card
  const isArc = registryTarget === "arc";
  const contractAddr = isArc ? CIRCLE_PQ_REGISTRY_MAINNET : ACHSWAP_PQ_KEY_REGISTRY_ARC_MAINNET;
  const copyContractBtn = el("button", { class: "btn btn-sm btn-ghost", type: "button" }, createIcon("copy", 11), "Copy");
  copyContractBtn.addEventListener("click", () =>
    void copyText(contractAddr, isArc ? "Circle PQRegistry address" : "AchPQKeyRegistry address"),
  );

  const infoCard = el(
    "div",
    { class: `card ${isArc ? "card-arc" : "card-achswap"}` },
    el(
      "div",
      { class: "row" },
      el("span", { class: "section-title" }, isArc ? "Circle Official PQRegistry" : "AchSwap PQ Key Registry"),
      el(
        "span",
        { class: isArc ? "pill pill-cyan" : "pill pill-ok" },
        isArc ? "Key Anchor · Multi-Chain" : "0x1800…0004 On-Chain Verify",
      ),
    ),
    el(
      "div",
      { class: "muted" },
      isArc
        ? "Official Circle immutable PQRegistry (Arc 5042, Base 8453, Ethereum). Anchors your raw 32-byte SLH-DSA-SHA2-128s public key directly with no signature overhead (~139k gas)."
        : "AchSwap's immutable Arc-native precompile registry (Sourcify exact_match). Verifies real 7,856-byte FIPS 205 Proof-of-Possession & attestations live via Arc's 0x1800…0004 precompile.",
    ),
    el(
      "div",
      { class: "kv-row" },
      el("span", { class: "kv-label" }, "Contract Address"),
      el("div", { class: "row" }, el("span", { class: "mono" }, contractAddr), copyContractBtn),
    ),
    isArc
      ? el(
          "div",
          { class: "kv-row" },
          el("span", { class: "kv-label" }, "SLH-DSA-SHA2-128s Scheme Code"),
          el("span", { class: "mono" }, CIRCLE_PQ_SCHEME_SLH_DSA_SHA2_128S),
        )
      : null,
  );
  wrap.appendChild(infoCard);

  // Account Lookup + Action Card
  const addrInput = el("input", {
    type: "text",
    class: "input-mono",
    value: evmAddressDraft,
    placeholder: "0x... your Arc Mainnet EVM wallet address",
  });
  addrInput.addEventListener("input", () => {
    evmAddressDraft = addrInput.value;
  });

  const checkBtn = el(
    "button",
    { class: "btn btn-sm", type: "button", disabled: Boolean(busyText) },
    createIcon("refresh", 12),
    "Check",
  );
  checkBtn.addEventListener("click", () => void checkSelectedRegistryOnChain());

  const actionCard = el(
    "div",
    { class: "card" },
    el(
      "div",
      { class: "row" },
      el("span", { class: "section-title" }, isArc ? "Arc Official Action" : "AchSwap Precompile Action"),
      activeAcct
        ? el("span", { class: activeAcct.isDevTestKey ? "pill pill-danger" : "pill" }, activeAcct.isDevTestKey ? "DEV TEST KEY" : activeAcct.label)
        : null,
    ),
    el(
      "label",
      { class: "field" },
      isArc ? "Arc EVM Address (optional for build, required for status check)" : "Arc EVM Address (bound into FIPS 205 digest)",
      el("div", { class: "input-row" }, addrInput, checkBtn),
    ),
  );

  // Render live on-chain lookup result for the selected registry
  if (isArc && circleStatus) {
    const latest = circleStatus.latest;
    const isActiveOnChain = Boolean(latest && !latest.isRevocation);
    const matchesKey = Boolean(
      isActiveOnChain &&
        activeAcct &&
        latest!.payload.toLowerCase() === activeAcct.publicKey.toLowerCase(),
    );
    actionCard.appendChild(
      el(
        "div",
        { class: "kv-row" },
        el(
          "div",
          { class: "row" },
          el("span", { class: "kv-label" }, "On-Chain Status · Arc Official"),
          el(
            "span",
            { class: `pill ${matchesKey ? "pill-ok" : isActiveOnChain ? "pill-warn" : "pill-muted"}` },
            matchesKey
              ? "Registered · Matches Key"
              : isActiveOnChain
                ? "Registered · Other Key"
                : latest?.isRevocation
                  ? "Revoked"
                  : "Not Registered",
          ),
        ),
        latest
          ? el(
              "div",
              { class: "muted" },
              `Entries: ${circleStatus.count.toString()} · Block #${latest.blockNumber.toString()} · Key: ${latest.payload === "0x" ? "(none)" : shortHex(latest.payload, 14, 10)}`,
            )
          : el("div", { class: "muted" }, "No PQ key anchored for this address yet."),
      ),
    );
  } else if (!isArc && achSwapStatus) {
    const matchesKey = Boolean(
      achSwapStatus.registered &&
        activeAcct &&
        achSwapStatus.activeKey === activeAcct.publicKey.toLowerCase(),
    );
    actionCard.appendChild(
      el(
        "div",
        { class: "kv-row" },
        el(
          "div",
          { class: "row" },
          el("span", { class: "kv-label" }, "On-Chain Status · AchSwap"),
          el(
            "span",
            {
              class: `pill ${matchesKey ? "pill-ok" : achSwapStatus.tombstoned ? "pill-danger" : achSwapStatus.registered ? "pill-warn" : "pill-muted"}`,
            },
            matchesKey
              ? "Enrolled · Matches Key"
              : achSwapStatus.tombstoned
                ? "Revoked (Tombstoned)"
                : achSwapStatus.registered
                  ? "Enrolled · Other Key"
                  : "Not Enrolled",
          ),
        ),
        el(
          "div",
          { class: "muted" },
          `Epoch ${achSwapStatus.keyEpoch.toString()} · Nonce ${achSwapStatus.nonce.toString()}${achSwapStatus.activeKey ? ` · Key ${shortHex(achSwapStatus.activeKey, 12, 8)}` : ""}`,
        ),
      ),
    );
  }

  if (isArc) {
    const buildCircleBtn = el(
      "button",
      {
        class: "btn btn-cyan btn-block",
        type: "button",
        disabled: Boolean(busyText) || Boolean(activeAcct?.isDevTestKey) || !activeIsSlhDsa,
      },
      createIcon("spark", 14),
      "Build & Simulate register() on Arc Mainnet",
    );
    buildCircleBtn.addEventListener("click", () => void buildAndSimulateArcOfficialTx());
    actionCard.appendChild(buildCircleBtn);
  } else {
    const enrollBtn = el(
      "button",
      { class: `sub-tab-btn${achSwapMode === "registerKey" ? " active" : ""}`, type: "button", disabled: Boolean(busyText) },
      "Enroll Key (PoP)",
    );
    enrollBtn.addEventListener("click", () => {
      achSwapMode = "registerKey";
      builtRegistryTx = null;
      render();
    });
    const attestBtn = el(
      "button",
      { class: `sub-tab-btn${achSwapMode === "attest" ? " active" : ""}`, type: "button", disabled: Boolean(busyText) },
      "On-Chain Attestation",
    );
    attestBtn.addEventListener("click", () => {
      achSwapMode = "attest";
      builtRegistryTx = null;
      render();
    });
    actionCard.appendChild(el("div", { class: "sub-tabs" }, enrollBtn, attestBtn));

    if (achSwapMode === "attest") {
      const stmtInput = el("input", {
        type: "text",
        value: attestStatementDraft,
        placeholder: "Statement to attest on-chain (hashed via keccak256)",
      });
      stmtInput.addEventListener("input", () => {
        attestStatementDraft = stmtInput.value;
      });
      actionCard.appendChild(el("label", { class: "field" }, "Attestation Statement", stmtInput));
    }

    const buildAchBtn = el(
      "button",
      {
        class: "btn btn-primary btn-block",
        type: "button",
        disabled: Boolean(busyText) || Boolean(activeAcct?.isDevTestKey) || !activeIsSlhDsa,
      },
      createIcon("shield", 14),
      achSwapMode === "registerKey"
        ? "Sign PoP & Simulate registerKey() (~1-2s)"
        : "Sign & Simulate attest() (~1-2s)",
    );
    buildAchBtn.addEventListener("click", () => void buildAndSimulateAchSwapTx());
    actionCard.appendChild(buildAchBtn);
  }

  wrap.appendChild(actionCard);

  // Built + Simulated Result Card
  if (builtRegistryTx && builtRegistryTx.registryTarget === registryTarget) {
    const b = builtRegistryTx;
    const simOk = Boolean(b.simulation?.ok);
    const copyToBtn = el("button", { class: "btn btn-sm", type: "button" }, createIcon("copy", 11), "Copy To");
    copyToBtn.addEventListener("click", () => void copyText(b.to, "registry contract address"));

    const copyDataBtn = el(
      "button",
      { class: "btn btn-sm btn-primary", type: "button" },
      createIcon("copy", 11),
      `Copy Calldata (${b.dataBytes} B)`,
    );
    copyDataBtn.addEventListener("click", () => void copyText(b.data, `${b.actionLabel} calldata`));

    const copyRevokeBtn = b.revokeData
      ? el("button", { class: "btn btn-sm btn-ghost", type: "button" }, createIcon("copy", 11), "Copy revoke()")
      : null;
    if (copyRevokeBtn && b.revokeData) {
      copyRevokeBtn.addEventListener("click", () => void copyText(b.revokeData!, "PQRegistry.revoke() calldata"));
    }

    const copySigBtn = b.signatureHex
      ? el("button", { class: "btn btn-sm btn-ghost", type: "button" }, createIcon("copy", 11), "Copy 7,856B Sig")
      : null;
    if (copySigBtn && b.signatureHex) {
      copySigBtn.addEventListener("click", () => void copyText(b.signatureHex!, "7,856-byte FIPS 205 signature"));
    }

    wrap.appendChild(
      el(
        "div",
        { class: `card ${simOk ? "card-ok" : "card-danger"}` },
        el(
          "div",
          { class: "row" },
          el("span", { class: "section-title" }, simOk ? createIcon("check", 13) : createIcon("alert", 13), "Ready-to-Broadcast Transaction"),
          el("span", { class: `pill ${simOk ? "pill-ok" : "pill-danger"}` }, simOk ? "Sim PASS" : "Sim Reverted"),
        ),
        el(
          "div",
          { class: "metrics-grid" },
          el(
            "div",
            { class: "metric-box" },
            el("span", { class: "kv-label" }, "Calldata Size"),
            el("span", { class: "metric-val" }, `${b.dataBytes.toLocaleString()} bytes`),
          ),
          el(
            "div",
            { class: "metric-box" },
            el("span", { class: "kv-label" }, b.simulation?.estimatedGas ? "Est. Arc Gas" : "Value"),
            el(
              "span",
              { class: "metric-val" },
              b.simulation?.estimatedGas ? `${b.simulation.estimatedGas.toLocaleString()} gas` : "0 USDC",
            ),
          ),
        ),
        el("div", { class: "kv-row" }, el("span", { class: "kv-label" }, "Function"), el("span", { class: "mono" }, b.actionLabel)),
        b.digestHex
          ? el("div", { class: "kv-row" }, el("span", { class: "kv-label" }, "Signed Digest (32 B)"), el("span", { class: "mono" }, shortHex(b.digestHex, 18, 12)))
          : null,
        b.simulation && !b.simulation.ok && b.simulation.error
          ? el("div", { class: "muted" }, `Revert reason: ${b.simulation.error}`)
          : null,
        b.note ? el("div", { class: "muted" }, b.note) : null,
        el("div", { class: "row-wrap" }, copyDataBtn, copyToBtn, copyRevokeBtn, copySigBtn),
      ),
    );
  }

  return wrap;
}

function buildVerifyTab(): HTMLElement {
  const wrap = el("div", { class: "stack" });
  const activeAcct = getActiveAccount();
  const activeAlg: PQAlgorithmId = activeAcct?.algorithm ?? "SLH-DSA-SHA2-128s";
  const activeSpec = getPQAlgorithmSpec(activeAlg);
  const canVerifyLive = activeSpec.onChainStatus === "live";

  const msgInput = el("textarea", {}, "Hello Arc Mainnet Post-Quantum Precompile!");
  const modeSelect = el(
    "select",
    {},
    el("option", { value: "structured" }, "Canonical ArcPQDigestV1 (32 B digest)"),
    el("option", { value: "eip712" }, "EIP-712 Typed Data (32 B digest)"),
    el("option", { value: "raw" }, "Raw UTF-8 message bytes"),
  );
  const liveCheck = el("input", {
    type: "checkbox",
    checked: canVerifyLive,
    disabled: !canVerifyLive,
  });
  const runBtn = el(
    "button",
    { class: "btn btn-primary btn-block", type: "button", disabled: Boolean(busyText) },
    createIcon("shield", 14),
    canVerifyLive ? "Sign & Verify on Arc Mainnet (Read-Only)" : `Sign & Verify Locally (${activeAlg})`,
  );

  runBtn.addEventListener("click", async () => {
    const rawText = msgInput.value;
    let messageHex: HexString;
    if (modeSelect.value === "structured") {
      const payloadBytes = new TextEncoder().encode(rawText);
      const hashBuf = await crypto.subtle.digest("SHA-256", payloadBytes);
      const payloadHash = bytesToHex(new Uint8Array(hashBuf));
      const computed = computeArcPQDigestV1({
        chainId: ARC_MAINNET_CHAIN_ID,
        verifyingContract: "0x0000000000000000000000000000000000000000",
        purpose: "PLAYGROUND_ATTESTATION",
        nonce: "1",
        deadline: String(Math.floor(Date.now() / 1000) + 3600),
        payloadHash,
        keyEpoch: "0",
      });
      messageHex = computed.digestHex;
    } else if (modeSelect.value === "eip712") {
      const computed = computeEip712Digest({
        domain: {
          name: "Arc PQ Playground",
          version: "1",
          chainId: ARC_MAINNET_CHAIN_ID,
          verifyingContract: "0x0000000000000000000000000000000000005042",
        },
        primaryType: "Attestation",
        types: {
          EIP712Domain: [
            { name: "name", type: "string" },
            { name: "version", type: "string" },
            { name: "chainId", type: "uint256" },
            { name: "verifyingContract", type: "address" },
          ],
          Attestation: [
            { name: "statement", type: "string" },
            { name: "timestamp", type: "uint256" },
          ],
        },
        message: {
          statement: rawText,
          timestamp: String(Math.floor(Date.now() / 1000)),
        },
      });
      messageHex = computed.digestHex;
    } else {
      messageHex = bytesToHex(new TextEncoder().encode(rawText));
    }

    busyText = canVerifyLive
      ? "Signing SLH-DSA-SHA2-128s in offscreen worker (~1-2s pure JS)... UI stays responsive."
      : `Signing ${activeAlg} in offscreen worker...`;
    render();
    try {
      playgroundResult = await sendUiCmd<PlaygroundResult>("PLAYGROUND_SIGN_AND_VERIFY", {
        messageHex,
        hedging: "hedged",
        verifyLive: canVerifyLive && liveCheck.checked,
      });
      busyText = null;
      setStatus("Signed and verified successfully", "ok");
    } catch (e) {
      busyText = null;
      setStatus(e instanceof Error ? e.message : "Verification signing failed", "error");
    }
  });

  wrap.appendChild(
    el(
      "div",
      { class: "card" },
      el(
        "div",
        { class: "row" },
        el("span", { class: "section-title" }, createIcon("shield", 13), canVerifyLive ? "Arc Precompile Verifier" : `${activeAlg} Local Verifier`),
        el("span", { class: canVerifyLive ? "pill pill-cyan" : "pill pill-warn" }, canVerifyLive ? "Read-Only · Free" : "Off-Chain Local"),
      ),
      el(
        "div",
        { class: "muted" },
        canVerifyLive
          ? `Tests live Pure FIPS 205 verification via eth_call against ${ARC_PQ_PRECOMPILE_ADDRESS} (selector ${ARC_PQ_VERIFY_SELECTOR}). Zero gas spent — does not broadcast a transaction.`
          : `Active key is ${activeAlg} (${activeSpec.fips}). Verified locally via @noble/post-quantum@0.8.0; Arc's 0x1800…0004 precompile currently verifies SLH-DSA-SHA2-128s only.`,
      ),
      el("label", { class: "field" }, "Payload Format", modeSelect),
      el("label", { class: "field" }, "Message", msgInput),
      el(
        "label",
        { class: "check-row" },
        liveCheck,
        el(
          "span",
          {},
          canVerifyLive
            ? "Verify live via eth_call on rpc.mainnet.arc.io (Chain 5042)"
            : "Arc Mainnet eth_call verification (SLH-DSA-SHA2-128s only)",
        ),
      ),
      runBtn,
    ),
  );

  if (playgroundResult) {
    const r = playgroundResult;
    const rSpec = getPQAlgorithmSpec(r.algorithm ?? "SLH-DSA-SHA2-128s");
    const sigBytes = (r.signatureHex.length - 2) / 2;
    const copySigBtn = el(
      "button",
      { class: "btn btn-sm", type: "button" },
      createIcon("copy", 11),
      `Copy ${sigBytes.toLocaleString()}B Sig`,
    );
    copySigBtn.addEventListener("click", () => void copyText(r.signatureHex, `${sigBytes}-byte ${rSpec.id} signature`));
    const copyCdBtn = r.calldataHex
      ? el(
          "button",
          { class: "btn btn-sm btn-ghost", type: "button" },
          createIcon("copy", 11),
          `Copy ${r.calldataBytes}B Calldata`,
        )
      : null;
    if (copyCdBtn && r.calldataHex) {
      const cd = r.calldataHex;
      copyCdBtn.addEventListener("click", () => void copyText(cd, "precompile calldata"));
    }

    const allOk = r.localVerify.valid && (!r.liveVerify || r.liveVerify.verified);
    wrap.appendChild(
      el(
        "div",
        { class: `card ${allOk ? "card-ok" : "card-danger"}` },
        el(
          "div",
          { class: "row" },
          el("span", { class: "section-title" }, "Verification Result"),
          el(
            "div",
            { class: "pills" },
            el("span", { class: rSpec.onChainStatus === "live" ? "pill pill-cyan" : "pill pill-warn" }, rSpec.id),
            r.isDevTestKey ? el("span", { class: "pill pill-danger" }, "DEV TEST KEY") : null,
          ),
        ),
        el(
          "div",
          { class: "metrics-grid" },
          el(
            "div",
            { class: "metric-box" },
            el("span", { class: "kv-label" }, "Local @noble"),
            el("span", { class: "metric-val" }, `${r.localVerify.valid ? "VALID" : "INVALID"} (${r.localVerify.durationMs}ms)`),
          ),
          el(
            "div",
            { class: "metric-box" },
            el("span", { class: "kv-label" }, "Arc Mainnet eth_call"),
            el(
              "span",
              { class: "metric-val" },
              r.liveVerify
                ? r.liveVerify.verified
                  ? "TRUE (0x…01)"
                  : "FALSE"
                : rSpec.onChainStatus === "live"
                  ? "Skipped"
                  : "Off-chain N/A",
            ),
          ),
        ),
        el(
          "div",
          { class: "muted" },
          `Sign time: ${r.signDurationMs < 100 ? `${r.signDurationMs}ms` : `${(r.signDurationMs / 1000).toFixed(2)}s`} · ${rSpec.fips}${r.liveVerify ? " · Read-Only eth_call (not an on-chain attestation)" : ""}`,
        ),
        el("div", { class: "kv-row" }, el("span", { class: "kv-label" }, "Signed Message / Digest"), el("span", { class: "mono" }, shortHex(r.messageHex, 20, 14))),
        el("div", { class: "kv-row" }, el("span", { class: "kv-label" }, `Public Key (${rSpec.publicKeyBytes.toLocaleString()} B)`), el("span", { class: "mono" }, shortHex(r.publicKey, 20, 14))),
        el("div", { class: "row-wrap" }, copySigBtn, copyCdBtn),
      ),
    );
  }

  return wrap;
}

function buildSettingsTab(): HTMLElement {
  const wrap = el("div", { class: "stack" });

  // Connected origins
  const permCard = el("div", { class: "card" }, el("div", { class: "section-title" }, "Connected Origins"));
  const perms = state?.permissions ?? [];
  if (perms.length === 0) {
    permCard.appendChild(el("div", { class: "muted" }, "No sites currently have permission to view your PQ public keys."));
  } else {
    for (const p of perms) {
      const revokeBtn = el("button", { class: "btn btn-sm btn-danger", type: "button" }, "Revoke");
      revokeBtn.addEventListener("click", async () => {
        try {
          state = await sendUiCmd<UiState>("REVOKE_ORIGIN", { origin: p.origin });
          setStatus(`Revoked ${p.origin}`, "info");
        } catch (e) {
          setStatus(e instanceof Error ? e.message : "Revoke failed", "error");
        }
      });
      permCard.appendChild(
        el(
          "div",
          { class: "row" },
          el("div", {}, el("div", { class: "mono" }, p.origin), el("div", { class: "muted" }, `Connected ${p.connectedAt.slice(0, 10)}`)),
          revokeBtn,
        ),
      );
    }
  }
  wrap.appendChild(permCard);

  // Passkey Unlock (WebAuthn PRF)
  const passkeyMeta = state?.passkeyMeta;
  const passkeySupported = isWebAuthnAvailable();
  const passkeyCard = el(
    "div",
    { class: "card" },
    el(
      "div",
      { class: "row" },
      el("span", { class: "section-title" }, createIcon("shield", 13), "Passkey Unlock (WebAuthn PRF)"),
      el(
        "span",
        { class: passkeyMeta?.enabled ? "pill pill-ok" : "pill pill-muted" },
        passkeyMeta?.enabled ? "Enabled" : "Off",
      ),
    ),
    el(
      "div",
      { class: "muted" },
      "Optionally wrap your local vault AES-256-GCM key with a device passkey or security key supporting WebAuthn PRF (HKDF-SHA-256). Your passphrase always remains active as recovery fallback.",
    ),
  );
  if (passkeyMeta?.enabled) {
    passkeyCard.appendChild(
      el(
        "div",
        { class: "muted" },
        `Enrolled: ${passkeyMeta.label} (${passkeyMeta.createdAt.slice(0, 10)})`,
      ),
    );
    const disableBtn = el(
      "button",
      { class: "btn btn-sm btn-danger", type: "button", disabled: Boolean(busyText) },
      "Disable Passkey Unlock",
    );
    disableBtn.addEventListener("click", async () => {
      try {
        state = await sendUiCmd<UiState>("DISABLE_PASSKEY_UNLOCK");
        setStatus("Passkey unlock disabled (passphrase remains active)", "info");
      } catch (e) {
        setStatus(e instanceof Error ? e.message : "Disable failed", "error");
      }
    });
    passkeyCard.appendChild(disableBtn);
  } else {
    const enableBtn = el(
      "button",
      {
        class: "btn btn-cyan btn-block",
        type: "button",
        disabled: Boolean(busyText) || !passkeySupported,
      },
      createIcon("shield", 13),
      passkeySupported ? "Enable Passkey Unlock" : "WebAuthn Unavailable",
    );
    enableBtn.addEventListener("click", async () => {
      busyText = "Prompting device authenticator for WebAuthn PRF enrollment...";
      render();
      try {
        const enrolled = await enrollPasskeyPrf();
        state = await sendUiCmd<UiState>("ENABLE_PASSKEY_UNLOCK", {
          credentialIdB64: enrolled.credentialIdB64,
          prfSaltB64: enrolled.prfSaltB64,
          prfOutputHex: enrolled.prfOutputHex,
          label: "Device Passkey",
        });
        busyText = null;
        setStatus("Passkey unlock enabled (passphrase remains recovery fallback)", "ok");
      } catch (e) {
        busyText = null;
        setStatus(e instanceof Error ? e.message : "Passkey enrollment failed", "error");
      }
    });
    passkeyCard.appendChild(enableBtn);
  }
  wrap.appendChild(passkeyCard);

  // Settings
  const devToggle = el("input", {
    type: "checkbox",
    checked: Boolean(state?.settings.developerMode),
  });
  const idleInput = el("input", {
    type: "number",
    min: "1",
    max: "120",
    value: String(state?.settings.idleLockMinutes ?? 15),
  });
  const saveBtn = el("button", { class: "btn btn-primary btn-block", type: "button" }, "Save Settings");
  saveBtn.addEventListener("click", async () => {
    try {
      state = await sendUiCmd<UiState>("UPDATE_SETTINGS", {
        developerMode: devToggle.checked,
        idleLockMinutes: Number(idleInput.value || 15),
      });
      setStatus("Settings saved", "ok");
    } catch (e) {
      setStatus(e instanceof Error ? e.message : "Save failed", "error");
    }
  });

  wrap.appendChild(
    el(
      "div",
      { class: "card" },
      el("div", { class: "section-title" }, createIcon("sliders", 13), "Security & Developer Controls"),
      el("label", { class: "field" }, "Idle Auto-Lock (minutes)", idleInput),
      el(
        "label",
        { class: "check-row" },
        devToggle,
        el(
          "span",
          {},
          "Enable Developer Mode (allows isolated deterministic test-seed keys & gated opaque arc_pq_signRaw blind signing)",
        ),
      ),
      saveBtn,
    ),
  );

  // Reset vault
  const resetBtn = el(
    "button",
    { class: "btn btn-danger btn-block", type: "button" },
    resetArmed ? "Confirm Permanent Vault Wipe" : "Reset Local Vault",
  );
  resetBtn.addEventListener("click", async () => {
    if (!resetArmed) {
      resetArmed = true;
      render();
      return;
    }
    resetArmed = false;
    try {
      state = await sendUiCmd<UiState>("RESET_VAULT");
      playgroundResult = null;
      builtRegistryTx = null;
      circleStatus = null;
      achSwapStatus = null;
      evmAddressDraft = "";
      setStatus("Local vault wiped", "info");
    } catch (e) {
      setStatus(e instanceof Error ? e.message : "Reset failed", "error");
    }
  });
  wrap.appendChild(
    el(
      "div",
      { class: "card card-danger" },
      el("div", { class: "section-title" }, createIcon("alert", 13), "Danger Zone"),
      el("div", { class: "muted" }, "Wipes local encrypted keys and origin permissions from this browser profile."),
      resetBtn,
    ),
  );

  return wrap;
}

function render() {
  const root = document.getElementById("root");
  if (!root) return;
  root.replaceChildren();

  root.appendChild(buildHeader());

  if (busyText) {
    root.appendChild(el("div", { class: "status-banner status-busy" }, createIcon("spark", 14), busyText));
  }
  if (statusMsg) {
    const cls =
      statusMsg.tone === "error"
        ? "status-banner status-error"
        : statusMsg.tone === "ok"
          ? "status-banner status-ok"
          : "status-banner";
    const ico = statusMsg.tone === "error" ? createIcon("alert", 14) : statusMsg.tone === "ok" ? createIcon("check", 14) : null;
    root.appendChild(el("div", { class: cls }, ico, statusMsg.text));
  }

  if (!state) {
    root.appendChild(el("div", { class: "muted" }, "Loading Arc PQ Signer..."));
    return;
  }

  if (!state.hasVault) {
    root.appendChild(buildInitView());
  } else if (!state.unlocked) {
    root.appendChild(buildUnlockView());
  } else {
    const tabs = el("div", { class: "tabs" });
    const tabDefs: ReadonlyArray<readonly [typeof activeTab, string, Parameters<typeof createIcon>[0]]> = [
      ["keys", "Keys", "key"],
      ["register", "Register", "layers"],
      ["verify", "Verify", "shield"],
      ["settings", "Settings", "sliders"],
    ];
    for (const [id, label, icon] of tabDefs) {
      const b = el(
        "button",
        { class: `tab-btn${activeTab === id ? " active" : ""}`, type: "button" },
        createIcon(icon, 13),
        label,
      );
      b.addEventListener("click", () => {
        activeTab = id;
        resetArmed = false;
        render();
      });
      tabs.appendChild(b);
    }
    root.appendChild(tabs);

    if (activeTab === "keys") root.appendChild(buildKeysTab());
    else if (activeTab === "register") root.appendChild(buildRegisterTab());
    else if (activeTab === "verify") root.appendChild(buildVerifyTab());
    else root.appendChild(buildSettingsTab());
  }

  root.appendChild(
    el(
      "div",
      { class: "footer-note" },
      el("span", {}, "Arc PQ Signer · Non-custodial · MIT"),
      el("span", {}, "Experimental · No Circle/Arc endorsement"),
    ),
  );
}

async function boot() {
  try {
    state = await sendUiCmd<UiState>("GET_STATE");
    syncPrefsFromState(state);
  } catch (e) {
    setStatus(e instanceof Error ? e.message : "Failed to connect to background worker", "error");
  }
  render();
}

void boot();
