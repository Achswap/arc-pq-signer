/**
 * Arc PQ Signer — Main Extension Popup UI
 *
 * Strictly zero innerHTML on untrusted data (DOM node builders + textContent only).
 * Strict MV3 CSP compliant (zero inline scripts or styles).
 */

import {
  ARC_MAINNET_CHAIN_ID,
  ARC_PQ_PRECOMPILE_ADDRESS,
  ARC_PQ_VERIFY_SELECTOR,
  CIRCLE_PQ_REGISTRY_MAINNET,
  CIRCLE_PQ_SCHEME_SLH_DSA_SHA2_128S,
  bytesToHex,
  computeArcPQDigestV1,
  encodeCirclePQRegistryRegisterCalldata,
  type ArcPQAccount,
  type HexString,
} from "../../../sdk/src/index.js";

interface UiState {
  hasVault: boolean;
  unlocked: boolean;
  activeKeyId: string | null;
  accounts: ArcPQAccount[];
  settings: { idleLockMinutes: number; developerMode: boolean };
  permissions: Array<{ origin: string; connectedAt: string }>;
  pendingRequests: Array<{ requestId: string; origin: string; payload: { kind: string } }>;
}

interface PlaygroundResult {
  publicKey: HexString;
  isDevTestKey: boolean;
  messageHex: HexString;
  signatureHex: HexString;
  calldataHex: HexString;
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

const PHASE0_DEMO_SEED_48 =
  "0x2a3b4c5d6e7f90a1b2c3d4e5f60718293a4b5c6d7e8fa0b1c2d3e4f5061728394a5b6c7d8e9fb0c1d2e3f40516273849";

let state: UiState | null = null;
let activeTab: "keys" | "playground" | "settings" = "keys";
let statusMsg: { text: string; tone: "info" | "error" | "ok" } | null = null;
let busyText: string | null = null;
let playgroundResult: PlaygroundResult | null = null;
let resetArmed = false;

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

async function sendUiCmd<T = UiState>(action: string, extra: Record<string, unknown> = {}): Promise<T> {
  const resp = (await chrome.runtime.sendMessage({
    type: "ARC_PQ_UI_CMD",
    action,
    ...extra,
  })) as { ok: boolean; result?: T; error?: string } | undefined;
  if (!resp || !resp.ok) {
    throw new Error(resp?.error || "Extension background error");
  }
  return resp.result as T;
}

function setStatus(text: string | null, tone: "info" | "error" | "ok" = "info") {
  statusMsg = text ? { text, tone } : null;
  render();
}

async function copyText(text: string, label: string) {
  await navigator.clipboard.writeText(text);
  setStatus(`Copied ${label} to clipboard`, "ok");
}

function buildHeader(): HTMLElement {
  const lockBtn = state?.unlocked
    ? el("button", { class: "btn btn-sm", type: "button" }, "Lock")
    : null;
  if (lockBtn) {
    lockBtn.addEventListener("click", async () => {
      try {
        state = await sendUiCmd<UiState>("LOCK_VAULT");
        playgroundResult = null;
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
      {},
      el("div", { class: "brand-title" }, "Arc PQ Signer"),
      el("div", { class: "brand-sub" }, "Developed by AchSwap"),
      el(
        "div",
        { class: "pills" },
        el("span", { class: "pill" }, "SLH-DSA-SHA2-128s"),
        el("span", { class: "pill pill-warn" }, "Experimental"),
        state?.settings.developerMode
          ? el("span", { class: "pill pill-danger" }, "Dev Mode")
          : null,
      ),
    ),
    lockBtn,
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
  const submitBtn = el("button", { class: "btn btn-primary", type: "submit" }, "Create Encrypted Vault & First Key");

  const form = el(
    "form",
    { class: "card" },
    el("div", { class: "section-title" }, "Initialize Non-Custodial Vault"),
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
    busyText = "Deriving AES-256-GCM key & generating SLH-DSA-SHA2-128s keypair (~2-3s)...";
    render();
    try {
      state = await sendUiCmd<UiState>("INIT_VAULT", {
        passphrase: passInput.value,
        initialLabel: labelInput.value || "Primary Arc PQ Key",
      });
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
  const passInput = el("input", {
    type: "password",
    placeholder: "Enter vault passphrase",
    autocomplete: "current-password",
  });
  const form = el(
    "form",
    { class: "card" },
    el("div", { class: "section-title" }, "Vault Locked"),
    el("div", { class: "muted" }, "Unlock locally to view keys, approve requests, or use the Arc precompile playground."),
    el("label", { class: "field" }, "Passphrase", passInput),
    el("button", { class: "btn btn-primary", type: "submit" }, "Unlock Vault"),
  );

  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    busyText = "Unlocking vault (PBKDF2-600k)...";
    render();
    try {
      state = await sendUiCmd<UiState>("UNLOCK_VAULT", { passphrase: passInput.value });
      busyText = null;
      setStatus(null);
    } catch (e) {
      busyText = null;
      setStatus(e instanceof Error ? e.message : "Unlock failed", "error");
    }
  });

  return form;
}

function buildKeysTab(): HTMLElement {
  const wrap = el("div", { class: "kv-grid" });

  if (state && state.pendingRequests.length > 0) {
    const pendingCard = el(
      "div",
      { class: "card card-warn" },
      el("div", { class: "section-title" }, `Pending Requests (${state.pendingRequests.length})`),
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

  const listCard = el("div", { class: "card" }, el("div", { class: "section-title" }, "SLH-DSA-SHA2-128s Keys"));
  for (const acct of state?.accounts ?? []) {
    const isActive = acct.keyId === state?.activeKeyId;
    const item = el("div", { class: `key-item${isActive ? " active" : ""}` });

    const topRow = el(
      "div",
      { class: "row" },
      el(
        "div",
        { class: "row-wrap" },
        el("strong", {}, acct.label),
        isActive ? el("span", { class: "pill pill-ok" }, "Active") : null,
        acct.isDevTestKey ? el("span", { class: "pill pill-danger" }, "DEV TEST KEY") : null,
      ),
    );

    const actions = el("div", { class: "row-wrap" });
    const copyBtn = el("button", { class: "btn btn-sm", type: "button" }, "Copy 32B PK");
    copyBtn.addEventListener("click", () => void copyText(acct.publicKey, "32-byte public key"));
    actions.appendChild(copyBtn);

    if (!acct.isDevTestKey) {
      const regCalldataBtn = el("button", { class: "btn btn-sm", type: "button" }, "Copy Circle PQRegistry Tx");
      regCalldataBtn.addEventListener("click", () => {
        try {
          const calldata = encodeCirclePQRegistryRegisterCalldata(acct.publicKey);
          void copyText(calldata, `PQRegistry.register() calldata for ${CIRCLE_PQ_REGISTRY_MAINNET}`);
        } catch (e) {
          setStatus(e instanceof Error ? e.message : "Failed to encode calldata", "error");
        }
      });
      actions.appendChild(regCalldataBtn);
    }

    if (!isActive) {
      const useBtn = el("button", { class: "btn btn-sm", type: "button" }, "Set Active");
      useBtn.addEventListener("click", async () => {
        try {
          state = await sendUiCmd<UiState>("SET_ACTIVE_KEY", { keyId: acct.keyId });
          setStatus(`Active key: ${acct.label}`, "ok");
        } catch (e) {
          setStatus(e instanceof Error ? e.message : "Failed", "error");
        }
      });
      actions.appendChild(useBtn);
    }

    item.appendChild(topRow);
    item.appendChild(el("div", { class: "mono" }, acct.publicKey));
    if (acct.isDevTestKey) {
      item.appendChild(
        el("div", { class: "muted" }, "Deterministic test-seed key — DO NOT USE FOR REAL FUNDS."),
      );
    }
    item.appendChild(actions);
    listCard.appendChild(item);
  }

  const newLabel = el("input", { type: "text", placeholder: "New random key label" });
  const genBtn = el("button", { class: "btn btn-primary", type: "button" }, "Generate Random PQ Key");
  genBtn.addEventListener("click", async () => {
    busyText = "Generating random SLH-DSA-SHA2-128s key in worker (~2s)...";
    render();
    try {
      state = await sendUiCmd<UiState>("GENERATE_KEY", {
        label: newLabel.value.trim() || `Arc PQ Key #${(state?.accounts.length ?? 0) + 1}`,
      });
      busyText = null;
      setStatus("Generated new SLH-DSA-SHA2-128s key", "ok");
    } catch (e) {
      busyText = null;
      setStatus(e instanceof Error ? e.message : "Keygen failed", "error");
    }
  });
  listCard.appendChild(el("label", { class: "field" }, "Add Random Key", newLabel));
  listCard.appendChild(genBtn);
  wrap.appendChild(listCard);

  wrap.appendChild(
    el(
      "div",
      { class: "card" },
      el("div", { class: "section-title" }, "Arc Official PQ Registry (Circle)"),
      el(
        "div",
        { class: "muted" },
        "Anchor your raw 32-byte SLH-DSA-SHA2-128s public key in Circle's immutable cross-chain PQRegistry (supported on Arc Mainnet, Base, and Ethereum). Send the copied calldata from your EVM wallet to:",
      ),
      el("div", { class: "mono" }, `Registry: ${CIRCLE_PQ_REGISTRY_MAINNET}`),
      el("div", { class: "mono" }, `Scheme:   ${CIRCLE_PQ_SCHEME_SLH_DSA_SHA2_128S}`),
    ),
  );

  if (state?.settings.developerMode) {
    const seedInput = el("input", {
      type: "text",
      placeholder: "0x... (48 bytes / 96 hex chars)",
    });
    const fillVectorBtn = el("button", { class: "btn btn-sm", type: "button" }, "Load Public Phase 0 Vector Seed");
    fillVectorBtn.addEventListener("click", () => {
      seedInput.value = PHASE0_DEMO_SEED_48;
    });
    const deriveBtn = el("button", { class: "btn btn-danger", type: "button" }, "Derive Deterministic Dev Test Key");
    deriveBtn.addEventListener("click", async () => {
      busyText = "Deriving deterministic test-seed key in worker...";
      render();
      try {
        state = await sendUiCmd<UiState>("IMPORT_DEV_SEED_KEY", {
          label: "DEV TEST SEED KEY",
          seed48Hex: seedInput.value.trim(),
        });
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
          "Deterministic seed keys are strictly isolated for test vectors and protocol debugging. Never use them to guard real funds.",
        ),
        seedInput,
        el("div", { class: "row-wrap" }, fillVectorBtn, deriveBtn),
      ),
    );
  }

  return wrap;
}

function buildPlaygroundTab(): HTMLElement {
  const wrap = el("div", { class: "kv-grid" });
  const msgInput = el("textarea", {}, "Hello Arc Mainnet Post-Quantum Precompile!");
  const modeSelect = el(
    "select",
    {},
    el("option", { value: "structured" }, "Canonical ArcPQDigestV1 (32 B digest)"),
    el("option", { value: "raw" }, "Raw UTF-8 message bytes"),
  );
  const liveCheck = el("input", { type: "checkbox", checked: true });
  const runBtn = el(
    "button",
    { class: "btn btn-primary", type: "button" },
    "Sign & Verify on Arc Mainnet (Read-Only)",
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
    } else {
      messageHex = bytesToHex(new TextEncoder().encode(rawText));
    }

    busyText = "Signing SLH-DSA-SHA2-128s in offscreen worker (~10-15s pure JS)... UI stays responsive.";
    render();
    try {
      playgroundResult = await sendUiCmd<PlaygroundResult>("PLAYGROUND_SIGN_AND_VERIFY", {
        messageHex,
        hedging: "hedged",
        verifyLive: liveCheck.checked,
      });
      busyText = null;
      setStatus("Signed and verified successfully", "ok");
    } catch (e) {
      busyText = null;
      setStatus(e instanceof Error ? e.message : "Playground signing failed", "error");
    }
  });

  wrap.appendChild(
    el(
      "div",
      { class: "card" },
      el("div", { class: "section-title" }, "Arc Precompile Playground (Read-Only)"),
      el(
        "div",
        { class: "muted" },
        `Tests live Pure FIPS 205 verification via eth_call against ${ARC_PQ_PRECOMPILE_ADDRESS} (selector ${ARC_PQ_VERIFY_SELECTOR}). Free, zero gas spent — read-only verification only, NOT an on-chain attestation.`,
      ),
      el("label", { class: "field" }, "Payload Format", modeSelect),
      el("label", { class: "field" }, "Message", msgInput),
      el(
        "label",
        { class: "check-row" },
        liveCheck,
        el("span", {}, "Run read-only eth_call on rpc.mainnet.arc.io (Chain 5042)"),
      ),
      runBtn,
    ),
  );

  if (playgroundResult) {
    const r = playgroundResult;
    const copySigBtn = el("button", { class: "btn btn-sm", type: "button" }, "Copy 7,856B Sig");
    copySigBtn.addEventListener("click", () => void copyText(r.signatureHex, "7,856-byte signature"));
    const copyCdBtn = el("button", { class: "btn btn-sm", type: "button" }, `Copy ${r.calldataBytes}B Calldata`);
    copyCdBtn.addEventListener("click", () => void copyText(r.calldataHex, "precompile calldata"));

    const resCard = el(
      "div",
      { class: "card" },
      el("div", { class: "section-title" }, "Verification Result"),
      el(
        "div",
        { class: "pills" },
        r.isDevTestKey ? el("span", { class: "pill pill-danger" }, "DEV TEST KEY") : null,
        el(
          "span",
          { class: `pill ${r.localVerify.valid ? "pill-ok" : "pill-danger"}` },
          `Local @noble: ${r.localVerify.valid ? "VALID" : "INVALID"} (${r.localVerify.durationMs}ms)`,
        ),
        r.liveVerify
          ? el(
              "span",
              { class: `pill ${r.liveVerify.verified ? "pill-ok" : "pill-danger"}` },
              `Arc Mainnet eth_call: ${r.liveVerify.verified ? "TRUE" : "FALSE"}`,
            )
          : null,
      ),
      el(
        "div",
        { class: "muted" },
        `Sign time: ${(r.signDurationMs / 1000).toFixed(2)}s · Mode: Read-Only eth_call (not an on-chain attestation)`,
      ),
      el("div", { class: "kv-row" }, el("span", { class: "kv-label" }, "Signed Message / Digest"), el("span", { class: "mono" }, r.messageHex)),
      el("div", { class: "kv-row" }, el("span", { class: "kv-label" }, "Public Key (32 B)"), el("span", { class: "mono" }, r.publicKey)),
      el("div", { class: "row-wrap" }, copySigBtn, copyCdBtn),
    );
    wrap.appendChild(resCard);
  }

  return wrap;
}

function buildSettingsTab(): HTMLElement {
  const wrap = el("div", { class: "kv-grid" });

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
  const saveBtn = el("button", { class: "btn btn-primary", type: "button" }, "Save Settings");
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
      el("div", { class: "section-title" }, "Security & Developer Controls"),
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
    { class: "btn btn-danger", type: "button" },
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
      setStatus("Local vault wiped", "info");
    } catch (e) {
      setStatus(e instanceof Error ? e.message : "Reset failed", "error");
    }
  });
  wrap.appendChild(
    el(
      "div",
      { class: "card card-danger" },
      el("div", { class: "section-title" }, "Danger Zone"),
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
    root.appendChild(el("div", { class: "status-banner" }, busyText));
  }
  if (statusMsg) {
    const cls =
      statusMsg.tone === "error"
        ? "status-banner status-error"
        : statusMsg.tone === "ok"
          ? "status-banner status-ok"
          : "status-banner";
    root.appendChild(el("div", { class: cls }, statusMsg.text));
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
    for (const [id, label] of [
      ["keys", "Keys"],
      ["playground", "Playground"],
      ["settings", "Settings"],
    ] as const) {
      const b = el("button", { class: `tab-btn${activeTab === id ? " active" : ""}`, type: "button" }, label);
      b.addEventListener("click", () => {
        activeTab = id;
        resetArmed = false;
        render();
      });
      tabs.appendChild(b);
    }
    root.appendChild(tabs);

    if (activeTab === "keys") root.appendChild(buildKeysTab());
    else if (activeTab === "playground") root.appendChild(buildPlaygroundTab());
    else root.appendChild(buildSettingsTab());
  }

  root.appendChild(
    el(
      "div",
      { class: "footer-note" },
      "Arc PQ Signer · Experimental · Non-custodial · MIT License · No Circle/Arc endorsement implied.",
    ),
  );
}

async function boot() {
  try {
    state = await sendUiCmd<UiState>("GET_STATE");
  } catch (e) {
    setStatus(e instanceof Error ? e.message : "Failed to connect to background worker", "error");
  }
  render();
}

void boot();
