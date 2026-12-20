/**
 * Arc PQ Signer — Trusted Approval Popup (chrome-extension://)
 *
 * Security UX guarantees:
 *   - Displays Chrome-verified trusted origin (never page-claimed origin)
 *   - Renders extension-computed canonical ArcPQDigestV1 & every bound field directly
 *   - Visually isolates any site-supplied humanSummary or decodedFields as UNTRUSTED SITE TEXT
 *   - Flags opaque/raw signing (`arc_pq_signRaw`) as OPAQUE / BLIND SIGNING + requires checkbox consent
 *   - Flags deterministic dev keys as DEV TEST KEY
 *   - Zero innerHTML usage (textContent / DOM builders + createElementNS SVG only)
 */

import { getPQAlgorithmSpec, type PQAlgorithmId } from "../../../sdk/src/index.js";
import type { PendingRequestRecord } from "../core/request-registry.js";
import { assertPasskeyPrf, isWebAuthnAvailable } from "../core/webauthn-prf.js";
import { createBrandEmblem, createIcon } from "./icons.js";

type PasskeyMeta =
  | { readonly enabled: false }
  | {
      readonly enabled: true;
      readonly credentialIdB64: string;
      readonly prfSaltB64: string;
      readonly createdAt: string;
      readonly label: string;
    };

export const APPROVE_GUARD_MS = 400;
export const MAX_SAFE_DATE_SECONDS = 8_640_000_000_000n;

/**
 * Formats a canonical uint256 Unix deadline string safely using BigInt arithmetic.
 * Guards `.toISOString()` against out-of-range JS Date values (e.g., `type(uint256).max`).
 */
export function formatDeadlineDisplay(
  deadlineStr: string,
  nowSec: number = Math.floor(Date.now() / 1000),
): string {
  const dl = BigInt(deadlineStr);
  const isExpired = dl > 0n && dl < BigInt(nowSec);
  if (isExpired) {
    return `${deadlineStr} (EXPIRED!)`;
  }
  if (dl === 0n) {
    return `${deadlineStr} (NO EXPIRY)`;
  }
  if (dl <= MAX_SAFE_DATE_SECONDS) {
    return `${deadlineStr} (${new Date(Number(dl) * 1000).toISOString()})`;
  }
  return `${deadlineStr} (FAR FUTURE / NO EFFECTIVE EXPIRY)`;
}

const requestId =
  typeof window !== "undefined"
    ? new URLSearchParams(window.location.search).get("requestId") || ""
    : "";
let pending: PendingRequestRecord | null = null;
let unlocked = false;
let passkeyMeta: PasskeyMeta = { enabled: false };
let busyText: string | null = null;
let errorText: string | null = null;
let blindAckChecked = false;
let approveGuardUntil = Date.now() + APPROVE_GUARD_MS;
let approveGuardTimer: ReturnType<typeof setTimeout> | null = null;

function armApproveGuard(): void {
  approveGuardUntil = Date.now() + APPROVE_GUARD_MS;
  if (approveGuardTimer !== null) {
    clearTimeout(approveGuardTimer);
  }
  approveGuardTimer = setTimeout(() => {
    approveGuardTimer = null;
    render();
  }, APPROVE_GUARD_MS + 10);
}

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

async function sendUiCmd<T>(action: string, extra: Record<string, unknown> = {}): Promise<T> {
  const resp = (await chrome.runtime.sendMessage({
    type: "ARC_PQ_UI_CMD",
    action,
    ...extra,
  })) as { ok: boolean; result?: T; error?: string } | undefined;
  if (!resp || !resp.ok) {
    throw new Error(resp?.error || "Extension request failed");
  }
  return resp.result as T;
}

function kvRow(label: string, value: string, isMono = true): HTMLElement {
  return el(
    "div",
    { class: "kv-row" },
    el("span", { class: "kv-label" }, label),
    el("span", { class: isMono ? "mono" : "" }, value),
  );
}

function renderUntrustedBox(summary: string | null, decodedFields?: Readonly<Record<string, string>>): HTMLElement | null {
  if (!summary && (!decodedFields || Object.keys(decodedFields).length === 0)) return null;
  const box = el(
    "div",
    { class: "card card-untrusted" },
    el(
      "div",
      { class: "row" },
      el("span", { class: "section-title" }, createIcon("alert", 13), "Site-Provided Display Text"),
      el("span", { class: "pill pill-warn" }, "UNTRUSTED SITE TEXT"),
    ),
    el(
      "div",
      { class: "muted" },
      "Provided by the web page — verify the canonical fields above independently.",
    ),
  );
  if (summary) {
    box.appendChild(el("div", {}, summary));
  }
  if (decodedFields) {
    for (const [k, v] of Object.entries(decodedFields)) {
      box.appendChild(kvRow(k, v, false));
    }
  }
  return box;
}

function render() {
  const root = document.getElementById("root");
  if (!root) return;
  root.replaceChildren();

  root.appendChild(
    el(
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
            el("span", { class: "pill pill-warn" }, "Approval"),
          ),
          el("div", { class: "brand-sub" }, "Trusted Extension Context · AchSwap"),
        ),
      ),
      el("span", { class: "pill pill-cyan" }, "FIPS 205 / 204"),
    ),
  );

  if (busyText) {
    root.appendChild(el("div", { class: "status-banner status-busy" }, createIcon("spark", 14), busyText));
  }
  if (errorText) {
    root.appendChild(el("div", { class: "status-banner status-error" }, createIcon("alert", 14), errorText));
  }

  if (!pending) {
    root.appendChild(
      el(
        "div",
        { class: "card" },
        el("div", { class: "section-title" }, "Request Unavailable"),
        el(
          "div",
          { class: "muted" },
          "This request expired, was already resolved, or was invalidated because the originating tab closed or navigated.",
        ),
      ),
    );
    const closeBtn = el("button", { class: "btn btn-block", type: "button" }, "Close Window");
    closeBtn.addEventListener("click", () => window.close());
    root.appendChild(closeBtn);
    return;
  }

  // Verified origin hero card
  root.appendChild(
    el(
      "div",
      { class: "origin-hero" },
      el(
        "div",
        { class: "row" },
        el("span", { class: "section-title" }, el("span", { class: "dot" }), "Verified Request Origin"),
        el("span", { class: "pill pill-ok" }, "Chrome MessageSender"),
      ),
      el("div", { class: "origin-url" }, pending.origin),
      el("div", { class: "muted" }, `Tab #${pending.tabId} · Expires ${new Date(pending.expiresAt).toLocaleTimeString()}`),
    ),
  );

  if (!unlocked) {
    const passInput = el("input", { type: "password", placeholder: "Enter vault passphrase" });
    const passkeyUnlockBtn =
      passkeyMeta.enabled && isWebAuthnAvailable()
        ? el(
            "button",
            { class: "btn btn-cyan btn-block", type: "button", disabled: Boolean(busyText) },
            createIcon("shield", 14),
            `Unlock with Passkey (${passkeyMeta.label})`,
          )
        : null;
    if (passkeyUnlockBtn && passkeyMeta.enabled) {
      const meta = passkeyMeta;
      passkeyUnlockBtn.addEventListener("click", async () => {
        busyText = "Waiting for WebAuthn passkey verification...";
        errorText = null;
        render();
        try {
          const res = await assertPasskeyPrf(meta.credentialIdB64, meta.prfSaltB64);
          await sendUiCmd("UNLOCK_VAULT_WITH_PASSKEY", { prfOutputHex: res.prfOutputHex });
          busyText = null;
          await loadPending();
        } catch (e) {
          busyText = null;
          errorText = e instanceof Error ? e.message : "Passkey unlock failed";
          render();
        }
      });
    }
    const rejectLockedBtn = el("button", { class: "btn btn-danger", type: "button", disabled: Boolean(busyText) }, "Reject Request");
    rejectLockedBtn.addEventListener("click", async () => {
      try {
        await sendUiCmd("REJECT_REQUEST", { requestId });
        window.close();
      } catch (e) {
        errorText = e instanceof Error ? e.message : "Reject failed";
        render();
      }
    });
    const unlockForm = el(
      "form",
      { class: "card card-hero" },
      el("div", { class: "section-title" }, createIcon("lock", 13), "Unlock Vault to Review & Approve"),
      passkeyUnlockBtn,
      passkeyUnlockBtn ? el("div", { class: "muted" }, "Or unlock with your recovery passphrase:") : null,
      passInput,
      el(
        "div",
        { class: "row" },
        rejectLockedBtn,
        el("button", { class: "btn btn-primary", type: "submit", disabled: Boolean(busyText) }, "Unlock"),
      ),
    );
    unlockForm.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      busyText = "Unlocking vault...";
      errorText = null;
      render();
      try {
        await sendUiCmd("UNLOCK_VAULT", { passphrase: passInput.value });
        busyText = null;
        await loadPending();
      } catch (e) {
        busyText = null;
        errorText = e instanceof Error ? e.message : "Unlock failed";
        render();
      }
    });
    root.appendChild(unlockForm);
    return;
  }

  const payload = pending.payload;
  const activeAlgorithm: PQAlgorithmId =
    payload.kind === "connect" ? "SLH-DSA-SHA2-128s" : (payload.algorithm ?? "SLH-DSA-SHA2-128s");
  const algSpec = getPQAlgorithmSpec(activeAlgorithm);
  const formatPkDisplay = (pkHex: string): string =>
    pkHex.length > 74 ? `${pkHex.slice(0, 34)}…${pkHex.slice(-24)}` : pkHex;

  if (payload.kind === "connect") {
    root.appendChild(
      el(
        "div",
        { class: "card card-hero" },
        el("div", { class: "section-title" }, createIcon("shield", 13), "Connection Request"),
        el(
          "div",
          {},
          "Allow this site to read your post-quantum public keys and request future signature approvals. Secret keys are never shared, and every signature still requires explicit confirmation.",
        ),
      ),
    );
  } else if (payload.kind === "signStructured") {
    const s = payload.structured;
    const nowSec = Math.floor(Date.now() / 1000);
    const isZeroContract = s.verifyingContract === "0x0000000000000000000000000000000000000000";

    const details = el(
      "div",
      { class: "card" },
      el(
        "div",
        { class: "row" },
        el("span", { class: "section-title" }, createIcon("shield", 13), "Canonical Structured Signature"),
        el(
          "div",
          { class: "pills" },
          el("span", { class: "pill pill-cyan" }, "ArcPQDigestV1"),
          algSpec.onChainStatus !== "live"
            ? el("span", { class: "pill pill-warn" }, `${algSpec.id} · OFF-CHAIN`)
            : null,
          payload.isDevTestKey ? el("span", { class: "pill pill-danger" }, "DEV TEST KEY") : null,
        ),
      ),
      algSpec.onChainStatus !== "live"
        ? el(
            "div",
            { class: "muted" },
            `Off-chain experimental ${algSpec.fips} key — not verified by Arc's 0x1800…0004 precompile.`,
          )
        : null,
      kvRow("Algorithm", `${algSpec.id} (${algSpec.fips})`, false),
      kvRow("Extension-Computed Digest (32 B)", payload.computedDigestHex),
      kvRow("Chain ID", String(s.chainId) + (s.chainId === 5042 ? " (Arc Mainnet)" : " (NON-ARC CHAIN!)")),
      kvRow("Verifying Contract", s.verifyingContract + (isZeroContract ? " (ZERO ADDRESS — OFF-CONTRACT)" : "")),
      kvRow("Purpose", s.purpose, false),
      kvRow("Nonce", s.nonce),
      kvRow("Deadline (Unix)", formatDeadlineDisplay(s.deadline, nowSec)),
      kvRow("Key Epoch", s.keyEpoch),
      kvRow("Payload Hash (32 B)", s.payloadHash),
      kvRow(`Signing Public Key (${algSpec.publicKeyBytes} B)`, formatPkDisplay(payload.publicKey)),
    );
    root.appendChild(details);

    const untrusted = renderUntrustedBox(payload.untrustedHumanSummary, s.decodedFields);
    if (untrusted) root.appendChild(untrusted);
  } else if (payload.kind === "signTypedData") {
    const d = payload.domain;
    const isArcChain = d.chainId === "5042";
    const domainChainDisplay =
      d.chainId !== undefined
        ? `${d.chainId}${isArcChain ? " (Arc Mainnet)" : " (NON-ARC CHAIN!)"}`
        : "(omitted in domain)";

    const details = el(
      "div",
      { class: "card" },
      el(
        "div",
        { class: "row" },
        el("span", { class: "section-title" }, createIcon("shield", 13), "EIP-712 Typed Data Signature"),
        el(
          "div",
          { class: "pills" },
          el("span", { class: "pill pill-cyan" }, "EIP-712"),
          algSpec.onChainStatus !== "live"
            ? el("span", { class: "pill pill-warn" }, `${algSpec.id} · OFF-CHAIN`)
            : el("span", { class: "pill pill-ok" }, algSpec.id),
          payload.isDevTestKey ? el("span", { class: "pill pill-danger" }, "DEV TEST KEY") : null,
        ),
      ),
      algSpec.onChainStatus !== "live"
        ? el(
            "div",
            { class: "muted" },
            `Off-chain experimental ${algSpec.fips} key — not verified by Arc's 0x1800…0004 precompile.`,
          )
        : null,
      kvRow("Primary Type", payload.primaryType, false),
      d.name !== undefined ? kvRow("Domain Name", d.name, false) : null,
      d.version !== undefined ? kvRow("Domain Version", d.version, false) : null,
      kvRow("Domain Chain ID", domainChainDisplay),
      d.verifyingContract !== undefined
        ? kvRow(
            "Verifying Contract",
            d.verifyingContract +
              (d.verifyingContract === "0x0000000000000000000000000000000000000000"
                ? " (ZERO ADDRESS)"
                : ""),
          )
        : kvRow("Verifying Contract", "(omitted in domain)"),
      d.salt !== undefined ? kvRow("Domain Salt (32 B)", d.salt) : null,
      kvRow("Extension-Computed Digest (32 B)", payload.computedDigestHex),
      kvRow("Domain Separator (32 B)", payload.domainSeparatorHex),
      kvRow("Struct Hash (32 B)", payload.structHashHex),
      kvRow(`Signing Public Key (${algSpec.publicKeyBytes} B)`, formatPkDisplay(payload.publicKey)),
    );
    root.appendChild(details);

    const fieldsCard = el(
      "div",
      { class: "card" },
      el(
        "div",
        { class: "row" },
        el("span", { class: "section-title" }, createIcon("layers", 13), `Typed Fields (${payload.primaryType})`),
        el("span", { class: "pill pill-muted" }, `${payload.displayRows.length} fields`),
      ),
    );
    for (const row of payload.displayRows) {
      fieldsCard.appendChild(kvRow(`${row.path} (${row.type})`, row.value));
    }
    if (payload.displayTruncated) {
      fieldsCard.appendChild(
        el(
          "div",
          { class: "muted" },
          "Additional fields were hashed into the EIP-712 digest above (preview capped for readability).",
        ),
      );
    }
    root.appendChild(fieldsCard);

    const untrusted = renderUntrustedBox(payload.untrustedHumanSummary);
    if (untrusted) root.appendChild(untrusted);
  } else if (payload.kind === "signRaw") {
    const warnCard = el(
      "div",
      { class: "card card-danger" },
      el(
        "div",
        { class: "row" },
        el("span", { class: "section-title" }, createIcon("alert", 13), "Opaque Raw Message Request"),
        el("span", { class: "pill pill-danger" }, "OPAQUE / BLIND SIGNING"),
      ),
      el(
        "div",
        {},
        "WARNING: This request signs raw bytes directly without ArcPQDigestV1 or EIP-712 domain separation. Arc PQ Signer cannot verify chain, contract, nonce, or expiry bindings.",
      ),
      payload.isDevTestKey ? el("span", { class: "pill pill-danger" }, "DEV TEST KEY") : null,
      kvRow("Algorithm", `${algSpec.id} (${algSpec.fips})`, false),
      kvRow(`Raw Message (${payload.messageByteLength} bytes)`, payload.messageHex.slice(0, 260) + (payload.messageHex.length > 260 ? "…" : "")),
      kvRow(`Signing Public Key (${algSpec.publicKeyBytes} B)`, formatPkDisplay(payload.publicKey)),
    );
    const ackBox = el("input", { type: "checkbox", checked: blindAckChecked });
    ackBox.addEventListener("change", () => {
      blindAckChecked = ackBox.checked;
      render();
    });
    warnCard.appendChild(
      el(
        "label",
        { class: "check-row" },
        ackBox,
        el("span", {}, "I understand this is opaque blind signing without structured domain separation."),
      ),
    );
    root.appendChild(warnCard);

    const untrusted = renderUntrustedBox(payload.untrustedHumanSummary);
    if (untrusted) root.appendChild(untrusted);
  }

  const rejectBtn = el("button", { class: "btn btn-danger", type: "button", disabled: Boolean(busyText) }, "Reject");
  rejectBtn.addEventListener("click", async () => {
    try {
      await sendUiCmd("REJECT_REQUEST", { requestId });
      window.close();
    } catch (e) {
      errorText = e instanceof Error ? e.message : "Reject failed";
      render();
    }
  });

  const isGuardActive = Date.now() < approveGuardUntil;
  const approveDisabled =
    isGuardActive ||
    Boolean(busyText) ||
    (payload.kind === "signRaw" && !blindAckChecked);
  const approveLabel =
    payload.kind === "connect" ? "Approve Connection" : `Sign with ${activeAlgorithm}`;
  const approveBtn = el(
    "button",
    { class: "btn btn-primary", type: "button", disabled: approveDisabled },
    createIcon("shield", 14),
    approveLabel,
  );
  approveBtn.addEventListener("click", async () => {
    if (Date.now() < approveGuardUntil) return;
    busyText =
      payload.kind === "connect"
        ? "Granting origin permission..."
        : activeAlgorithm === "SLH-DSA-SHA2-128s"
          ? "Signing SLH-DSA-SHA2-128s in background worker (~1-2s pure JS)..."
          : `Signing ${activeAlgorithm} in background worker...`;
    errorText = null;
    render();
    try {
      await sendUiCmd("APPROVE_REQUEST", {
        requestId,
        blindSignAcknowledged: blindAckChecked,
      });
      window.close();
    } catch (e) {
      busyText = null;
      errorText = e instanceof Error ? e.message : "Approval failed";
      render();
    }
  });

  root.appendChild(el("div", { class: "row" }, rejectBtn, approveBtn));
}

async function loadPending() {
  try {
    const res = await sendUiCmd<{
      request: PendingRequestRecord | null;
      unlocked: boolean;
      passkeyMeta?: PasskeyMeta;
    }>("GET_PENDING_REQUEST", { requestId });
    pending = res.request;
    unlocked = res.unlocked;
    passkeyMeta = res.passkeyMeta ?? { enabled: false };
  } catch (e) {
    errorText = e instanceof Error ? e.message : "Failed to load request";
  }
  armApproveGuard();
  render();
}

if (typeof window !== "undefined" && typeof document !== "undefined") {
  window.addEventListener("focus", () => {
    armApproveGuard();
    render();
  });
  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "visible") {
      armApproveGuard();
      render();
    }
  });
  void loadPending();
}
