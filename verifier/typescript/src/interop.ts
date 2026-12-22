/**
 * Offline checks for the cross-WG interop fixtures that are not nachweis/v1:
 * ACP approved-state binding and x402 signed delivery receipts.
 *
 * These documents are synthetic test vectors. The checks recompute RFC 8785
 * canonical bytes, SHA-256 hashes, Ed25519 signatures and hash-chain links.
 * They do not charge, settle, or decide a checkout.
 */
import { createHash } from "node:crypto";
import { canonicalize, didKeyToEd25519, ed25519Ok, GENESIS, type PinnedKeys } from "./index.js";

const sha256Hex = (data: string | Uint8Array) => createHash("sha256").update(data).digest("hex");
const prefixed = (hex: string) => "sha256:" + hex;

const isObj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === "object" && !Array.isArray(v);

function pubOf(did: unknown): Uint8Array | null {
  if (typeof did !== "string") return null;
  try { return didKeyToEd25519(did); } catch { return null; }
}

function pinnedSet(p: PinnedKeys): Set<string> | undefined {
  if (p === undefined || (Array.isArray(p) && p.length === 0)) return undefined;
  return new Set([p].flat().map((k) => k.split("#")[0]));
}

function pinCheck(did: unknown, pinned: Set<string> | undefined, role: string): string | undefined {
  if (!pinned) return undefined;
  if (typeof did !== "string" || !pinned.has(did.split("#")[0])) {
    return `FAIL (${String(did)} is not a pinned ${role} key)`;
  }
  return undefined;
}

function withoutSigs(obj: Record<string, unknown>, keys: string[]): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(obj)) if (!keys.includes(k)) out[k] = v;
  return out;
}

function hashState(state: unknown): { canonical: string; hash: string } | null {
  try {
    const canonical = canonicalize(state);
    return { canonical, hash: prefixed(sha256Hex(canonical)) };
  } catch {
    return null;
  }
}

function verifyJcsSig(did: unknown, sig: unknown, value: unknown): boolean {
  const pub = pubOf(did);
  if (!pub) return false;
  try {
    return ed25519Ok(pub, sig, Buffer.from(canonicalize(value)));
  } catch {
    return false;
  }
}

export type AcpBindingReport = {
  kind: "acp-approved-state-binding";
  format: unknown;
  vector: unknown;
  ok: boolean;
  verdict: "verified" | "not_verified";
  canonical: string;
  approvedStateHash: string;
  buyerSignature: string;
  liveSessionHash: string;
  binding: string;
  outcome: string;
  sellerSignature: string;
  charged: boolean | null;
  recalculated: boolean | null;
  warnings: string[];
  serverKey?: string;
  buyerKey?: string;
};

/** Recompute the approved-state digest and check the buyer (and, when present, seller) signatures. */
export function verifyAcpApprovedStateBinding(doc: any, opts: { serverKey?: PinnedKeys } = {}): AcpBindingReport {
  const warnings: string[] = [];
  const pinned = pinnedSet(opts.serverKey);
  const vector = doc?.vector ?? null;
  const approved = hashState(doc?.approved_state);
  const canonicalOk = !!approved && doc?.canonical === approved.canonical;
  const hashOk = !!approved && doc?.approved_state_hash === approved.hash;

  let buyerSignature = "NOT_CHECKED";
  let liveSessionHash = "NOT_CHECKED";
  let binding = "NOT_CHECKED";
  let outcome = "NOT_CHECKED";
  let sellerSignature = "NOT_CHECKED";
  let charged: boolean | null = null;
  let recalculated: boolean | null = null;

  if (vector !== "canonical-state") {
    buyerSignature = verifyJcsSig(doc?.buyer, doc?.buyer_signature, doc?.approved_state) ? "OK" : "FAIL";
    const live = hashState(doc?.live_session);
    const liveStoredOk = !!live && doc?.live_session_canonical === live.canonical && doc?.live_session_hash === live.hash;
    liveSessionHash = liveStoredOk ? "OK" : "FAIL";
    const hashesMatch = !!approved && !!live && approved.hash === live.hash;
    binding = hashesMatch ? "MATCH" : "MISMATCH";

    if (vector === "match") {
      const complete = isObj(doc?.complete) ? doc.complete : null;
      charged = complete && typeof complete.charged === "boolean" ? complete.charged : null;
      recalculated = complete && typeof complete.recalculated === "boolean" ? complete.recalculated : null;
      const fieldsOk = !!complete
        && complete.charged === true
        && complete.recalculated === false
        && complete.approved_state_hash === doc.approved_state_hash
        && complete.live_session_hash === doc.live_session_hash
        && hashesMatch;
      outcome = fieldsOk ? "OK" : "FAIL";
      sellerSignature = complete && verifyJcsSig(doc?.seller, complete.signature, withoutSigs(complete, ["signature"]))
        ? "OK" : "FAIL";
    } else if (vector === "refusal") {
      const refusal = isObj(doc?.refusal) ? doc.refusal : null;
      charged = refusal && typeof refusal.charged === "boolean" ? refusal.charged : (doc?.complete?.charged ?? null);
      recalculated = refusal && typeof refusal.recalculated === "boolean" ? refusal.recalculated : (doc?.complete?.recalculated ?? null);
      const fieldsOk = !!refusal
        && refusal.charged === false
        && refusal.recalculated === false
        && refusal.approved_state_hash === (approved?.hash ?? doc.approved_state_hash)
        && refusal.live_session_hash === (live?.hash ?? doc.live_session_hash)
        && refusal.approved_state_hash !== refusal.live_session_hash
        && !hashesMatch
        && doc?.complete?.charged === false
        && doc?.complete?.recalculated === false;
      outcome = fieldsOk ? "OK" : "FAIL";
      sellerSignature = refusal && verifyJcsSig(doc?.seller, refusal.signature, withoutSigs(refusal, ["signature"]))
        ? "OK" : "FAIL";
    } else if (vector === "claimed-match") {
      const complete = isObj(doc?.complete) ? doc.complete : null;
      charged = complete && typeof complete.charged === "boolean" ? complete.charged : null;
      recalculated = complete && typeof complete.recalculated === "boolean" ? complete.recalculated : null;
      // A claimed match whose live session no longer hashes to the approved state fails,
      // even if the stored live_session_hash was left as the approved digest.
      outcome = hashesMatch && complete?.charged === true ? "OK" : "FAIL";
      sellerSignature = complete && verifyJcsSig(doc?.seller, complete.signature, withoutSigs(complete, ["signature"]))
        ? "OK" : "FAIL";
      if (!hashesMatch) binding = "MISMATCH";
    } else {
      outcome = "FAIL";
      warnings.push(`unknown vector ${JSON.stringify(vector)}`);
    }
  }

  const sellerDid = doc?.seller ?? doc?.server;
  const sellerPin = sellerDid === undefined ? undefined : pinCheck(sellerDid, pinned, "seller");
  if (pinned && typeof sellerDid === "string" && !pinned.has(sellerDid.split("#")[0])) {
    warnings.push("seller key is not in the pinned set");
  }

  const checks = [canonicalOk, hashOk];
  if (vector !== "canonical-state") {
    checks.push(buyerSignature === "OK", liveSessionHash === "OK", outcome === "OK", sellerSignature === "OK");
    if (vector === "match") checks.push(binding === "MATCH");
    if (vector === "refusal" || vector === "claimed-match") checks.push(binding === "MISMATCH");
    if (vector === "claimed-match") checks.push(false); // claimed match against a drifted session never verifies
  }
  if (sellerPin) checks.push(false);

  const ok = checks.every(Boolean);
  const report: AcpBindingReport = {
    kind: "acp-approved-state-binding",
    format: doc?.format ?? null,
    vector,
    ok,
    verdict: ok ? "verified" : "not_verified",
    canonical: canonicalOk ? "OK" : "FAIL",
    approvedStateHash: hashOk ? "OK" : "FAIL",
    buyerSignature,
    liveSessionHash,
    binding,
    outcome,
    sellerSignature,
    charged,
    recalculated,
    warnings,
  };
  if (sellerPin) report.serverKey = sellerPin;
  return report;
}

export type X402ReceiptReport = {
  index: number;
  kind: unknown;
  hash: string;
  prevHash: string;
  paymentPayloadHash: string;
  responseBodyHash: string;
  sellerSignature: string;
  buyerSignature: string;
};

export type X402LogReport = {
  kind: "x402-signed-delivery-receipt";
  format: unknown;
  ok: boolean;
  verdict: "verified" | "not_verified";
  chain: string;
  receipts: X402ReceiptReport[];
  warnings: string[];
  serverKey?: string;
};

const RECEIPT_SIGN_FIELDS = [
  "kind", "payment_payload_hash", "response_body_hash", "resource_url", "timestamp", "reason", "prev_hash",
] as const;

function receiptSignBody(r: Record<string, unknown>): Record<string, unknown> {
  const body: Record<string, unknown> = {};
  for (const k of RECEIPT_SIGN_FIELDS) body[k] = r[k] ?? null;
  return body;
}

function payloadHash(payload: unknown): string | null {
  if (payload === undefined) return null;
  try { return prefixed(sha256Hex(canonicalize(payload))); } catch { return null; }
}

function bodyHash(body: unknown): string | null {
  if (body === null || body === undefined) return null;
  if (typeof body !== "string") return null;
  return prefixed(sha256Hex(body));
}

/** Verify an append-only hash-chained log of seller-signed delivery and refusal receipts. */
export function verifyX402SignedDeliveryReceipt(doc: any, opts: { serverKey?: PinnedKeys } = {}): X402LogReport {
  const warnings: string[] = [];
  const pinned = pinnedSet(opts.serverKey);
  const sellerPin = pinCheck(doc?.seller ?? doc?.server, pinned, "seller");
  const list = Array.isArray(doc?.receipts) ? doc.receipts : [];
  const receipts: X402ReceiptReport[] = [];
  let prev = GENESIS;
  let chainOk = list.length > 0;
  if (list.length === 0) warnings.push("receipt log is empty");

  for (let i = 0; i < list.length; i++) {
    const r = isObj(list[i]) ? list[i] as Record<string, unknown> : {};
    const expectedPayload = payloadHash(r.payment_payload);
    const expectedBody = r.response_body === null || r.response_body === undefined ? null : bodyHash(r.response_body);
    const payloadOk = expectedPayload !== null && r.payment_payload_hash === expectedPayload;
    const bodyOk = (r.response_body === null || r.response_body === undefined)
      ? r.response_body_hash === null
      : expectedBody !== null && r.response_body_hash === expectedBody;
    const signBody = receiptSignBody(r);
    const chainBody = { ...signBody, seller_signature: r.seller_signature ?? null, buyer_signature: r.buyer_signature ?? null };
    let recomputed = "";
    try { recomputed = sha256Hex(canonicalize(chainBody)); } catch { recomputed = ""; }
    const hashOk = typeof r.hash === "string" && r.hash === recomputed;
    const prevOk = r.prev_hash === prev;
    const sellerOk = verifyJcsSig(doc?.seller, r.seller_signature, signBody);
    let buyerOk = "ABSENT";
    if (r.buyer_signature !== undefined && r.buyer_signature !== null) {
      buyerOk = verifyJcsSig(doc?.buyer, r.buyer_signature, signBody) ? "OK" : "FAIL";
    }
    const kindOk = r.kind === "delivery" || r.kind === "refusal";
    const refusalOk = r.kind !== "refusal" || r.reason === "timeout" || r.reason === "payload_mismatch" || r.reason === "policy_block";
    const deliveryOk = r.kind !== "delivery" || (typeof r.response_body === "string" && r.reason === null);
    if (!prevOk || !hashOk) chainOk = false;
    receipts.push({
      index: i,
      kind: r.kind ?? null,
      hash: hashOk ? "OK" : "FAIL",
      prevHash: prevOk ? "OK" : "FAIL",
      paymentPayloadHash: payloadOk ? "OK" : "FAIL",
      responseBodyHash: bodyOk ? "OK" : "FAIL",
      sellerSignature: sellerOk ? "OK" : "FAIL",
      buyerSignature: buyerOk,
    });
    if (!kindOk || !refusalOk || !deliveryOk || !payloadOk || !bodyOk || !sellerOk || buyerOk === "FAIL") chainOk = false;
    prev = typeof r.hash === "string" ? r.hash : "";
  }

  const ok = chainOk && !sellerPin;
  const report: X402LogReport = {
    kind: "x402-signed-delivery-receipt",
    format: doc?.format ?? null,
    ok,
    verdict: ok ? "verified" : "not_verified",
    chain: chainOk ? "OK" : "FAIL",
    receipts,
    warnings,
  };
  if (sellerPin) report.serverKey = sellerPin;
  return report;
}
