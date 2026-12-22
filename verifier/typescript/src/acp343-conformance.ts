/**
 * Seller-side conformance runner for ACP PR #343
 * (`examples/unreleased/conformance.approved_completion.json`).
 *
 * Recomputes the §4.4.1 `approved_purchase` digest (SHA-256 over RFC 8785
 * `[[id, quantity, total], ...]`), enforces `expected_revision` then the
 * digest, and applies §6.9 retries against the digest stored with the first
 * recorded outcome. Each `409` is retained as a refusal record with the
 * `approved_purchase` received, the recomputed values, the code, and nothing
 * charged. A seller-signed refusal wraps that record as a Prokura extension.
 * This runner does not move money.
 */
import { createHash, createPrivateKey, createPublicKey, sign, type KeyObject } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { canonicalize, didKeyToEd25519, ed25519Ok } from "./index.js";

const sha256Hex = (data: string | Uint8Array) => createHash("sha256").update(data).digest("hex");

export const ACP343_PR = {
  repo: "agentic-commerce-protocol/agentic-commerce-protocol",
  pull: 343,
  commit: "13b9b7ac2bdbf46228d3091b56be6c03b5348fb2",
  file: "examples/unreleased/conformance.approved_completion.json",
} as const;

export const CONFORMANCE_PATH = join(
  dirname(fileURLToPath(import.meta.url)),
  "../../../fixtures/interop/acp-343-approved-state-binding/conformance.approved_completion.json",
);

type Line = [string, number, number];

export type ApprovedPurchase = {
  amount: number;
  currency: string;
  line_items_hash: string;
};

export type Session = {
  revision: string;
  line_items: Line[];
  fulfillment: number;
  tax: number;
  total: number;
  currency: string;
  status: string;
  disclosures?: unknown;
  locale?: unknown;
  links?: unknown;
  fulfillment_options?: unknown;
  marketplace_seller_details?: unknown;
  line_item_fields?: unknown;
  fulfillment_details?: unknown;
};

export type CompleteRequest = {
  idempotency_key?: string;
  expected_revision?: string;
  approved_purchase?: ApprovedPurchase;
  fulfillment_details?: unknown;
  authentication_result?: unknown;
  credential?: string;
  payment_data?: unknown;
  at?: string;
  seller_clock_offset_s?: number;
};

export type RefusalRecord = {
  code: string;
  approved_purchase: ApprovedPurchase | null;
  recomputed: ApprovedPurchase;
  charged_total: 0;
};

export type CompleteResult = {
  status: number | string;
  code?: string;
  type?: string;
  param?: string;
  psp_called: boolean;
  charged_total: number;
  orders_created: number;
  refused_by?: string;
  session_status?: string;
  revision_after?: string;
  revision_after_update?: string;
  message_resolution?: string;
  message_param?: string;
  kind?: string;
  recorded?: boolean;
  stored_digest?: ApprovedPurchase | null;
  recomputed?: ApprovedPurchase;
  refusal_record?: RefusalRecord;
  signed_refusal?: SignedRefusal;
};

export type SignedRefusal = {
  format: "acp-343-signed-refusal/v1";
  code: string;
  param: string;
  charged: false;
  recalculated: false;
  approved_purchase: ApprovedPurchase | null;
  recomputed: ApprovedPurchase;
  expected_revision: string | null;
  current_revision: string;
  seller: string;
  signature: string;
};

export type CaseReport = {
  id: string;
  status?: string;
  match: boolean;
  expected: Record<string, unknown>;
  actual: CompleteResult;
  mismatches: string[];
  signedRefusal: "OK" | "FAIL" | "NOT_APPLICABLE";
  notes: string[];
};

export type SuiteReport = {
  source: typeof ACP343_PR;
  fileSha256: string;
  hashChecks: { id: string; ok: boolean; detail: string }[];
  cases: CaseReport[];
  passed: number;
  failed: number;
  ok: boolean;
};

const B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const b58 = (b: Uint8Array) => {
  let n = BigInt("0x" + Buffer.from(b).toString("hex"));
  let s = "";
  while (n > 0n) { s = B58[Number(n % 58n)] + s; n /= 58n; }
  let pad = 0;
  for (const byte of b) { if (byte === 0) pad++; else break; }
  return "1".repeat(pad) + s;
};
const b64urlPadded = (b: Uint8Array) => {
  const s = Buffer.from(b).toString("base64url");
  return s + "=".repeat((4 - (s.length % 4)) % 4);
};

/** Same throwaway seller key as the existing ACP #343 interop fixtures. */
export function testSellerKey(): { privateKey: KeyObject; did: string } {
  const seed = createHash("sha256")
    .update("prokura-verify/fixtures/interop TEST KEY — not production: acp-343-approved-state-binding/seller")
    .digest();
  const pkcs8 = Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), seed]);
  const privateKey = createPrivateKey({ key: pkcs8, format: "der", type: "pkcs8" });
  const publicKey = createPublicKey(privateKey);
  const raw = Buffer.from(publicKey.export({ format: "jwk" }).x!, "base64url");
  return { privateKey, did: "did:key:z" + b58(Buffer.concat([Buffer.from([0xed, 0x01]), raw])) };
}

export function lineItemsHashInput(lineItems: unknown): Line[] {
  if (!Array.isArray(lineItems)) throw new Error("line_items must be an array");
  return lineItems.map((item, i) => {
    if (Array.isArray(item) && item.length >= 3) {
      return [String(item[0]), Number(item[1]), Number(item[2])];
    }
    if (item && typeof item === "object") {
      const o = item as Record<string, unknown>;
      const totals = Array.isArray(o.totals) ? o.totals as Record<string, unknown>[] : [];
      const totalEntry = totals.find((t) => t?.type === "total");
      const total = totalEntry && typeof (totalEntry.amount as unknown) === "number"
        ? Number(totalEntry.amount)
        : Number(o.total);
      return [String(o.id), Number(o.quantity), total];
    }
    throw new Error(`line_items[${i}] is not a hashable line`);
  });
}

/** §4.4.1: lowercase hex SHA-256 over UTF-8 RFC 8785 `[[id, quantity, total], ...]`. */
export function lineItemsHash(lineItems: unknown): { canonical: string; hash: string; input: Line[] } {
  const input = lineItemsHashInput(lineItems);
  const canonical = canonicalize(input);
  return { canonical, hash: sha256Hex(canonical), input };
}

export function recomputeApprovedPurchase(session: Session): ApprovedPurchase {
  return {
    amount: session.total,
    currency: session.currency,
    line_items_hash: lineItemsHash(session.line_items).hash,
  };
}

function clone<T>(v: T): T {
  return JSON.parse(JSON.stringify(v)) as T;
}

function deepEqual(a: unknown, b: unknown): boolean {
  return canonicalize(a ?? null) === canonicalize(b ?? null);
}

function sessionTotal(session: Session): number {
  const items = session.line_items.reduce((n, [, , total]) => n + total, 0);
  return items + session.fulfillment + session.tax;
}

function parseAt(at: string | undefined, fallback: number): number {
  if (at === undefined) return fallback;
  if (at === "T") return 0;
  if (at === "after T") return 1;
  const m = /^T([+-]\d+)$/.exec(at);
  if (!m) throw new Error(`unrecognised clock ${JSON.stringify(at)}`);
  return Number(m[1]);
}

function bodyKey(req: CompleteRequest): string {
  const { idempotency_key: _k, at: _a, seller_clock_offset_s: _o, ...rest } = req;
  return canonicalize(rest);
}

function purchaseMatches(approved: ApprovedPurchase, live: ApprovedPurchase): boolean {
  return approved.amount === live.amount
    && approved.currency === live.currency
    && approved.line_items_hash === live.line_items_hash;
}

function lineItemField(fields: unknown, index: number, key: string): unknown {
  if (!Array.isArray(fields) || !fields[index] || typeof fields[index] !== "object") return undefined;
  return (fields[index] as Record<string, unknown>)[key];
}

function marketplaceSeller(session: Session): unknown {
  const fromLine = lineItemField(session.line_item_fields, 0, "marketplace_seller_details");
  return fromLine !== undefined ? fromLine : session.marketplace_seller_details;
}

function refusalRecord(code: string, req: CompleteRequest, recomputed: ApprovedPurchase): RefusalRecord {
  return {
    code,
    approved_purchase: req.approved_purchase ? clone(req.approved_purchase) : null,
    recomputed: clone(recomputed),
    charged_total: 0,
  };
}

const REVIEW_PARAM: Record<string, string> = {
  disclosures: "$.line_items[0].disclosures",
  locale: "$.locale",
  links: "$.links[0]",
  fulfillment_options: "$.fulfillment_options[0].latest_delivery_time",
  marketplace_seller_details: "$.line_items[0].marketplace_seller_details",
};

type Recorded = {
  body: string;
  approved: ApprovedPurchase | null;
  result: CompleteResult;
  committed: boolean;
};

class Seller {
  session: Session;
  tokenExpiresAt: number | null;
  issuer: string | null;
  heldCredential: string | null = null;
  records = new Map<string, Recorded>();
  refusals: RefusalRecord[] = [];
  chargedTotal = 0;
  ordersCreated = 0;
  lastChangedField: string | null = null;
  seller = testSellerKey();

  constructor(raw: Record<string, unknown>, tokenExpiresAt: number | null, issuer: string | null) {
    this.session = {
      revision: String(raw.revision),
      line_items: lineItemsHashInput(raw.line_items),
      fulfillment: Number(raw.fulfillment ?? 0),
      tax: Number(raw.tax ?? 0),
      total: Number(raw.total),
      currency: typeof raw.currency === "string" ? raw.currency : "usd",
      status: "open",
      disclosures: raw.disclosures,
      locale: raw.locale,
      links: raw.links,
      fulfillment_options: raw.fulfillment_options,
      marketplace_seller_details: raw.marketplace_seller_details,
      line_item_fields: raw.line_item_fields,
      fulfillment_details: raw.fulfillment_details,
    };
    this.tokenExpiresAt = tokenExpiresAt;
    this.issuer = issuer;
  }

  applyUpdate(update: Record<string, unknown> | undefined) {
    if (!update) return;
    const before = clone(this.session);
    for (const key of ["fulfillment", "tax", "disclosures", "locale", "links", "fulfillment_options", "marketplace_seller_details", "line_item_fields", "fulfillment_details"] as const) {
      if (Object.hasOwn(update, key)) (this.session as Record<string, unknown>)[key] = clone(update[key]);
    }
    this.session.total = sessionTotal(this.session);
    const buyerVisible = !deepEqual(
      { ...before, revision: null, status: null, total: null },
      { ...this.session, revision: null, status: null, total: null },
    ) || before.total !== this.session.total;
    if (typeof update.new_revision === "string") this.session.revision = update.new_revision;
    else if (typeof update.revision_after === "string") this.session.revision = update.revision_after;
    else if (buyerVisible) this.session.revision = this.session.revision + "+";
    if (typeof update.session_status_after === "string" && update.session_status_after !== "not authentication_required") {
      this.session.status = update.session_status_after;
    } else if (buyerVisible && this.session.status === "authentication_required") {
      this.session.status = "open";
      this.heldCredential = null;
    }
    this.lastChangedField = changedField(before, this.session);
  }

  applyCompleteFulfillment(details: unknown) {
    if (details === undefined) return false;
    if (deepEqual(details, this.session.fulfillment_details)) return false;
    this.session.fulfillment_details = clone(details);
    this.session.revision = this.session.revision + "+";
    this.lastChangedField = "fulfillment_details";
    return true;
  }

  retainRefusal(code: string, req: CompleteRequest, recomputed: ApprovedPurchase): RefusalRecord {
    const record = refusalRecord(code, req, recomputed);
    this.refusals.push(record);
    return clone(record);
  }

  markCommitted(key: string | undefined, committed: boolean) {
    if (!key) return;
    const rec = this.records.get(key);
    if (rec) rec.committed = committed;
  }

  signRefusal(code: string, param: string, req: CompleteRequest, recomputed: ApprovedPurchase): SignedRefusal {
    const body = {
      format: "acp-343-signed-refusal/v1" as const,
      code,
      param,
      charged: false as const,
      recalculated: false as const,
      approved_purchase: req.approved_purchase ?? null,
      recomputed,
      expected_revision: req.expected_revision ?? null,
      current_revision: this.session.revision,
      seller: this.seller.did,
    };
    const signature = b64urlPadded(sign(null, Buffer.from(canonicalize(body)), this.seller.privateKey));
    return { ...body, signature };
  }

  complete(req: CompleteRequest, opts: { inject?: "5xx" | "authentication_required" } = {}): CompleteResult {
    const pspClock = parseAt(req.at, 0);
    const recomputed = recomputeApprovedPurchase(this.session);
    const key = req.idempotency_key;
    if (key && this.records.has(key)) {
      const rec = this.records.get(key)!;
      if (rec.body !== bodyKey(req) || (req.approved_purchase && rec.approved && !purchaseMatches(req.approved_purchase, rec.approved))) {
        return {
          status: 422, code: "idempotency_conflict", type: "invalid_request",
          psp_called: false, charged_total: this.chargedTotal, orders_created: this.ordersCreated,
          recomputed,
        };
      }
      if (rec.committed || rec.result.status === 409 || rec.result.session_status === "authentication_required") {
        return { ...clone(rec.result), recorded: true, psp_called: false, stored_digest: rec.approved };
      }
    }

    this.applyCompleteFulfillment(req.fulfillment_details);
    const live = recomputeApprovedPurchase(this.session);

    if (req.expected_revision !== undefined && req.expected_revision !== this.session.revision) {
      const result: CompleteResult = {
        status: 409, code: "session_changed", type: "invalid_request", param: "$.expected_revision",
        psp_called: false, charged_total: 0, orders_created: this.ordersCreated,
        session_status: this.session.status, revision_after: this.session.revision,
        recomputed: live,
      };
      if (this.lastChangedField && REVIEW_PARAM[this.lastChangedField]) {
        result.message_resolution = "requires_buyer_review";
        result.message_param = REVIEW_PARAM[this.lastChangedField];
      }
      result.refusal_record = this.retainRefusal("session_changed", req, live);
      result.signed_refusal = this.signRefusal("session_changed", "$.expected_revision", req, live);
      this.record(key, req, result, false);
      return result;
    }

    if (req.approved_purchase && !purchaseMatches(req.approved_purchase, live)) {
      const result: CompleteResult = {
        status: 409, code: "purchase_changed", type: "invalid_request", param: "$.approved_purchase",
        psp_called: false, charged_total: 0, orders_created: this.ordersCreated,
        session_status: this.session.status, revision_after: this.session.revision,
        recomputed: live,
      };
      result.refusal_record = this.retainRefusal("purchase_changed", req, live);
      result.signed_refusal = this.signRefusal("purchase_changed", "$.approved_purchase", req, live);
      this.record(key, req, result, false);
      return result;
    }

    if (this.session.status === "authentication_required") {
      if (req.payment_data === "absent" || req.authentication_result === undefined) {
        const result: CompleteResult = {
          status: 400, type: "invalid_request", code: "requires_3ds", param: "$.authentication_result",
          psp_called: false, charged_total: 0, orders_created: this.ordersCreated,
          session_status: this.session.status, revision_after: this.session.revision, recomputed: live,
        };
        this.record(key, req, result, false);
        return result;
      }
      if (req.credential && this.heldCredential && req.credential !== this.heldCredential) {
        const result: CompleteResult = {
          status: 400, type: "invalid_request", param: "$.payment_data.instrument.credential",
          psp_called: false, charged_total: 0, orders_created: this.ordersCreated,
          session_status: this.session.status, revision_after: this.session.revision, recomputed: live,
        };
        this.record(key, req, result, false);
        return result;
      }
    }

    if (this.tokenExpiresAt !== null && pspClock > this.tokenExpiresAt) {
      const result: CompleteResult = {
        status: "refused as for an expired token",
        refused_by: "delegated_token",
        psp_called: true, charged_total: 0, orders_created: this.ordersCreated,
        session_status: this.session.status, revision_after: this.session.revision, recomputed: live,
      };
      this.record(key, req, result, false);
      return result;
    }

    if (opts.inject === "5xx") {
      return {
        status: 500, psp_called: true, charged_total: 0, orders_created: this.ordersCreated,
        session_status: this.session.status, revision_after: this.session.revision, recomputed: live,
      };
    }

    const issuer = this.issuer ?? "";
    const wantsHold = opts.inject === "authentication_required"
      || issuer === "requires authentication for this charge";
    const noMetadata = issuer.includes("no authentication_metadata");
    const secondChallenge = issuer.includes("asks for authentication again");

    if (this.session.status === "authentication_required" && secondChallenge) {
      const result: CompleteResult = {
        status: "decline", kind: "decline", session_status: "open",
        psp_called: true, charged_total: 0, orders_created: this.ordersCreated,
        revision_after: this.session.revision, recomputed: live,
      };
      this.session.status = "open";
      this.record(key, req, result, false);
      return result;
    }

    if (wantsHold && !noMetadata && req.authentication_result === undefined) {
      this.session.status = "authentication_required";
      this.heldCredential = req.credential ?? "spt_A";
      const result: CompleteResult = {
        status: 200, session_status: "authentication_required",
        psp_called: true, charged_total: 0, orders_created: 0,
        revision_after: this.session.revision, recomputed: live,
      };
      this.record(key, req, result, false);
      return result;
    }

    if (noMetadata) {
      const result: CompleteResult = {
        status: "decline (payment_declined or similar)", kind: "decline",
        session_status: this.session.status,
        psp_called: true, charged_total: 0, orders_created: this.ordersCreated,
        revision_after: this.session.revision, recomputed: live,
      };
      this.record(key, req, result, false);
      return result;
    }

    this.chargedTotal = this.session.total;
    this.ordersCreated += 1;
    this.session.status = "completed";
    const result: CompleteResult = {
      status: 200, psp_called: true, charged_total: this.chargedTotal,
      orders_created: this.ordersCreated, session_status: this.session.status,
      revision_after: this.session.revision, revision_after_update: this.session.revision,
      recomputed: live, stored_digest: req.approved_purchase ?? live,
    };
    if (!req.expected_revision && req.approved_purchase) result.refused_by = "not approved_purchase";
    this.record(key, req, result, true);
    return result;
  }

  private record(key: string | undefined, req: CompleteRequest, result: CompleteResult, committed: boolean) {
    if (!key) return;
    this.records.set(key, {
      body: bodyKey(req),
      approved: req.approved_purchase ? clone(req.approved_purchase) : null,
      result: clone(result),
      committed,
    });
  }
}

function changedField(before: Session, after: Session): string | null {
  for (const key of ["disclosures", "locale", "links", "fulfillment_options"] as const) {
    if (!deepEqual(before[key], after[key])) return key;
  }
  if (!deepEqual(marketplaceSeller(before), marketplaceSeller(after))) return "marketplace_seller_details";
  if (before.fulfillment !== after.fulfillment) return "fulfillment";
  if (before.tax !== after.tax) return "tax";
  return null;
}

function asComplete(raw: Record<string, unknown> | undefined): CompleteRequest {
  return (raw ?? {}) as CompleteRequest;
}

function firstRequest(first: Record<string, unknown>): CompleteRequest {
  return {
    idempotency_key: first.idempotency_key as string | undefined,
    expected_revision: first.expected_revision as string | undefined,
    approved_purchase: first.approved_purchase as ApprovedPurchase | undefined,
    credential: first.credential as string | undefined,
    at: first.at as string | undefined,
  };
}

export function runCase(c: Record<string, unknown>): CompleteResult {
  const token = c.token && typeof c.token === "object" ? (c.token as Record<string, unknown>).expires_at : undefined;
  const first = c.first && typeof c.first === "object" ? c.first as Record<string, unknown> : undefined;
  const tokenAt = typeof token === "string" ? parseAt(token, 0)
    : typeof first?.token_expires_at === "string" ? parseAt(first.token_expires_at as string, 0)
    : (c.token || first?.token_expires_at ? 0 : null);
  const issuer = typeof c.issuer === "string" ? c.issuer : null;
  const seller = new Seller(c.session as Record<string, unknown>, tokenAt, issuer);
  const update = c.update && typeof c.update === "object" ? c.update as Record<string, unknown> : undefined;
  const firstIs409 = typeof first?.result === "string" && String(first.result).startsWith("409");

  if (update && first && firstIs409) seller.applyUpdate(update);

  if (first) {
    const inject = first.result === "5xx" ? "5xx"
      : first.result === "200 authentication_required" ? "authentication_required"
      : undefined;
    seller.complete(firstRequest(first), { inject });
    if (typeof first.committed === "boolean") {
      seller.markCommitted(first.idempotency_key as string | undefined, first.committed);
    }
  }

  if (update && !(first && firstIs409)) seller.applyUpdate(update);

  const complete = asComplete(c.complete as Record<string, unknown>);
  if (first?.credential && complete.credential === undefined && complete.authentication_result !== undefined) {
    complete.credential = first.credential as string;
  }
  const result = seller.complete(complete);
  if (update && typeof update.new_revision === "string") {
    result.revision_after_update = seller.session.revision;
  }
  return result;
}

function statusMatches(expected: unknown, actual: CompleteResult): boolean {
  if (expected === undefined) return true;
  if (typeof expected === "number") return actual.status === expected;
  if (expected === "4xx") return typeof actual.status === "number" && actual.status >= 400 && actual.status < 500;
  if (typeof expected === "string" && expected.startsWith("decline")) return actual.kind === "decline" || String(actual.status).startsWith("decline");
  if (expected === "refused as for an expired token") return actual.refused_by === "delegated_token";
  return actual.status === expected;
}

function matchExpect(expect: Record<string, unknown>, actual: CompleteResult): string[] {
  const mismatches: string[] = [];
  if (!statusMatches(expect.status, actual)) mismatches.push(`status: expected ${JSON.stringify(expect.status)}, got ${JSON.stringify(actual.status)}`);
  for (const key of ["code", "type", "param", "psp_called", "charged_total", "orders_created", "refused_by", "session_status", "revision_after", "revision_after_update", "message_resolution", "message_param"] as const) {
    if (!Object.hasOwn(expect, key)) continue;
    if ((actual as Record<string, unknown>)[key] !== expect[key]) {
      mismatches.push(`${key}: expected ${JSON.stringify(expect[key])}, got ${JSON.stringify((actual as Record<string, unknown>)[key])}`);
    }
  }
  if (Object.hasOwn(expect, "refusal_record")) {
    if (!deepEqual(actual.refusal_record ?? null, expect.refusal_record ?? null)) {
      mismatches.push(`refusal_record: expected ${JSON.stringify(expect.refusal_record)}, got ${JSON.stringify(actual.refusal_record ?? null)}`);
    }
  }
  if (typeof expect.session_status_not === "string" && actual.session_status === expect.session_status_not) {
    mismatches.push(`session_status_not: got ${actual.session_status}`);
  }
  if (typeof expect.not === "string" && expect.not.includes("decline") && (actual.kind === "decline" || String(actual.status).includes("decline"))) {
    mismatches.push(`not: outcome was a decline`);
  }
  return mismatches;
}

export function verifySignedRefusal(refusal: SignedRefusal | undefined, sellerDid: string): "OK" | "FAIL" | "NOT_APPLICABLE" {
  if (!refusal) return "NOT_APPLICABLE";
  if (refusal.seller !== sellerDid) return "FAIL";
  if (refusal.charged !== false || refusal.recalculated !== false) return "FAIL";
  const { signature, ...body } = refusal;
  try {
    const pub = didKeyToEd25519(sellerDid);
    return ed25519Ok(pub, signature, Buffer.from(canonicalize(body))) ? "OK" : "FAIL";
  } catch {
    return "FAIL";
  }
}

export function loadConformance(path = CONFORMANCE_PATH): { doc: any; sha256: string; raw: string } {
  const raw = readFileSync(path, "utf8");
  return { doc: JSON.parse(raw), sha256: sha256Hex(raw), raw };
}

export function runSuite(path = CONFORMANCE_PATH): SuiteReport {
  const { doc, sha256 } = loadConformance(path);
  const seller = testSellerKey();
  const hashChecks: SuiteReport["hashChecks"] = [];

  const fileHash = lineItemsHash(doc.line_items_hash_input);
  hashChecks.push({
    id: "file.line_items_hash",
    ok: fileHash.hash === doc.line_items_hash && fileHash.canonical === canonicalize(doc.line_items_hash_input),
    detail: `canonical=${fileHash.canonical} hash=${fileHash.hash}`,
  });

  const cases: CaseReport[] = [];
  for (const c of doc.cases as Record<string, unknown>[]) {
    const notes: string[] = [];
    if (c.status === "proposed") notes.push("vector marked proposed");
    if (c.line_items_hash_input) {
      const h = lineItemsHash(c.line_items_hash_input);
      const expected = ((c.complete as CompleteRequest)?.approved_purchase)?.line_items_hash;
      hashChecks.push({
        id: `${c.id}.line_items_hash`,
        ok: !expected || h.hash === expected,
        detail: `canonical=${h.canonical} hash=${h.hash}`,
      });
    } else {
      const session = c.session as Record<string, unknown>;
      const h = lineItemsHash(session.line_items);
      hashChecks.push({
        id: `${c.id}.session_line_items_hash`,
        ok: true,
        detail: `canonical=${h.canonical} hash=${h.hash}`,
      });
    }
    const actual = runCase(c);
    const expected = (c.expect ?? {}) as Record<string, unknown>;
    const mismatches = matchExpect(expected, actual);
    const signedRefusal = actual.status === 409 ? verifySignedRefusal(actual.signed_refusal, seller.did) : "NOT_APPLICABLE";
    if (actual.status === 409 && signedRefusal !== "OK") mismatches.push(`signed refusal ${signedRefusal}`);
    if (actual.code === "purchase_changed" && actual.charged_total !== 0) mismatches.push("purchase_changed charged");
    cases.push({
      id: String(c.id),
      status: typeof c.status === "string" ? c.status : undefined,
      match: mismatches.length === 0,
      expected,
      actual,
      mismatches,
      signedRefusal,
      notes,
    });
  }

  const failed = cases.filter((c) => !c.match).length + hashChecks.filter((h) => !h.ok).length;
  return {
    source: ACP343_PR,
    fileSha256: sha256,
    hashChecks,
    cases,
    passed: cases.filter((c) => c.match).length,
    failed,
    ok: failed === 0,
  };
}

export function formatSuite(report: SuiteReport): string {
  const lines = [
    `ACP PR #343 conformance  commit=${report.source.commit}  file_sha256=${report.fileSha256}`,
    `cases ${report.passed}/${report.cases.length} matched`,
  ];
  for (const h of report.hashChecks.filter((x) => x.id.startsWith("file.") || x.id.includes("6a") || x.id.includes("6b"))) {
    lines.push(`hash ${h.id} ${h.ok ? "OK" : "FAIL"} ${h.detail}`);
  }
  for (const c of report.cases) {
    const mark = c.match ? "MATCH" : "DIFF";
    const extra = c.mismatches.length ? "  " + c.mismatches.join("; ") : "";
    lines.push(`${mark}  ${c.id}  status=${JSON.stringify(c.actual.status)} code=${c.actual.code ?? "-"} charged=${c.actual.charged_total} signedRefusal=${c.signedRefusal}${extra}`);
  }
  return lines.join("\n") + "\n";
}

const isMain = process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1];
if (isMain) {
  const report = runSuite();
  if (process.argv.includes("--json")) console.log(JSON.stringify(report, null, 2));
  else process.stdout.write(formatSuite(report));
  process.exit(report.ok ? 0 : 1);
}
