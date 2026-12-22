import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import {
  ACP343_PR,
  CONFORMANCE_PATH,
  lineItemsHash,
  loadConformance,
  runCase,
  runSuite,
  testSellerKey,
  verifySignedRefusal,
} from "../src/acp343-conformance.js";
import { canonicalize } from "../src/index.js";

test("ACP #343 conformance file is the PR head vector set", () => {
  const { doc, sha256 } = loadConformance();
  assert.equal(ACP343_PR.commit, "13b9b7ac2bdbf46228d3091b56be6c03b5348fb2");
  assert.equal(sha256, createHash("sha256").update(readFileSync(CONFORMANCE_PATH)).digest("hex"));
  assert.equal(sha256, "8f8538a44950642ea8afce5c89c144114a39d021ef84c5341aa205d7776b295e");
  assert.equal(doc.cases.length, 31);
  assert.equal(doc.line_items_hash, "ebad893fef0800e76ca809a7fad2ef14f37aba1ab54876d1efbcda88e4fe0cba");
});

test("ACP #343 line_items_hash is SHA-256 over JCS [[id, quantity, total], ...]", () => {
  const cap = lineItemsHash([["cap", 1, 3000]]);
  assert.equal(cap.canonical, '[["cap",1,3000]]');
  assert.equal(cap.hash, "ebad893fef0800e76ca809a7fad2ef14f37aba1ab54876d1efbcda88e4fe0cba");
  const two = lineItemsHash([["li_café/1", 1, 3000], ["li_2", 2, 500]]);
  assert.equal(two.canonical, '[["li_café/1",1,3000],["li_2",2,500]]');
  assert.equal(two.hash, "786e4006c1b8b8d3f66914975e37286d698de73566fde5a5d798008300a2be8a");
  const ascii = createHash("sha256")
    .update('[["li_caf\\u00e9/1",1,3000],["li_2",2,500]]')
    .digest("hex");
  assert.equal(ascii, "73f38c0ee400682513e79d4d9263289ded3b9f6b938b435425a808a9da1ad729");
  assert.notEqual(two.hash, ascii);
});

test("ACP #343 every conformance vector matches the seller runner", () => {
  const report = runSuite();
  assert.equal(report.cases.length, 31);
  const failed = report.cases.filter((c) => !c.match);
  assert.deepEqual(failed.map((c) => ({ id: c.id, mismatches: c.mismatches })), []);
  assert.equal(report.ok, true);
  assert.equal(report.passed, 31);
});

test("ACP #343 409 purchase_changed wraps a seller-signed refusal that does not charge", () => {
  const { doc } = loadConformance();
  const partial = doc.cases.find((c: { id: string }) => c.id === "1-partial-amount");
  const actual = runCase(partial);
  assert.equal(actual.status, 409);
  assert.equal(actual.code, "purchase_changed");
  assert.equal(actual.charged_total, 0);
  assert.equal(actual.psp_called, false);
  assert.ok(actual.signed_refusal);
  assert.equal(actual.signed_refusal?.charged, false);
  assert.equal(actual.signed_refusal?.recalculated, false);
  assert.equal(actual.signed_refusal?.approved_purchase?.amount, 3000);
  assert.equal(actual.signed_refusal?.recomputed.amount, 3490);
  const seller = testSellerKey();
  assert.equal(verifySignedRefusal(actual.signed_refusal, seller.did), "OK");
  const tampered = { ...actual.signed_refusal!, charged: true as unknown as false };
  assert.equal(verifySignedRefusal(tampered, seller.did), "FAIL");
});

test("ACP #343 §6.9 retry compares the stored digest, not the live session", () => {
  const { doc } = loadConformance();
  const retry = doc.cases.find((c: { id: string }) => c.id === "3a-retry-after-commit");
  const actual = runCase(retry);
  assert.equal(actual.status, 200);
  assert.equal(actual.charged_total, 3490);
  assert.equal(actual.psp_called, false);
  assert.equal(actual.recorded, true);
  assert.equal(actual.stored_digest?.amount, 3490);
  // After the lost response the live session gained tax (3490 + 276). A live
  // recompute would refuse; the retry returns the recorded 3490 instead.
  assert.equal(retry.update.tax, 276);
  assert.equal(retry.session.total + retry.update.tax, 3766);
});

test("ACP #343 3c marks the first complete committed, then rejects a different digest", () => {
  const { doc } = loadConformance();
  const conflict = doc.cases.find((c: { id: string }) => c.id === "3c-same-key-different-digest");
  assert.equal(conflict.first.committed, true);
  const actual = runCase(conflict);
  assert.equal(actual.status, 422);
  assert.equal(actual.code, "idempotency_conflict");
  assert.equal(actual.psp_called, false);
});

test("ACP #343 5e reads marketplace seller details from line_item_fields[0]", () => {
  const { doc } = loadConformance();
  const sellerChange = doc.cases.find((c: { id: string }) => c.id === "5e-same-total-marketplace-seller");
  assert.equal(sellerChange.session.marketplace_seller_details, undefined);
  assert.equal(sellerChange.session.line_item_fields[0].marketplace_seller_details.name, "Shop A");
  assert.equal(sellerChange.update.line_item_fields[0].marketplace_seller_details.name, "Shop B");
  const actual = runCase(sellerChange);
  assert.equal(actual.status, 409);
  assert.equal(actual.code, "session_changed");
  assert.equal(actual.message_resolution, "requires_buyer_review");
  assert.equal(actual.message_param, "$.line_items[0].marketplace_seller_details");
});

test("ACP #343 7h applies fulfillment 990 from the update object", () => {
  const { doc } = loadConformance();
  const hold = doc.cases.find((c: { id: string }) => c.id === "7h-3ds-update-during-hold-ends-it");
  assert.equal(hold.update.fulfillment, 990);
  assert.equal(hold.update.new_revision, "rev_2");
  assert.equal(hold.update.change, undefined);
  const actual = runCase(hold);
  assert.equal(actual.status, 409);
  assert.equal(actual.code, "session_changed");
  assert.equal(actual.charged_total, 0);
});

test("ACP #343 8a retains the §6.9 refusal record with both digests and nothing charged", () => {
  const { doc } = loadConformance();
  const refusal = doc.cases.find((c: { id: string }) => c.id === "8a-refusal-is-recorded");
  const actual = runCase(refusal);
  assert.equal(actual.status, 409);
  assert.equal(actual.code, "purchase_changed");
  assert.equal(actual.param, "$.approved_purchase");
  assert.equal(actual.psp_called, false);
  assert.equal(actual.charged_total, 0);
  assert.deepEqual(actual.refusal_record, refusal.expect.refusal_record);
  assert.equal(actual.refusal_record?.approved_purchase?.amount, 3490);
  assert.equal(actual.refusal_record?.recomputed.amount, 3778);
  assert.equal(actual.refusal_record?.charged_total, 0);
  const seller = testSellerKey();
  assert.equal(verifySignedRefusal(actual.signed_refusal, seller.did), "OK");
});

test("ACP #343 expected_revision is checked before the digest", () => {
  const { doc } = loadConformance();
  const both = doc.cases.find((c: { id: string }) => c.id === "2a-shipping-changed-both-stale");
  const actual = runCase(both);
  assert.equal(actual.status, 409);
  assert.equal(actual.code, "session_changed");
  assert.equal(actual.param, "$.expected_revision");
});

test("existing ACP #343 signed-state fixtures still use the earlier Prokura digest, not §4.4.1", () => {
  const canonical = JSON.parse(
    readFileSync(new URL("../../../fixtures/interop/acp-343-approved-state-binding/canonical-approved-state.json", import.meta.url), "utf8"),
  );
  const specHash = lineItemsHash(canonical.approved_state.line_items).hash;
  assert.notEqual(canonical.approved_state_hash, "sha256:" + specHash);
  assert.equal(canonicalize(canonical.approved_state), canonical.canonical);
});
