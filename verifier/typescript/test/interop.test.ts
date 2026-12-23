import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { verifyAny, verifyNachweis } from "../src/index.js";

const interop = (dir: string, file: string) =>
  JSON.parse(readFileSync(new URL(`../../../fixtures/interop/${dir}/${file}`, import.meta.url), "utf8"));
const interopText = (dir: string, file: string) =>
  readFileSync(new URL(`../../../fixtures/interop/${dir}/${file}`, import.meta.url), "utf8");
const interopPath = (dir: string, file: string) =>
  fileURLToPath(new URL(`../../../fixtures/interop/${dir}/${file}`, import.meta.url));

function runCli(file: string, did: string, json = false) {
  const cli = fileURLToPath(new URL("../src/cli.ts", import.meta.url));
  const args = ["--import", "tsx", cli, file, "--server-key", did];
  if (json) args.push("--json");
  return spawnSync(process.execPath, args, { encoding: "utf8" });
}

function assertCliMatchesCommitted(dir: string, bundle: string, verifyFile: string, expectOk: boolean) {
  const doc = interop(dir, bundle);
  const committed = interopText(dir, verifyFile);
  const ts = runCli(interopPath(dir, bundle), doc.server, true);
  assert.equal(ts.status, expectOk ? 0 : 1, ts.stderr);
  assert.equal(ts.stdout, committed);
  const lib = verifyNachweis(doc, { serverKey: doc.server });
  assert.deepEqual(JSON.parse(JSON.stringify({ kind: "nachweis", ...lib })), JSON.parse(committed));
}

test("AP2/TruceHQ allow bundle verifies and pins intentHash", () => {
  const d = interop("ap2-trucehq-ambiguous-description", "bundle-allow.json");
  assert.equal(d.records[0].decision, "allow");
  assert.deepEqual(d.records[0].reasons, ["OK"]);
  assert.equal(d.records[0].intent.reference.description, "running shoes, size 42, not white, under $120");
  assert.equal(d.records[0].intent.reference.item, "cream running shoes, size 42");
  assert.equal(d.records[0].intent.amount, "95.00");
  assert.equal(d.records[0].amount, "95.00");
  assert.equal(d.records[0].currency, "USD");
  assert.equal(d.credential.credentialSubject.scope.capPerTx, "120.00");
  const r = verifyNachweis(d, { serverKey: d.server });
  assert.equal(r.ok, true, JSON.stringify(r, null, 2));
  assert.equal(r.exportProof, "OK");
  assert.equal(r.records[0].intentHash, "OK");
  assert.equal(r.records[0].hash, "OK");
  assert.equal(r.records[0].signature, "OK");
  assert.equal(r.records[0].agentSignature, "OK");
  assertCliMatchesCommitted("ap2-trucehq-ambiguous-description", "bundle-allow.json", "verify-allow.json", true);
  const text = runCli(interopPath("ap2-trucehq-ambiguous-description", "bundle-allow.json"), d.server);
  assert.equal(text.status, 0, text.stderr);
  assert.equal(text.stdout.trim().split("\n").at(-1), "VERIFIED");
});

test("AP2/TruceHQ tampered description fails integrity", () => {
  const original = interop("ap2-trucehq-ambiguous-description", "bundle-allow.json");
  const d = interop("ap2-trucehq-ambiguous-description", "bundle-tampered-description.json");
  assert.equal(d.records[0].intent.reference.description, "running shoes, size 42, white or cream, under $120");
  assert.equal(d.records[0].hash, original.records[0].hash);
  assert.equal(d.records[0].signature, original.records[0].signature);
  assert.equal(d.records[0].intent.agentSignature, original.records[0].intent.agentSignature);
  assert.equal(d.proof.signature, original.proof.signature);
  const r = verifyNachweis(d, { serverKey: d.server });
  assert.equal(r.ok, false);
  assert.equal(r.verdict, "not_verified");
  assert.equal(r.records[0].hash, "FAIL");
  assert.equal(r.records[0].intentHash, "FAIL");
  assert.equal(r.records[0].agentSignature, "FAIL");
  assert.equal(r.exportProof, "FAIL");
  assertCliMatchesCommitted(
    "ap2-trucehq-ambiguous-description",
    "bundle-tampered-description.json",
    "verify-tampered-description.json",
    false,
  );
});

test("AP2 #393 review_binding allow bundle verifies and stays silent on interpretation", () => {
  const d = interop("ap2-393-review-binding", "bundle-allow.json");
  const summary = readFileSync(new URL("../../../fixtures/interop/ap2-393-review-binding/rendered-summary.en-US.txt", import.meta.url));
  const german = readFileSync(new URL("../../../fixtures/interop/ap2-393-review-binding/rendered-summary.de-DE.txt", import.meta.url));
  const digest = "sha256:" + createHash("sha256").update(summary).digest("hex");
  const germanDigest = "sha256:" + createHash("sha256").update(german).digest("hex");
  assert.equal(d.records[0].decision, "allow");
  assert.deepEqual(d.records[0].reasons, ["OK"]);
  assert.equal(d.records[0].intent.amount, "24.00");
  assert.equal(d.records[0].amount, "24.00");
  assert.equal(d.records[0].currency, "EUR");
  assert.equal(d.records[0].intent.payee.value, "shop.example");
  assert.equal(d.records[0].payee.value, "shop.example");
  assert.equal(d.records[0].intent.reference.item, "Field notebook");
  assert.equal(d.records[0].intent.review_binding.rendered_summary_digest, digest);
  assert.notEqual(digest, germanDigest);
  assert.equal(d.records[0].intent.review_binding.language_tag, "en-US");
  assert.equal(d.records[0].intent.review_binding.terms_locale, "de-DE");
  assert.notEqual(
    d.records[0].intent.review_binding.language_tag,
    d.records[0].intent.review_binding.terms_locale,
  );
  assert.match(summary.toString("utf8"), /30 Tage Rückgaberecht/);
  const r = verifyNachweis(d, { serverKey: d.server });
  assert.equal(r.ok, true, JSON.stringify(r, null, 2));
  assert.equal(r.exportProof, "OK");
  assert.equal(r.records[0].intentHash, "OK");
  assert.equal(r.records[0].hash, "OK");
  assert.equal(r.records[0].signature, "OK");
  assert.equal(r.records[0].agentSignature, "OK");
  const report = JSON.stringify(r);
  assert.equal(report.includes("interpretation"), false);
  assert.equal(report.includes("disputed"), false);
  assertCliMatchesCommitted("ap2-393-review-binding", "bundle-allow.json", "verify-allow.json", true);
  const committed = interopText("ap2-393-review-binding", "verify-allow.json");
  assert.equal(committed.includes("interpretation"), false);
  assert.equal(committed.includes("disputed"), false);
  const text = runCli(interopPath("ap2-393-review-binding", "bundle-allow.json"), d.server);
  assert.equal(text.status, 0, text.stderr);
  assert.equal(text.stdout.trim().split("\n").at(-1), "VERIFIED");
  assert.equal(text.stdout.includes("interpretation"), false);
  assert.equal(text.stdout.includes("disputed"), false);
});

test("AP2 #393 tampered review_binding fails integrity", () => {
  const original = interop("ap2-393-review-binding", "bundle-allow.json");
  const d = interop("ap2-393-review-binding", "bundle-tampered-review-binding.json");
  assert.equal(d.records[0].intent.review_binding.terms_locale, "en-US");
  assert.equal(d.records[0].intent.review_binding.language_tag, original.records[0].intent.review_binding.language_tag);
  assert.equal(
    d.records[0].intent.review_binding.rendered_summary_digest,
    original.records[0].intent.review_binding.rendered_summary_digest,
  );
  assert.equal(d.records[0].hash, original.records[0].hash);
  assert.equal(d.records[0].signature, original.records[0].signature);
  assert.equal(d.records[0].intent.agentSignature, original.records[0].intent.agentSignature);
  assert.equal(d.proof.signature, original.proof.signature);
  const r = verifyNachweis(d, { serverKey: d.server });
  assert.equal(r.ok, false);
  assert.equal(r.verdict, "not_verified");
  assert.equal(r.records[0].hash, "FAIL");
  assert.equal(r.records[0].intentHash, "FAIL");
  assert.equal(r.records[0].agentSignature, "FAIL");
  assert.equal(r.exportProof, "FAIL");
  assertCliMatchesCommitted(
    "ap2-393-review-binding",
    "bundle-tampered-review-binding.json",
    "verify-tampered-review-binding.json",
    false,
  );
});

test("OpenSSF #66 signed refusal verifies", () => {
  const d = interop("ossf-66-signed-refusal-replay", "refusal-original.json");
  assert.equal(d.records[0].decision, "deny");
  assert.deepEqual(d.records[0].reasons, ["CAP_PER_TX_EXCEEDED"]);
  assert.equal(d.records[0].intent.amount, "150.00");
  assert.equal(d.records[0].mandateSeq, 1);
  assert.equal(typeof d.records[0].intentHash, "string");
  const r = verifyNachweis(d, { serverKey: d.server });
  assert.equal(r.ok, true, JSON.stringify(r, null, 2));
  assert.equal(r.records[0].intentHash, "OK");
  assert.equal(r.records[0].signature, "OK");
  assertCliMatchesCommitted("ossf-66-signed-refusal-replay", "refusal-original.json", "verify-original.json", true);
});

test("OpenSSF #66 mutated-amount replay fails intentHash and record signature", () => {
  const original = interop("ossf-66-signed-refusal-replay", "refusal-original.json");
  const d = interop("ossf-66-signed-refusal-replay", "refusal-mutated-amount.json");
  assert.equal(d.records[0].intent.amount, "15.00");
  assert.equal(d.records[0].amount, "15.00");
  assert.equal(d.records[0].signature, original.records[0].signature);
  assert.equal(d.records[0].intent.agentSignature, original.records[0].intent.agentSignature);
  assert.equal(d.records[0].intentHash, original.records[0].intentHash);
  assert.equal(d.proof.signature, original.proof.signature);
  assert.notEqual(d.records[0].hash, original.records[0].hash);
  const r = verifyNachweis(d, { serverKey: d.server });
  assert.equal(r.ok, false);
  assert.equal(r.records[0].intentHash, "FAIL");
  assert.equal(r.records[0].signature, "FAIL");
  assert.equal(r.records[0].agentSignature, "FAIL");
  assert.equal(r.exportProof, "FAIL");
  assertCliMatchesCommitted(
    "ossf-66-signed-refusal-replay",
    "refusal-mutated-amount.json",
    "verify-mutated-amount.json",
    false,
  );
});

test("OpenSSF #66 same-amount different-payee replay fails intentHash and record signature", () => {
  const original = interop("ossf-66-signed-refusal-replay", "refusal-original.json");
  const d = interop("ossf-66-signed-refusal-replay", "refusal-mutated-payee.json");
  assert.equal(d.records[0].intent.amount, "150.00");
  assert.equal(d.records[0].amount, "150.00");
  assert.equal(d.records[0].intent.currency, "USD");
  assert.equal(d.records[0].currency, "USD");
  assert.equal(d.records[0].intent.amount, original.records[0].intent.amount);
  assert.equal(d.records[0].amount, original.records[0].amount);
  assert.equal(d.records[0].intent.currency, original.records[0].intent.currency);
  assert.equal(d.records[0].currency, original.records[0].currency);
  assert.equal(d.records[0].intent.payee.value, "other-shop.example");
  assert.equal(d.records[0].payee.value, "other-shop.example");
  assert.notEqual(d.records[0].intent.payee.value, original.records[0].intent.payee.value);
  assert.notEqual(d.records[0].payee.value, original.records[0].payee.value);
  assert.equal(d.records[0].signature, original.records[0].signature);
  assert.equal(d.records[0].intent.agentSignature, original.records[0].intent.agentSignature);
  assert.equal(d.records[0].intentHash, original.records[0].intentHash);
  assert.equal(d.proof.signature, original.proof.signature);
  assert.notEqual(d.records[0].hash, original.records[0].hash);
  const r = verifyNachweis(d, { serverKey: d.server });
  assert.equal(r.ok, false);
  assert.equal(r.records[0].intentHash, "FAIL");
  assert.equal(r.records[0].signature, "FAIL");
  assert.equal(r.records[0].agentSignature, "FAIL");
  assert.equal(r.exportProof, "FAIL");
  assertCliMatchesCommitted(
    "ossf-66-signed-refusal-replay",
    "refusal-mutated-payee.json",
    "verify-mutated-payee.json",
    false,
  );
});

test("OpenSSF #61 pair A: same-instant tie with revocationSeq is LAG, integrity holds", () => {
  const d = interop("ossf-61-revocation-tie", "bundle-revocation-tie-a.json");
  const r = verifyNachweis(d, { serverKey: d.server });
  assert.equal(r.ok, true, JSON.stringify(r, null, 2));
  for (const rec of r.records) {
    assert.equal(rec.hash, "OK");
    assert.equal(rec.signature, "OK");
  }
  assert.equal(d.records[1].receivedAt, d.records[2].statusAtSubmission.readAt);
  assert.equal(d.records[1].receivedAt, "2026-12-20T10:15:30.000Z");
  assert.equal(d.records[1].revocationSeq, 1);
  assert.equal(d.records[2].statusAtSubmission.revocationSeq, 0);
  assert.equal(r.records[1].revocation, "OK");
  assert.equal(
    r.records[2].revocationRead,
    "LAG (revocation M1-REVOKE seq 1 receivedAt 2026-12-20T10:15:30.000Z equals readAt 2026-12-20T10:15:30.000Z and is above revocationSeq 0)",
  );
  assert.equal(r.revocationReadsLagging, 1);
  assertCliMatchesCommitted("ossf-61-revocation-tie", "bundle-revocation-tie-a.json", "verify-revocation-tie-a.json", true);
});

test("OpenSSF #61 pair B: same-instant tie without revocationSeq is NOT_COMPARED, integrity holds", () => {
  const d = interop("ossf-61-revocation-tie", "bundle-revocation-tie-b.json");
  const r = verifyNachweis(d, { serverKey: d.server });
  assert.equal(r.ok, true, JSON.stringify(r, null, 2));
  for (const rec of r.records) {
    assert.equal(rec.hash, "OK");
    assert.equal(rec.signature, "OK");
  }
  assert.equal(d.records[1].receivedAt, d.records[2].statusAtSubmission.readAt);
  assert.equal(d.records[1].revocationSeq, undefined);
  assert.equal(r.records[1].revocation, "OK");
  assert.equal(r.records[2].revocationRead, "NOT_COMPARED (revocation M1-REVOKE omits revocationSeq)");
  assert.equal(r.revocationReadsLagging, 0);
  assertCliMatchesCommitted("ossf-61-revocation-tie", "bundle-revocation-tie-b.json", "verify-revocation-tie-b.json", true);
  const dir = mkdtempSync(join(tmpdir(), "interop-"));
  const path = join(dir, "tie-b.json");
  writeFileSync(path, JSON.stringify(d));
  const text = runCli(path, d.server);
  assert.equal(text.status, 0, text.stderr);
  assert.match(text.stdout, /revocationRead=NOT_COMPARED/);
  assert.equal(text.stdout.trim().split("\n").at(-1), "VERIFIED");
});

function assertInteropCli(dir: string, bundle: string, verifyFile: string, expectOk: boolean, serverKey: string) {
  const committed = interopText(dir, verifyFile);
  const ts = runCli(interopPath(dir, bundle), serverKey, true);
  assert.equal(ts.status, expectOk ? 0 : 1, ts.stderr);
  assert.equal(ts.stdout, committed);
  const lib = verifyAny(interop(dir, bundle), { serverKey });
  assert.deepEqual(JSON.parse(JSON.stringify(lib)), JSON.parse(committed));
}

test("ACP #343 canonical approved-state serialization verifies", () => {
  const d = interop("acp-343-approved-state-binding", "canonical-approved-state.json");
  const seller = interop("acp-343-approved-state-binding", "vector-match.json").server;
  assert.equal(d.vector, "canonical-state");
  assert.deepEqual(Object.keys(d.approved_state).sort(), ["allowance", "currency", "line_items", "merchant", "total"]);
  assert.equal(d.approved_state.total, 9500);
  assert.equal(d.approved_state.currency, "usd");
  const r = verifyAny(d, { serverKey: seller });
  assert.equal(r.ok, true, JSON.stringify(r, null, 2));
  assert.equal(r.canonical, "OK");
  assert.equal(r.approvedStateHash, "OK");
  assertInteropCli(
    "acp-343-approved-state-binding",
    "canonical-approved-state.json",
    "verify-canonical-approved-state.json",
    true,
    seller,
  );
});

test("ACP #343 approved-state match verifies with public keys only", () => {
  const d = interop("acp-343-approved-state-binding", "vector-match.json");
  assert.equal(d.vector, "match");
  assert.equal(d.approved_state_hash, d.live_session_hash);
  assert.equal(d.complete.charged, true);
  assert.equal(d.complete.recalculated, false);
  const r = verifyAny(d, { serverKey: d.server });
  assert.equal(r.ok, true, JSON.stringify(r, null, 2));
  assert.equal(r.binding, "MATCH");
  assert.equal(r.buyerSignature, "OK");
  assert.equal(r.sellerSignature, "OK");
  assertInteropCli("acp-343-approved-state-binding", "vector-match.json", "verify-match.json", true, d.server);
  const text = runCli(interopPath("acp-343-approved-state-binding", "vector-match.json"), d.server);
  assert.equal(text.status, 0, text.stderr);
  assert.equal(text.stdout.trim().split("\n").at(-1), "VERIFIED");
});

test("ACP #343 tampered session emits a signed refusal with both hashes", () => {
  const match = interop("acp-343-approved-state-binding", "vector-match.json");
  const d = interop("acp-343-approved-state-binding", "vector-tampered-session.json");
  assert.equal(d.vector, "refusal");
  assert.notEqual(d.live_session_hash, d.approved_state_hash);
  assert.equal(d.complete.charged, false);
  assert.equal(d.complete.recalculated, false);
  assert.equal(d.refusal.approved_state_hash, d.approved_state_hash);
  assert.equal(d.refusal.live_session_hash, d.live_session_hash);
  assert.equal(d.buyer_signature, match.buyer_signature);
  const r = verifyAny(d, { serverKey: d.server });
  assert.equal(r.ok, true, JSON.stringify(r, null, 2));
  assert.equal(r.binding, "MISMATCH");
  assert.equal(r.charged, false);
  assert.equal(r.recalculated, false);
  assert.equal(r.sellerSignature, "OK");
  assertInteropCli("acp-343-approved-state-binding", "vector-tampered-session.json", "verify-tampered-session.json", true, d.server);
});

test("ACP #343 claimed match against a drifted session fails", () => {
  const d = interop("acp-343-approved-state-binding", "vector-tampered-claimed-match.json");
  assert.equal(d.vector, "claimed-match");
  assert.notEqual(d.approved_state_hash, d.live_session_hash);
  assert.equal(d.complete.charged, true);
  const r = verifyAny(d, { serverKey: d.server });
  assert.equal(r.ok, false);
  assert.equal(r.binding, "MISMATCH");
  assert.equal(r.outcome, "FAIL");
  assertInteropCli(
    "acp-343-approved-state-binding",
    "vector-tampered-claimed-match.json",
    "verify-tampered-claimed-match.json",
    false,
    d.server,
  );
});

test("x402 #4116 valid delivery and signed timeout refusal verify on the hash chain", () => {
  const d = interop("x402-4116-signed-delivery-receipt", "log-valid.json");
  assert.equal(d.receipts[0].kind, "delivery");
  assert.equal(d.receipts[1].kind, "refusal");
  assert.equal(d.receipts[1].reason, "timeout");
  assert.equal(d.receipts[1].prev_hash, d.receipts[0].hash);
  assert.equal(typeof d.receipts[0].buyer_signature, "string");
  const r = verifyAny(d, { serverKey: d.server });
  assert.equal(r.ok, true, JSON.stringify(r, null, 2));
  assert.equal(r.chain, "OK");
  assert.equal(r.receipts[0].sellerSignature, "OK");
  assert.equal(r.receipts[0].buyerSignature, "OK");
  assert.equal(r.receipts[1].sellerSignature, "OK");
  assertInteropCli("x402-4116-signed-delivery-receipt", "log-valid.json", "verify-valid.json", true, d.server);
  const text = runCli(interopPath("x402-4116-signed-delivery-receipt", "log-valid.json"), d.server);
  assert.equal(text.status, 0, text.stderr);
  assert.equal(text.stdout.trim().split("\n").at(-1), "VERIFIED");
});

test("x402 #4116 tampered chain is rejected", () => {
  const original = interop("x402-4116-signed-delivery-receipt", "log-valid.json");
  const d = interop("x402-4116-signed-delivery-receipt", "log-tampered-chain.json");
  assert.notEqual(d.receipts[1].prev_hash, original.receipts[1].prev_hash);
  assert.equal(d.receipts[1].seller_signature, original.receipts[1].seller_signature);
  const r = verifyAny(d, { serverKey: d.server });
  assert.equal(r.ok, false);
  assert.equal(r.chain, "FAIL");
  assert.equal(r.receipts[1].prevHash, "FAIL");
  assertInteropCli("x402-4116-signed-delivery-receipt", "log-tampered-chain.json", "verify-tampered-chain.json", false, d.server);
});

test("x402 #4116 tampered response body is rejected", () => {
  const original = interop("x402-4116-signed-delivery-receipt", "log-valid.json");
  const d = interop("x402-4116-signed-delivery-receipt", "log-tampered-body.json");
  assert.notEqual(d.receipts[0].response_body, original.receipts[0].response_body);
  assert.equal(d.receipts[0].response_body_hash, original.receipts[0].response_body_hash);
  assert.equal(d.receipts[0].seller_signature, original.receipts[0].seller_signature);
  const r = verifyAny(d, { serverKey: d.server });
  assert.equal(r.ok, false);
  assert.equal(r.receipts[0].responseBodyHash, "FAIL");
  assertInteropCli("x402-4116-signed-delivery-receipt", "log-tampered-body.json", "verify-tampered-body.json", false, d.server);
});
