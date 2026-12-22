import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { verifyNachweis } from "../src/index.js";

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
