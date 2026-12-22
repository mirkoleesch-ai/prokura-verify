// Regenerates the cross-WG interoperability fixtures under fixtures/interop/.
// None of this is production data: every key is a deterministic throwaway
// derived from a labeled seed. Production keys are never used.
//
//   fixtures/interop/ap2-trucehq-ambiguous-description/
//   fixtures/interop/ossf-66-signed-refusal-replay/
//   fixtures/interop/ossf-61-revocation-tie/
//
// verify-*.json files are the TypeScript CLI --json reports, written after
// the bundles. Python reports the same fields with a different key order.
import { createHash, createPrivateKey, createPublicKey, sign, type KeyObject } from "node:crypto";
import { mkdirSync, writeFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { canonicalize, recordHash, intentHash, GENESIS } from "../src/index.js";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "../../..");
const INTEROP = join(ROOT, "fixtures/interop");
const CLI = join(ROOT, "verifier/typescript/src/cli.ts");

const b64urlPadded = (b: Uint8Array) => {
  const s = Buffer.from(b).toString("base64url");
  return s + "=".repeat((4 - (s.length % 4)) % 4);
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

/** Deterministic Ed25519 throwaway. The seed label is not a production secret. */
function testKey(label: string): { privateKey: KeyObject; did: string; seedLabel: string } {
  const seed = createHash("sha256").update(`prokura-verify/fixtures/interop TEST KEY — not production: ${label}`).digest();
  const pkcs8 = Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), seed]);
  const privateKey = createPrivateKey({ key: pkcs8, format: "der", type: "pkcs8" });
  const publicKey = createPublicKey(privateKey);
  const raw = Buffer.from(publicKey.export({ format: "jwk" }).x!, "base64url");
  return { privateKey, did: "did:key:z" + b58(Buffer.concat([Buffer.from([0xed, 0x01]), raw])), seedLabel: label };
}

const signJcs = (value: unknown, key: KeyObject) => b64urlPadded(sign(null, Buffer.from(canonicalize(value)), key));
const signHash = (hashHex: string, key: KeyObject) => b64urlPadded(sign(null, Buffer.from(hashHex, "hex"), key));

function writeJson(path: string, value: unknown) {
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, JSON.stringify(value, null, 2) + "\n");
}

function signExport(body: Record<string, unknown>, server: { privateKey: KeyObject; did: string }) {
  return {
    ...body,
    proof: { type: "Ed25519Canonical", verificationMethod: server.did, signature: signJcs(body, server.privateKey) },
  };
}

function credential(opts: {
  mandateId: string;
  agentDid: string;
  principal: string;
  currency: string;
  capPerTx: string;
  fourEyesAbove: string;
  payee: { type: string; value: string; name?: string };
  purposes: string[];
  validFrom: string;
  validUntil: string;
}) {
  return {
    "@context": ["https://www.w3.org/ns/credentials/v2", "https://prokura.network/ns/v1"],
    id: `urn:ulid:${opts.mandateId}`,
    type: ["VerifiableCredential", "AgentAuthorityCredential"],
    issuer: opts.principal,
    validFrom: opts.validFrom,
    validUntil: opts.validUntil,
    credentialSubject: {
      id: opts.agentDid,
      principal: { id: opts.principal, legalName: "interop test principal" },
      grantedBy: { name: "interop test", method: "demo-unsigned" },
      scope: {
        currency: opts.currency,
        capPerTx: opts.capPerTx,
        capPeriod: { amount: "500.00", period: "P1D" },
        fourEyesAbove: opts.fourEyesAbove,
        payees: [opts.payee],
        rails: ["mollie"],
        purposes: opts.purposes,
      },
      delegation: { subDelegate: false, maxDepth: 0, parent: null },
      evidence: { retainDays: 3650, exportFormat: "nachweis/v1" },
    },
  };
}

function gateState(now: string) {
  return {
    now,
    spentThisPeriod: "0.00",
    seenInvoiceHashes: [] as string[],
    seenNonces: [] as string[],
    revocationBit: false,
    credentialProofValid: true,
    stepUpApproved: false,
  };
}

function signedIntent(unsigned: Record<string, unknown>, agent: { privateKey: KeyObject }) {
  return { ...unsigned, agentSignature: signJcs(unsigned, agent.privateKey) };
}

function finishRecord(record: any, server: { privateKey: KeyObject }) {
  record.hash = recordHash(record);
  record.signature = signHash(record.hash, server.privateKey);
  return record;
}

function runCliJson(file: string, serverKey: string): string {
  const r = spawnSync(process.execPath, ["--import", "tsx", CLI, file, "--server-key", serverKey, "--json"], {
    encoding: "utf8",
    cwd: join(ROOT, "verifier/typescript"),
  });
  if (r.error) throw r.error;
  if (r.status !== 0 && r.status !== 1) {
    throw new Error(`cli failed (${r.status}): ${r.stderr}`);
  }
  return r.stdout;
}

function writeVerify(bundlePath: string, verifyPath: string, serverKey: string) {
  writeFileSync(verifyPath, runCliJson(bundlePath, serverKey));
}

// --- 1. AP2 #393 / TruceHQ ambiguous description --------------------------------

function writeAp2() {
  const dir = join(INTEROP, "ap2-trucehq-ambiguous-description");
  const server = testKey("ap2-trucehq-ambiguous-description/server");
  const agent = testKey("ap2-trucehq-ambiguous-description/agent");
  const mandateId = "01INTEROPAP2TRUCEHQ000001";
  const principal = "did:web:interop.example";
  const payee = { type: "domain", value: "shoes.example", name: "Example Shoes" };
  const description = "running shoes, size 42, not white, under $120";
  const unsigned = {
    mandateId,
    agentId: agent.did,
    amount: "95.00",
    currency: "USD",
    payee,
    purpose: "goods",
    reference: { description, item: "cream running shoes, size 42" },
    rail: "mollie",
    protocol: "ap2",
    nonce: "ap2-trucehq-allow-nonce01",
    createdAt: "2026-12-21T08:00:00.000Z",
  };
  const intent = signedIntent(unsigned, agent);
  const record: any = {
    id: "01INTEROPAP2TRUCEHQALLOW1",
    prevHash: GENESIS,
    kind: "pay",
    refId: null,
    mandateId,
    agentId: agent.did,
    principalId: principal,
    intent,
    intentHash: intentHash(intent),
    decision: "allow",
    reasons: ["OK"],
    stepUp: null,
    gateState: gateState("2026-12-21T08:00:00.100Z"),
    rail: "mollie",
    railRef: null,
    railStatus: null,
    amount: "95.00",
    currency: "USD",
    payee,
    createdAt: "2026-12-21T08:00:00.200Z",
    v: 2,
    mandateSeq: 1,
    mandatePrevHash: GENESIS,
    agentName: "interop-ap2-agent",
  };
  finishRecord(record, server);
  const body = {
    format: "nachweis/v1",
    note: "SYNTHETIC interop test data signed with a throwaway key. Not issued by Prokura. TEST KEY labels: ap2-trucehq-ambiguous-description/server and /agent. Gate decision allow for a 95.00 USD cream item under a 120.00 USD cap. reference.description holds the user's words. The offline verifier checks integrity and signatures only; it does not interpret cream versus not white (docs/nachweis-format.md §7).",
    exportedAt: "2026-12-21T08:00:01.000Z",
    subject: record.id,
    records: [record],
    credential: credential({
      mandateId, agentDid: agent.did, principal, currency: "USD", capPerTx: "120.00", fourEyesAbove: "120.00",
      payee, purposes: ["goods"], validFrom: "2026-12-21T07:00:00.000Z", validUntil: "2026-12-21T09:00:00.000Z",
    }),
    server: server.did,
  };
  const allowPath = join(dir, "bundle-allow.json");
  writeJson(allowPath, signExport(body, server));

  const tampered = JSON.parse(JSON.stringify(signExport(body, server)));
  tampered.records[0].intent.reference.description = "running shoes, size 42, white or cream, under $120";
  const tamperedPath = join(dir, "bundle-tampered-description.json");
  writeJson(tamperedPath, tampered);

  writeVerify(allowPath, join(dir, "verify-allow.json"), server.did);
  writeVerify(tamperedPath, join(dir, "verify-tampered-description.json"), server.did);
  console.log("wrote AP2/TruceHQ vectors", server.did);
}

// --- 2. OpenSSF #66 signed-refusal replay --------------------------------------

function writeOssf66() {
  const dir = join(INTEROP, "ossf-66-signed-refusal-replay");
  const server = testKey("ossf-66-signed-refusal-replay/server");
  const agent = testKey("ossf-66-signed-refusal-replay/agent");
  const mandateId = "01INTEROPOSSF66REFUSAL0001";
  const principal = "did:web:interop.example";
  const payee = { type: "domain", value: "shop.example", name: "Example Shop" };
  const unsigned = {
    mandateId,
    agentId: agent.did,
    amount: "150.00",
    currency: "USD",
    payee,
    purpose: "goods",
    reference: { description: "interop signed refusal: amount exceeds mandate cap" },
    rail: "mollie",
    protocol: "ap2",
    nonce: "ossf66-refusal-nonce-0001",
    createdAt: "2026-12-21T20:00:00.000Z",
  };
  const intent = signedIntent(unsigned, agent);
  const record: any = {
    id: "01INTEROPOSSF66DENY000001",
    prevHash: GENESIS,
    kind: "pay",
    refId: null,
    mandateId,
    agentId: agent.did,
    principalId: principal,
    intent,
    intentHash: intentHash(intent),
    decision: "deny",
    reasons: ["CAP_PER_TX_EXCEEDED"],
    stepUp: null,
    gateState: gateState("2026-12-21T20:00:00.100Z"),
    rail: "mollie",
    railRef: null,
    railStatus: null,
    amount: "150.00",
    currency: "USD",
    payee,
    createdAt: "2026-12-21T20:00:00.200Z",
    v: 2,
    mandateSeq: 1,
    mandatePrevHash: GENESIS,
    agentName: "interop-ossf66-agent",
  };
  finishRecord(record, server);
  const body = {
    format: "nachweis/v1",
    note: "SYNTHETIC interop test data signed with a throwaway key. Not issued by Prokura. TEST KEY labels: ossf-66-signed-refusal-replay/server and /agent. Signed deny: 150.00 USD exceeds capPerTx 120.00 USD (CAP_PER_TX_EXCEEDED). mandateId, mandateSeq, intent, intentHash, decision and reasons are bound under the record hash and server signature (docs/nachweis-format.md §3.2, §3.5).",
    exportedAt: "2026-12-21T20:00:01.000Z",
    subject: record.id,
    records: [record],
    credential: credential({
      mandateId, agentDid: agent.did, principal, currency: "USD", capPerTx: "120.00", fourEyesAbove: "120.00",
      payee, purposes: ["goods"], validFrom: "2026-12-21T19:00:00.000Z", validUntil: "2026-12-21T21:00:00.000Z",
    }),
    server: server.did,
  };
  const original = signExport(body, server);
  const originalPath = join(dir, "refusal-original.json");
  writeJson(originalPath, original);

  // Replay: same signatures, mutated amount. Hash is recomputed so a rewritten
  // record is presented; the original record signature and export proof stay.
  // intentHash is left as the original digest of the refused 150.00 intent.
  const mutated = JSON.parse(JSON.stringify(original));
  mutated.records[0].intent.amount = "15.00";
  mutated.records[0].amount = "15.00";
  mutated.records[0].hash = recordHash(mutated.records[0]);
  const mutatedPath = join(dir, "refusal-mutated-amount.json");
  writeJson(mutatedPath, mutated);

  writeVerify(originalPath, join(dir, "verify-original.json"), server.did);
  writeVerify(mutatedPath, join(dir, "verify-mutated-amount.json"), server.did);
  console.log("wrote OpenSSF #66 vectors", server.did);
}

// --- 3. OpenSSF #61 revocation timestamp tie -----------------------------------

function revocationPair(opts: { omitSeq: boolean }) {
  const server = testKey("ossf-61-revocation-tie/server");
  const agent = testKey("ossf-61-revocation-tie/agent");
  const mandateId = "01INTEROPOSSF61TIE0000001";
  const principal = "did:web:interop.example";
  const payee = { type: "domain", value: "shop.example" };
  const unsigned = {
    mandateId,
    agentId: agent.did,
    amount: "9.00",
    currency: "USD",
    payee,
    purpose: "goods",
    reference: {},
    rail: "mollie",
    protocol: "ap2",
    nonce: "ossf61-tie-allow-nonce-01",
    createdAt: "2026-12-20T10:15:00.000Z",
  };
  const intent = signedIntent(unsigned, agent);
  const common = {
    mandateId,
    agentId: agent.did,
    principalId: principal,
    rail: "mollie",
    amount: "9.00",
    currency: "USD",
    payee,
    stepUp: null,
    v: 2,
    agentName: "interop-ossf61-agent",
  };

  const records: any[] = [];
  const allow: any = {
    ...common,
    id: "M1-ALLOW",
    kind: "pay",
    refId: null,
    decision: "allow",
    reasons: ["OK"],
    gateState: gateState("2026-12-20T10:15:00.000Z"),
    intent,
    intentHash: intentHash(intent),
    railRef: null,
    railStatus: null,
    prevHash: GENESIS,
    createdAt: "2026-12-20T10:15:00.500Z",
    mandateSeq: 1,
    mandatePrevHash: GENESIS,
  };
  finishRecord(allow, server);
  records.push(allow);

  // Same recorded instant on receivedAt and readAt, both inside 10:15Z.
  // nachweis/v1 §2.4 requires seconds, so the minute-precision tie is the
  // same-instant pair the format can express.
  const tie = "2026-12-20T10:15:30.000Z";
  const revocation: any = {
    id: "M1-REVOKE",
    kind: "revocation",
    refId: null,
    mandateId,
    agentId: null,
    principalId: principal,
    intent: null,
    intentHash: null,
    decision: null,
    reasons: [],
    stepUp: null,
    gateState: null,
    rail: null,
    railRef: null,
    railStatus: null,
    amount: null,
    currency: null,
    payee: null,
    createdAt: "2026-12-20T10:15:30.500Z",
    v: 2,
    mandateSeq: 2,
    mandatePrevHash: allow.hash,
    agentName: null,
    prevHash: allow.hash,
    requestedBy: principal,
    receivedAt: tie,
    receivedAtClock: "operator",
  };
  if (!opts.omitSeq) revocation.revocationSeq = 1;
  finishRecord(revocation, server);
  records.push(revocation);

  const execution: any = {
    ...common,
    id: "M1-EXEC",
    kind: "execution",
    refId: "M1-ALLOW",
    decision: null,
    reasons: [],
    gateState: null,
    intent,
    intentHash: intentHash(intent),
    railRef: "tr_interop_tie_1",
    railStatus: "open",
    prevHash: revocation.hash,
    createdAt: "2026-12-20T10:15:31.000Z",
    mandateSeq: 3,
    mandatePrevHash: revocation.hash,
    statusAtSubmission: { readAt: tie, revocationSeq: 0 },
  };
  finishRecord(execution, server);
  records.push(execution);

  const note = opts.omitSeq
    ? "SYNTHETIC interop test data signed with a throwaway key. Not issued by Prokura. TEST KEY labels: ossf-61-revocation-tie/server and /agent. Pair B: receivedAt and statusAtSubmission.readAt are the same instant (2026-12-20T10:15:30.000Z). The revocation keeps receivedAt and omits revocationSeq. Hashes and signatures verify. revocationRead=NOT_COMPARED (revocation M1-REVOKE omits revocationSeq). Ordering is outside integrity verification. nachweis/v1 has no NOT_EVALUABLE token; NOT_COMPARED is the §3.8 result. The verifiers do not re-run the gate or decide whether authority was in force."
    : "SYNTHETIC interop test data signed with a throwaway key. Not issued by Prokura. TEST KEY labels: ossf-61-revocation-tie/server and /agent. Pair A: receivedAt equals statusAtSubmission.readAt (2026-12-20T10:15:30.000Z) and revocationSeq 1 is above the read's 0, so revocationSeq decides: revocationRead=LAG. Hashes and signatures verify. LAG does not fail the export (docs/nachweis-format.md §3.8).";

  const body = {
    format: "nachweis/v1",
    note,
    exportedAt: "2026-12-20T10:15:32.000Z",
    subject: "M1-EXEC",
    records,
    credential: credential({
      mandateId, agentDid: agent.did, principal, currency: "USD", capPerTx: "120.00", fourEyesAbove: "120.00",
      payee, purposes: ["goods"], validFrom: "2026-12-20T10:00:00.000Z", validUntil: "2026-12-20T11:00:00.000Z",
    }),
    server: server.did,
  };
  return { doc: signExport(body, server), serverDid: server.did };
}

function writeOssf61() {
  const dir = join(INTEROP, "ossf-61-revocation-tie");
  const a = revocationPair({ omitSeq: false });
  const b = revocationPair({ omitSeq: true });
  const pathA = join(dir, "bundle-revocation-tie-a.json");
  const pathB = join(dir, "bundle-revocation-tie-b.json");
  writeJson(pathA, a.doc);
  writeJson(pathB, b.doc);
  writeVerify(pathA, join(dir, "verify-revocation-tie-a.json"), a.serverDid);
  writeVerify(pathB, join(dir, "verify-revocation-tie-b.json"), b.serverDid);
  console.log("wrote OpenSSF #61 vectors", a.serverDid);
}

writeAp2();
writeOssf66();
writeOssf61();
