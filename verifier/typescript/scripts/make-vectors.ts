// Regenerates the synthetic fixtures:
//   fixtures/jcs-vectors.json                   RFC 8785 vectors
//   fixtures/synthetic-chain.json               v1 + v2 records from genesis
//   fixtures/merkle-vectors.json                roots and audit paths for trees of 0..9 leaves
//   fixtures/synthetic-proofs.json              a signed merkle-proof/v1 and merkle-checkpoint-proof/v1
//   fixtures/synthetic-rotation.json            a Nachweis whose records span a server key rotation
//   fixtures/synthetic-rotation-boundary.json   records at validFrom and at the rotation instant
//   fixtures/synthetic-parent-revocation.json   unexpired child allowed, then denied after parent revocation
//   fixtures/synthetic-revocation-gap.json      revocation received between allow and execution
//   fixtures/synthetic-revocation-equal-seq.json  receivedAt equals readAt; revocationSeq decides LAG
//   fixtures/synthetic-revocation-not-compared.json  revocation omits receivedAt and revocationSeq
//   fixtures/synthetic-revocation-reflected.json revocation received before submission, reflected in the read
//   fixtures/synthetic-revocation-after-read.json revocation received after the status read, before the execution was recorded
// None of this is production data: it is signed with throwaway keys made here.
// Real data lives in nachweis-demo-*.json and root-*.json.
// Pass --only=parent-revocation to rewrite just that fixture (do not regenerate the others by accident).
import { createHash, generateKeyPairSync, sign, type KeyObject } from "node:crypto";
import { writeFileSync } from "node:fs";
import { canonicalize, recordHash, intentHash, GENESIS, inclusionProof, merkleRoot, recordLeaf } from "../src/index.js";

/** Prokura signatures are base64url WITH "=" padding (86 characters + "==" for Ed25519). */
const b64urlPadded = (b: Uint8Array) => {
  const s = Buffer.from(b).toString("base64url");
  return s + "=".repeat((4 - (s.length % 4)) % 4);
};
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");

const inputs: unknown[] = [
  { b: 1, a: [true, false, null], "€": "x", "\u0080": "y", "\ud83d\ude00": "z", "10": 0, "1": 1 },
  [0, -0, 1e21, 1e-7, 123456789012345680000, 0.000001, 1.5e300, 5e-324, 4.35, 100, -1.25e-10, 9007199254740991],
  { s: "quote\" backslash\\ ctrl\u0001\u001f tab\t nl\n del\u007f ls\u2028 é 😀" },
  { nested: { z: { y: [{ b: 2, a: 1 }] }, a: "" } },
];
const B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const b58 = (b: Uint8Array) => { let n = BigInt("0x" + Buffer.from(b).toString("hex")); let s = ""; while (n > 0n) { s = B58[Number(n % 58n)] + s; n /= 58n; } return s; };
function newKey(): { privateKey: KeyObject; did: string } {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const raw = Buffer.from(publicKey.export({ format: "jwk" }).x!, "base64url");
  return { privateKey, did: "did:key:z" + b58(Buffer.concat([Buffer.from([0xed, 0x01]), raw])) };
}
const signJcs = (value: unknown, key: KeyObject) => b64urlPadded(sign(null, Buffer.from(canonicalize(value)), key));
const signHash = (hashHex: string, key: KeyObject) => b64urlPadded(sign(null, Buffer.from(hashHex, "hex"), key));

const onlyArg = process.argv.find((a) => a.startsWith("--only="))?.slice("--only=".length);
if (onlyArg === "parent-revocation") {
  writeParentRevocation();
  process.exit(0);
}
if (onlyArg === "revocation-gap") {
  writeRevocationGap();
  process.exit(0);
}
if (onlyArg === "revocation-equal-seq") {
  writeRevocationEqualSeq();
  process.exit(0);
}
if (onlyArg === "revocation-not-compared") {
  writeRevocationNotCompared();
  process.exit(0);
}
if (onlyArg === "revocation-reflected") {
  writeRevocationReflected();
  process.exit(0);
}
if (onlyArg === "revocation-after-read") {
  writeRevocationAfterRead();
  process.exit(0);
}
if (onlyArg === "rotation-boundary") {
  writeRotationBoundary();
  process.exit(0);
}

writeFileSync("../../fixtures/jcs-vectors.json", JSON.stringify(inputs.map((input) => ({ input, canonical: canonicalize(input) })), null, 2) + "\n");



const { privateKey, did } = newKey();

const intent = { amount: "9.00", currency: "EUR", payee: { type: "domain", value: "example.org" }, purpose: "software", rail: "mollie" };
const base = { mandateId: "M1", agentId: "did:key:example-agent", principalId: "did:web:example.org", rail: "mollie", amount: "9.00", currency: "EUR", payee: intent.payee };
const records: any[] = [];
let prev = GENESIS;
// record 1: v1 (no v field), record 2 and 3: v2 on the same mandate
const shapes = [
  { id: "R1", kind: "pay", decision: "allow", reasons: ["OK"], railRef: "tr_1", railStatus: "paid" },
  { id: "R2", kind: "pay", decision: "deny", reasons: ["CAP_PERIOD_EXCEEDED"], railRef: null, railStatus: null, v: 2, mandateSeq: 1, agentName: "synthetic" },
  { id: "R3", kind: "pay", decision: "step_up", reasons: ["FOUR_EYES_REQUIRED"], railRef: null, railStatus: null, v: 2, mandateSeq: 2, agentName: null },
];
let mprev = GENESIS;
shapes.forEach((s, i) => {
  const r: any = { ...base, ...s, refId: null, stepUp: null, gateState: { now: `2026-01-01T00:00:0${i}.000Z` }, intent, intentHash: intentHash(intent), prevHash: prev, createdAt: `2026-01-01T00:00:0${i}.500Z` };
  if (r.v === 2) r.mandatePrevHash = mprev;
  r.hash = recordHash(r);
  r.signature = signHash(r.hash, privateKey);
  if (r.v === 2) mprev = r.hash;
  prev = r.hash;
  records.push(r);
});
writeFileSync("../../fixtures/synthetic-chain.json", JSON.stringify({ format: "nachweis/v1", note: "SYNTHETIC test data signed with a throwaway key. Not issued by Prokura.", server: did, records }, null, 2) + "\n");

// Merkle vectors: leaves are the raw bytes of 32-byte record hashes, as in a day of evidence.
const leafHashes = (n: number) =>
  Array.from({ length: n }, (_, i) => createHash("sha256").update(`record ${i}`).digest("hex"));
const merkle = Array.from({ length: 10 }, (_, n) => {
  const hashes = leafHashes(n);
  const leaves = hashes.map(recordLeaf);
  return {
    treeSize: n,
    recordHashes: hashes,
    root: hex(merkleRoot(leaves)),
    auditPaths: leaves.map((_, m) => inclusionProof(m, leaves).map(hex)),
  };
});
writeFileSync("../../fixtures/merkle-vectors.json", JSON.stringify({ note: "Roots and audit paths per docs/nachweis-format.md §5 (RFC 9162). Leaf = SHA-256(0x00 || 32-byte record hash).", vectors: merkle }, null, 2) + "\n");

// Signed proofs over the synthetic chain's three records (one UTC day).
const day = records.map((r) => recordLeaf(r.hash));
const rootBody = {
  format: "merkle-root/v1", date: "2026-01-01", treeSize: day.length, root: hex(merkleRoot(day)),
  firstRecordId: records[0].id, lastRecordId: records.at(-1).id, publishedAt: "2026-01-02T00:05:00.000Z", server: did,
};
const cpBody = {
  format: "merkle-checkpoint/v1", id: "2026-01-01T00", date: "2026-01-01", from: "2026-01-01T00:00:00.000Z", to: "2026-01-01T01:00:00.000Z",
  treeSize: day.length, root: hex(merkleRoot(day)), firstRecordId: records[0].id, lastRecordId: records.at(-1).id,
  publishedAt: "2026-01-01T01:00:31.000Z", server: did,
};
const proofs = {
  note: "SYNTHETIC test data signed with a throwaway key. Not issued by Prokura.",
  rootProof: {
    format: "merkle-proof/v1", recordId: records[1].id, recordHash: records[1].hash, leafIndex: 1,
    auditPath: inclusionProof(1, day).map(hex), root: { ...rootBody, signature: signJcs(rootBody, privateKey) },
  },
  checkpointProof: {
    format: "merkle-checkpoint-proof/v1", recordId: records[2].id, recordHash: records[2].hash, leafIndex: 2,
    auditPath: inclusionProof(2, day).map(hex), checkpoint: { ...cpBody, signature: signJcs(cpBody, privateKey) },
  },
};
writeFileSync("../../fixtures/synthetic-proofs.json", JSON.stringify(proofs, null, 2) + "\n");

// Key rotation: R1 signed by an old key, R2 by the current key; the export lists both windows.
const oldKey = newKey();
const curKey = newKey();
const rot: any[] = [];
let rprev = GENESIS;
[["K1", "2026-02-01T09:00:00.000Z", oldKey], ["K2", "2026-02-01T11:00:00.000Z", curKey]].forEach(([id, at, k]: any) => {
  const r: any = { ...base, id, kind: "check", decision: "allow", reasons: ["OK"], railRef: null, railStatus: null, refId: null, stepUp: null, gateState: { now: at }, intent, intentHash: intentHash(intent), prevHash: rprev, createdAt: at };
  r.hash = recordHash(r);
  r.signature = signHash(r.hash, k.privateKey);
  rprev = r.hash;
  rot.push(r);
});
const rotBody = {
  format: "nachweis/v1", exportedAt: "2026-02-01T12:00:00.000Z", subject: "K1", records: rot, server: curKey.did,
  serverKeys: [
    { id: oldKey.did, validFrom: "2026-01-01T00:00:00.000Z", validUntil: "2026-02-01T10:00:00.000Z" },
    { id: curKey.did, validFrom: "2026-02-01T10:00:00.000Z", validUntil: null },
  ],
};
writeFileSync(
  "../../fixtures/synthetic-rotation.json",
  // No "note" field here: the export proof covers every top-level field.
  JSON.stringify({ ...rotBody, proof: { type: "Ed25519Canonical", verificationMethod: curKey.did, signature: signJcs(rotBody, curKey.privateKey) } }, null, 2) + "\n",
);
console.log("wrote vectors, synthetic chain, Merkle vectors, proofs and rotation", did);

// Parent-revocation cascade. An otherwise-valid, unexpired child payment is
// allowed, then a `revocation` record is written for its parent, then the same
// child is denied with MANDATE_REVOKED. The verifiers in this repository check
// integrity and signatures only; they do not re-run the gate or check status
// lists (docs/nachweis-format.md §7).
function writeParentRevocation(): void {
  const server = newKey();
  const childAgent = newKey();
  const parentAgent = newKey();
  const parentId = "P1";
  const childId = "C1";
  const principal = "did:web:example.org";
  const payee = { type: "domain", value: "example.org" };
  const validFrom = "2026-03-01T09:00:00.000Z";
  const validUntil = "2026-03-01T12:00:00.000Z";

  const childIntent = (nonce: string, createdAt: string) => {
    const unsigned = {
      mandateId: childId,
      agentId: childAgent.did,
      amount: "9.00",
      currency: "EUR",
      payee,
      purpose: "software",
      reference: {},
      rail: "mollie",
      protocol: "mcp",
      nonce,
      createdAt,
    };
    return { ...unsigned, agentSignature: signJcs(unsigned, childAgent.privateKey) };
  };

  const gateState = (now: string, revocationBit: boolean) => ({
    now,
    spentThisPeriod: "0.00",
    seenInvoiceHashes: [] as string[],
    seenNonces: [] as string[],
    revocationBit,
    credentialProofValid: true,
    stepUpApproved: false,
  });

  const payBase = {
    agentId: childAgent.did,
    principalId: principal,
    rail: "mollie",
    amount: "9.00",
    currency: "EUR",
    payee,
    refId: null,
    stepUp: null,
    railRef: null,
    railStatus: null,
    v: 2,
    agentName: "child-agent",
  };

  const records: any[] = [];
  let prev = GENESIS;

  const allowIntent = childIntent("child-allow-nonce-01", "2026-03-01T10:00:00.000Z");
  const allow: any = {
    ...payBase,
    id: "C1-ALLOW",
    kind: "pay",
    mandateId: childId,
    decision: "allow",
    reasons: ["OK"],
    gateState: gateState("2026-03-01T10:00:00.000Z", false),
    intent: allowIntent,
    intentHash: intentHash(allowIntent),
    prevHash: prev,
    createdAt: "2026-03-01T10:00:00.500Z",
    mandateSeq: 1,
    mandatePrevHash: GENESIS,
  };
  allow.hash = recordHash(allow);
  allow.signature = signHash(allow.hash, server.privateKey);
  prev = allow.hash;
  records.push(allow);

  const revocation: any = {
    id: "P1-REVOKE",
    kind: "revocation",
    refId: null,
    mandateId: parentId,
    agentId: parentAgent.did,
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
    createdAt: "2026-03-01T10:00:01.000Z",
    v: 2,
    mandateSeq: 1,
    mandatePrevHash: GENESIS,
    agentName: "parent-agent",
    prevHash: prev,
  };
  revocation.hash = recordHash(revocation);
  revocation.signature = signHash(revocation.hash, server.privateKey);
  prev = revocation.hash;
  records.push(revocation);

  const denyIntent = childIntent("child-deny-nonce-02", "2026-03-01T10:00:02.000Z");
  const deny: any = {
    ...payBase,
    id: "C1-DENY",
    kind: "pay",
    mandateId: childId,
    decision: "deny",
    reasons: ["MANDATE_REVOKED"],
    gateState: gateState("2026-03-01T10:00:02.000Z", true),
    intent: denyIntent,
    intentHash: intentHash(denyIntent),
    prevHash: prev,
    createdAt: "2026-03-01T10:00:02.500Z",
    mandateSeq: 2,
    mandatePrevHash: allow.hash,
  };
  deny.hash = recordHash(deny);
  deny.signature = signHash(deny.hash, server.privateKey);
  records.push(deny);

  const credential = {
    "@context": ["https://www.w3.org/ns/credentials/v2", "https://prokura.network/ns/v1"],
    id: "urn:ulid:C1",
    type: ["VerifiableCredential", "AgentAuthorityCredential"],
    issuer: principal,
    validFrom,
    validUntil,
    credentialStatus: {
      id: "https://example.org/status/1#0",
      type: "BitstringStatusListEntry",
      statusPurpose: "revocation",
      statusListIndex: "0",
      statusListCredential: "https://example.org/status/1",
    },
    credentialSubject: {
      id: childAgent.did,
      principal: { id: principal, legalName: "example" },
      grantedBy: { name: "example", method: "demo-unsigned" },
      scope: {
        currency: "EUR",
        capPerTx: "100.00",
        capPeriod: { amount: "150.00", period: "P1D" },
        fourEyesAbove: "50.00",
        payees: [payee],
        rails: ["mollie"],
        purposes: ["software"],
      },
      delegation: { subDelegate: false, maxDepth: 0, parent: parentId },
      evidence: { retainDays: 3650, exportFormat: "nachweis/v1" },
    },
  };

  const body = {
    format: "nachweis/v1",
    note: "SYNTHETIC test data signed with a throwaway key. Not issued by Prokura. An otherwise-valid, unexpired child payment is allowed, then a revocation record is written for its parent, then the same child is denied with MANDATE_REVOKED. The offline verifiers check integrity and signatures only; they do not re-run the gate or check status lists (docs/nachweis-format.md §7).",
    exportedAt: "2026-03-01T10:00:03.000Z",
    subject: "C1-DENY",
    records,
    credential,
    server: server.did,
  };
  writeFileSync(
    "../../fixtures/synthetic-parent-revocation.json",
    JSON.stringify({ ...body, proof: { type: "Ed25519Canonical", verificationMethod: server.did, signature: signJcs(body, server.privateKey) } }, null, 2) + "\n",
  );
  console.log("wrote parent-revocation vector", server.did);
}

// Revocation received after allow and before the execution's status read.
// receivedAt is on the operator clock and is before statusAtSubmission.readAt,
// while the execution records revocationSeq 0. Verifiers report revocationRead=LAG
// and still accept the export: the records are intact (§3.8). They do not decide
// whether the rail could have stopped the payment.
function writeRevocationGap(): void {
  const server = newKey();
  const agent = newKey();
  const mandateId = "M1";
  const principal = "did:web:example.org";
  const payee = { type: "domain", value: "example.org" };
  const unsigned = {
    mandateId,
    agentId: agent.did,
    amount: "9.00",
    currency: "EUR",
    payee,
    purpose: "software",
    reference: {},
    rail: "mollie",
    protocol: "ap2",
    nonce: "gap-allow-nonce-01",
    createdAt: "2026-04-01T10:00:00.000Z",
  };
  const intent = { ...unsigned, agentSignature: signJcs(unsigned, agent.privateKey) };
  const gateState = {
    now: "2026-04-01T10:00:00.000Z",
    spentThisPeriod: "0.00",
    seenInvoiceHashes: [] as string[],
    seenNonces: [] as string[],
    revocationBit: false,
    credentialProofValid: true,
    stepUpApproved: false,
  };
  const common = {
    mandateId,
    agentId: agent.did,
    principalId: principal,
    rail: "mollie",
    amount: "9.00",
    currency: "EUR",
    payee,
    stepUp: null,
    v: 2,
    agentName: "gap-agent",
  };

  const records: any[] = [];
  let prev = GENESIS;

  const allow: any = {
    ...common,
    id: "M1-ALLOW",
    kind: "pay",
    refId: null,
    decision: "allow",
    reasons: ["OK"],
    gateState,
    intent,
    intentHash: intentHash(intent),
    railRef: null,
    railStatus: null,
    prevHash: prev,
    createdAt: "2026-04-01T10:00:00.500Z",
    mandateSeq: 1,
    mandatePrevHash: GENESIS,
  };
  allow.hash = recordHash(allow);
  allow.signature = signHash(allow.hash, server.privateKey);
  prev = allow.hash;
  records.push(allow);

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
    createdAt: "2026-04-01T10:00:02.500Z",
    v: 2,
    mandateSeq: 2,
    mandatePrevHash: allow.hash,
    agentName: null,
    prevHash: prev,
    requestedBy: principal,
    receivedAt: "2026-04-01T10:00:02.000Z",
    receivedAtClock: "operator",
    revocationSeq: 1,
  };
  revocation.hash = recordHash(revocation);
  revocation.signature = signHash(revocation.hash, server.privateKey);
  prev = revocation.hash;
  records.push(revocation);

  const execution: any = {
    ...common,
    id: "M1-EXEC",
    kind: "execution",
    refId: allow.id,
    decision: null,
    reasons: [],
    gateState: null,
    intent,
    intentHash: intentHash(intent),
    railRef: "tr_gap_1",
    railStatus: null,
    prevHash: prev,
    createdAt: "2026-04-01T10:00:05.500Z",
    mandateSeq: 3,
    mandatePrevHash: revocation.hash,
    statusAtSubmission: { readAt: "2026-04-01T10:00:04.000Z", revocationSeq: 0 },
  };
  execution.hash = recordHash(execution);
  execution.signature = signHash(execution.hash, server.privateKey);
  records.push(execution);

  const note = "SYNTHETIC test data signed with a throwaway key. Not issued by Prokura. An allow is followed by a revocation whose receivedAt (operator clock) is before the execution record's statusAtSubmission.readAt, while that read records revocationSeq 0. The offline verifiers check integrity and signatures, and when these fields are present that they are well-formed. This ordering is revocationRead=LAG. LAG does not fail the export. The verifiers do not re-run the gate, check status lists, or decide whether the rail could still have stopped the payment (docs/nachweis-format.md §3.8 and §7).";
  const body = {
    format: "nachweis/v1",
    note,
    exportedAt: "2026-04-01T10:00:06.000Z",
    subject: "M1-EXEC",
    records,
    server: server.did,
  };
  writeFileSync(
    "../../fixtures/synthetic-revocation-gap.json",
    JSON.stringify({ ...body, proof: { type: "Ed25519Canonical", verificationMethod: server.did, signature: signJcs(body, server.privateKey) } }, null, 2) + "\n",
  );
  console.log("wrote revocation-gap vector", server.did);
}

// Revocation received after allow and before submission, and the submission's
// status read does reflect it: statusAtSubmission records revocationSeq 1 and
// railRef is null — the instruction was not submitted. Verifiers report
// revocationRead=OK (§3.8).
function writeRevocationReflected(): void {
  const server = newKey();
  const agent = newKey();
  const mandateId = "M2";
  const principal = "did:web:example.org";
  const payee = { type: "domain", value: "example.org" };
  const unsigned = {
    mandateId,
    agentId: agent.did,
    amount: "9.00",
    currency: "EUR",
    payee,
    purpose: "software",
    reference: {},
    rail: "mollie",
    protocol: "ap2",
    nonce: "reflected-allow-nonce-01",
    createdAt: "2026-04-01T10:00:00.000Z",
  };
  const intent = { ...unsigned, agentSignature: signJcs(unsigned, agent.privateKey) };
  const gateState = {
    now: "2026-04-01T10:00:00.000Z",
    spentThisPeriod: "0.00",
    seenInvoiceHashes: [] as string[],
    seenNonces: [] as string[],
    revocationBit: false,
    credentialProofValid: true,
    stepUpApproved: false,
  };
  const common = {
    mandateId,
    agentId: agent.did,
    principalId: principal,
    rail: "mollie",
    amount: "9.00",
    currency: "EUR",
    payee,
    stepUp: null,
    v: 2,
    agentName: "reflected-agent",
  };

  const records: any[] = [];
  let prev = GENESIS;

  const allow: any = {
    ...common,
    id: "M2-ALLOW",
    kind: "pay",
    refId: null,
    decision: "allow",
    reasons: ["OK"],
    gateState,
    intent,
    intentHash: intentHash(intent),
    railRef: null,
    railStatus: null,
    prevHash: prev,
    createdAt: "2026-04-01T10:00:00.500Z",
    mandateSeq: 1,
    mandatePrevHash: GENESIS,
  };
  allow.hash = recordHash(allow);
  allow.signature = signHash(allow.hash, server.privateKey);
  prev = allow.hash;
  records.push(allow);

  const revocation: any = {
    id: "M2-REVOKE",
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
    createdAt: "2026-04-01T10:00:02.500Z",
    v: 2,
    mandateSeq: 2,
    mandatePrevHash: allow.hash,
    agentName: null,
    prevHash: prev,
    requestedBy: principal,
    receivedAt: "2026-04-01T10:00:02.000Z",
    receivedAtClock: "operator",
    revocationSeq: 1,
  };
  revocation.hash = recordHash(revocation);
  revocation.signature = signHash(revocation.hash, server.privateKey);
  prev = revocation.hash;
  records.push(revocation);

  const execution: any = {
    ...common,
    id: "M2-EXEC",
    kind: "execution",
    refId: allow.id,
    decision: null,
    reasons: [],
    gateState: null,
    intent,
    intentHash: intentHash(intent),
    railRef: null,
    railStatus: null,
    prevHash: prev,
    createdAt: "2026-04-01T10:00:04.500Z",
    mandateSeq: 3,
    mandatePrevHash: revocation.hash,
    statusAtSubmission: { readAt: "2026-04-01T10:00:04.000Z", revocationSeq: 1 },
  };
  execution.hash = recordHash(execution);
  execution.signature = signHash(execution.hash, server.privateKey);
  records.push(execution);

  const note = "SYNTHETIC test data signed with a throwaway key. Not issued by Prokura. An allow is followed by a revocation whose receivedAt (operator clock) is after the decision and before submission. The execution record's statusAtSubmission read does reflect the revocation (revocationSeq 1), and the instruction was not submitted to the rail (railRef is null). The offline verifiers check integrity and signatures, and when these fields are present that they are well-formed. This ordering is revocationRead=OK. The verifiers do not re-run the gate, check status lists, or decide whether the rail could still have stopped the payment (docs/nachweis-format.md §3.8 and §7). The offline verifiers check integrity and signatures. They do not re-run the gate, so VERIFIED means the record is consistent and signed, not that the decision was right.";
  const body = {
    format: "nachweis/v1",
    note,
    exportedAt: "2026-04-01T10:00:06.000Z",
    subject: "M2-EXEC",
    records,
    server: server.did,
  };
  writeFileSync(
    "../../fixtures/synthetic-revocation-reflected.json",
    JSON.stringify({ ...body, proof: { type: "Ed25519Canonical", verificationMethod: server.did, signature: signJcs(body, server.privateKey) } }, null, 2) + "\n",
  );
  console.log("wrote revocation-reflected vector", server.did);
}

writeParentRevocation();
writeRevocationGap();
writeRevocationEqualSeq();
writeRevocationNotCompared();
writeRevocationAfterRead();
writeRotationBoundary();

// Same chain as the revocation-gap vector, with the receipt fields and times varied.
function writeRevocationOrdering(opts: {
  file: string;
  note: string;
  exportedAt: string;
  revocationCreatedAt: string;
  executionCreatedAt: string;
  readAt: string;
  receipt: Record<string, unknown>;
}): void {
  const server = newKey();
  const agent = newKey();
  const mandateId = "M1";
  const principal = "did:web:example.org";
  const payee = { type: "domain", value: "example.org" };
  const unsigned = {
    mandateId,
    agentId: agent.did,
    amount: "9.00",
    currency: "EUR",
    payee,
    purpose: "software",
    reference: {},
    rail: "mollie",
    protocol: "ap2",
    nonce: "gap-allow-nonce-01",
    createdAt: "2026-04-01T10:00:00.000Z",
  };
  const intent = { ...unsigned, agentSignature: signJcs(unsigned, agent.privateKey) };
  const gateState = {
    now: "2026-04-01T10:00:00.000Z",
    spentThisPeriod: "0.00",
    seenInvoiceHashes: [] as string[],
    seenNonces: [] as string[],
    revocationBit: false,
    credentialProofValid: true,
    stepUpApproved: false,
  };
  const common = {
    mandateId,
    agentId: agent.did,
    principalId: principal,
    rail: "mollie",
    amount: "9.00",
    currency: "EUR",
    payee,
    stepUp: null,
    v: 2,
    agentName: "gap-agent",
  };

  const records: any[] = [];
  let prev = GENESIS;

  const allow: any = {
    ...common,
    id: "M1-ALLOW",
    kind: "pay",
    refId: null,
    decision: "allow",
    reasons: ["OK"],
    gateState,
    intent,
    intentHash: intentHash(intent),
    railRef: null,
    railStatus: null,
    prevHash: prev,
    createdAt: "2026-04-01T10:00:00.500Z",
    mandateSeq: 1,
    mandatePrevHash: GENESIS,
  };
  allow.hash = recordHash(allow);
  allow.signature = signHash(allow.hash, server.privateKey);
  prev = allow.hash;
  records.push(allow);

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
    createdAt: opts.revocationCreatedAt,
    v: 2,
    mandateSeq: 2,
    mandatePrevHash: allow.hash,
    agentName: null,
    prevHash: prev,
    ...opts.receipt,
  };
  revocation.hash = recordHash(revocation);
  revocation.signature = signHash(revocation.hash, server.privateKey);
  prev = revocation.hash;
  records.push(revocation);

  const execution: any = {
    ...common,
    id: "M1-EXEC",
    kind: "execution",
    refId: allow.id,
    decision: null,
    reasons: [],
    gateState: null,
    intent,
    intentHash: intentHash(intent),
    railRef: "tr_gap_1",
    railStatus: null,
    prevHash: prev,
    createdAt: opts.executionCreatedAt,
    mandateSeq: 3,
    mandatePrevHash: revocation.hash,
    statusAtSubmission: { readAt: opts.readAt, revocationSeq: 0 },
  };
  execution.hash = recordHash(execution);
  execution.signature = signHash(execution.hash, server.privateKey);
  records.push(execution);

  const body = {
    format: "nachweis/v1",
    note: opts.note,
    exportedAt: opts.exportedAt,
    subject: "M1-EXEC",
    records,
    server: server.did,
  };
  writeFileSync(
    opts.file,
    JSON.stringify({ ...body, proof: { type: "Ed25519Canonical", verificationMethod: server.did, signature: signJcs(body, server.privateKey) } }, null, 2) + "\n",
  );
  console.log("wrote", opts.file, server.did);
}

function writeRevocationEqualSeq(): void {
  const at = "2026-04-01T10:00:02.000Z";
  writeRevocationOrdering({
    file: "../../fixtures/synthetic-revocation-equal-seq.json",
    exportedAt: "2026-04-01T10:00:06.000Z",
    revocationCreatedAt: "2026-04-01T10:00:02.500Z",
    executionCreatedAt: "2026-04-01T10:00:03.500Z",
    readAt: at,
    receipt: {
      requestedBy: "did:web:example.org",
      receivedAt: at,
      receivedAtClock: "operator",
      revocationSeq: 1,
    },
    note: "SYNTHETIC test data signed with a throwaway key. Not issued by Prokura. An allow is followed by a revocation whose receivedAt (operator clock) is the same instant as the execution record's statusAtSubmission.readAt. The revocation's revocationSeq is 1 and the read records 0, so revocationSeq decides the order: revocationRead=LAG. The execution's createdAt is not compared with readAt. LAG does not fail the export (docs/nachweis-format.md §3.8).",
  });
}

function writeRevocationNotCompared(): void {
  writeRevocationOrdering({
    file: "../../fixtures/synthetic-revocation-not-compared.json",
    exportedAt: "2026-04-01T10:00:06.000Z",
    revocationCreatedAt: "2026-04-01T10:00:02.500Z",
    executionCreatedAt: "2026-04-01T10:00:05.500Z",
    readAt: "2026-04-01T10:00:04.000Z",
    receipt: { requestedBy: "did:web:example.org" },
    note: "SYNTHETIC test data signed with a throwaway key. Not issued by Prokura. An allow is followed by a revocation that names requestedBy and omits receivedAt and revocationSeq, then an execution with statusAtSubmission. The revocation cannot be ordered against the read, so revocationRead=NOT_COMPARED. NOT_COMPARED is not OK and does not fail the export (docs/nachweis-format.md §3.8). It is not the receipt resolver's NOT_CHECKED (§8.4).",
  });
}

function writeRevocationAfterRead(): void {
  writeRevocationOrdering({
    file: "../../fixtures/synthetic-revocation-after-read.json",
    exportedAt: "2026-04-01T10:00:06.000Z",
    revocationCreatedAt: "2026-04-01T10:00:03.500Z",
    executionCreatedAt: "2026-04-01T10:00:05.500Z",
    readAt: "2026-04-01T10:00:02.000Z",
    receipt: {
      requestedBy: "did:web:example.org",
      receivedAt: "2026-04-01T10:00:03.000Z",
      receivedAtClock: "operator",
      revocationSeq: 1,
    },
    note: "SYNTHETIC test data signed with a throwaway key. Not issued by Prokura. An allow is followed by a revocation whose receivedAt (operator clock) is after the execution record's statusAtSubmission.readAt and before the execution record's createdAt, while that read records revocationSeq 0: the read saw no revocation, and the revocation arrived after it. The execution was submitted to the rail (railRef is set). The offline verifiers check integrity and signatures, and when these fields are present that they are well-formed. This ordering is revocationRead=OK, because the revocation was not received before the read. The verifiers do not re-run the gate, check status lists, or decide whether the rail could still have stopped the payment (docs/nachweis-format.md §3.8 and §7).",
  });
}

// Same windows as synthetic-rotation.json, with records at the two instants §4
// is most precise about: createdAt equals the retired key's validFrom, and
// createdAt equals that key's validUntil (the active key's validFrom). The
// boundary record is signed by the active key, because validUntil is exclusive.
function writeRotationBoundary(): void {
  const oldKey = newKey();
  const curKey = newKey();
  const intent = { amount: "9.00", currency: "EUR", payee: { type: "domain", value: "example.org" }, purpose: "software", rail: "mollie" };
  const base = { mandateId: "M1", agentId: "did:key:example-agent", principalId: "did:web:example.org", rail: "mollie", amount: "9.00", currency: "EUR", payee: intent.payee };
  const retiredFrom = "2026-01-01T00:00:00.000Z";
  const boundary = "2026-02-01T10:00:00.000Z";
  const plan: Array<[string, string, { privateKey: KeyObject; did: string }]> = [
    ["K0", retiredFrom, oldKey],
    ["K1", "2026-02-01T09:00:00.000Z", oldKey],
    ["KB", boundary, curKey],
    ["K2", "2026-02-01T11:00:00.000Z", curKey],
  ];
  const records: any[] = [];
  let prev = GENESIS;
  for (const [id, at, key] of plan) {
    const r: any = { ...base, id, kind: "check", decision: "allow", reasons: ["OK"], railRef: null, railStatus: null, refId: null, stepUp: null, gateState: { now: at }, intent, intentHash: intentHash(intent), prevHash: prev, createdAt: at };
    r.hash = recordHash(r);
    r.signature = signHash(r.hash, key.privateKey);
    prev = r.hash;
    records.push(r);
  }
  const body = {
    format: "nachweis/v1",
    exportedAt: "2026-02-01T12:00:00.000Z",
    subject: "K0",
    records,
    server: curKey.did,
    serverKeys: [
      { id: oldKey.did, validFrom: retiredFrom, validUntil: boundary },
      { id: curKey.did, validFrom: boundary, validUntil: null },
    ],
  };
  writeFileSync(
    "../../fixtures/synthetic-rotation-boundary.json",
    // No "note" field here: the export proof covers every top-level field.
    JSON.stringify({ ...body, proof: { type: "Ed25519Canonical", verificationMethod: curKey.did, signature: signJcs(body, curKey.privateKey) } }, null, 2) + "\n",
  );
  console.log("wrote rotation-boundary vector", curKey.did);
}
