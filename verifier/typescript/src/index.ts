/**
 * Offline verifier for Prokura Nachweis exports, payment authorisation
 * evidence, signed daily roots, hourly checkpoints and Merkle inclusion proofs.
 *
 * Every rule is specified in docs/nachweis-format.md. Section numbers in the
 * comments below (§n) refer to that document.
 */
import { createHash, createPublicKey, verify as edVerify } from "node:crypto";
import canonicalizeLib from "canonicalize";
import { verifyAcpApprovedStateBinding, verifyX402SignedDeliveryReceipt } from "./interop.js";

// canonicalize ships CJS + ESM typings that differ between versions; normalise.
const jcs = canonicalizeLib as unknown as (v: unknown) => string | undefined;

export const GENESIS = "0".repeat(64);

/** §3.2: the remaining stored fields, in the object that closes the hashed array. */
export const RECORD_FIELDS = [
  "id", "kind", "refId", "mandateId", "agentId", "principalId", "intentHash",
  "stepUp", "gateState", "rail", "railStatus", "amount", "currency", "payee",
] as const;

type Json = null | boolean | number | string | Json[] | { [k: string]: Json };
export type NachweisRecord = { [k: string]: Json | undefined };

export function canonicalize(value: unknown): string {
  const s = jcs(value);
  if (s === undefined) throw new Error("value cannot be canonicalized");
  return s;
}

const sha256Hex = (data: string | Uint8Array) => createHash("sha256").update(data).digest("hex");

/** §2.4: optional receipt and submission fields. A present key is hashed, including null. */
const OPTIONAL_HASH_FIELDS = [
  "requestedBy", "receivedAt", "receivedAtClock", "revocationSeq", "statusAtSubmission",
] as const;

/** §3.2: SHA-256 over RFC 8785 [prevHash, intent, decision, reasons, railRef, createdAt, rest]. */
export function recordHash(r: NachweisRecord): string {
  const rest: Record<string, unknown> = {};
  for (const k of RECORD_FIELDS) rest[k] = r[k]; // a missing key is left out (JCS drops undefined)
  if (r.v === 2) {
    rest.v = 2;
    rest.mandateSeq = r.mandateSeq ?? null;
    rest.mandatePrevHash = r.mandatePrevHash ?? null;
    rest.agentName = r.agentName ?? null;
  }
  // §2.4 keys are included only when present, so records written before them still match.
  for (const k of OPTIONAL_HASH_FIELDS) if (Object.hasOwn(r, k)) rest[k] = r[k];
  return sha256Hex(canonicalize([r.prevHash, r.intent, r.decision, r.reasons, r.railRef, r.createdAt, rest]));
}

/** §3.4: "sha256:" + hex SHA-256 of the canonical intent, agentSignature included. */
export const intentHash = (intent: unknown) => "sha256:" + sha256Hex(canonicalize(intent));

/** §5: RFC 9162 leaf hash, SHA-256(0x00 || data). */
export const merkleLeaf = (leaf: Uint8Array) => createHash("sha256").update(Buffer.from([0])).update(leaf).digest();
/** §5: RFC 9162 node hash, SHA-256(0x01 || left || right). */
export const merkleNode = (l: Uint8Array, r: Uint8Array) =>
  createHash("sha256").update(Buffer.from([1])).update(l).update(r).digest();
/** §5: the leaf of an evidence record is its 32-byte hash (the raw bytes of the hex `hash`). */
export const recordLeaf = (recordHashHex: string) => merkleLeaf(Buffer.from(recordHashHex, "hex"));

const split = (n: number) => {
  let k = 1;
  while (k * 2 < n) k *= 2;
  return k;
};

/** §5: Merkle Tree Hash over leaf hashes (RFC 9162 §2.1.1). The empty tree hashes to SHA-256(""). */
export function merkleRoot(leaves: Uint8Array[]): Uint8Array {
  if (leaves.length === 0) return createHash("sha256").digest();
  if (leaves.length === 1) return leaves[0];
  const k = split(leaves.length);
  return merkleNode(merkleRoot(leaves.slice(0, k)), merkleRoot(leaves.slice(k)));
}

/** §5: audit path for leaf m (RFC 9162 §2.1.3.1). */
export function inclusionProof(m: number, leaves: Uint8Array[]): Uint8Array[] {
  if (m < 0 || m >= leaves.length) throw new RangeError("leaf index out of range");
  if (leaves.length === 1) return [];
  const k = split(leaves.length);
  return m < k
    ? [...inclusionProof(m, leaves.slice(0, k)), merkleRoot(leaves.slice(k))]
    : [...inclusionProof(m - k, leaves.slice(k)), merkleRoot(leaves.slice(0, k))];
}

/** §5: verify an audit path (RFC 9162 §2.1.3.2). */
export function verifyInclusion(leaf: Uint8Array, index: number, treeSize: number, path: Uint8Array[], root: Uint8Array): boolean {
  if (!Number.isInteger(index) || !Number.isInteger(treeSize) || index < 0 || index >= treeSize) return false;
  let fn = index;
  let sn = treeSize - 1;
  let r: Uint8Array = leaf;
  for (const p of path) {
    if (sn === 0) return false;
    if (fn % 2 === 1 || fn === sn) {
      r = merkleNode(p, r);
      if (fn % 2 === 0) while (fn % 2 === 0 && fn !== 0) { fn >>= 1; sn >>= 1; }
    } else {
      r = merkleNode(r, p);
    }
    fn >>= 1;
    sn >>= 1;
  }
  return sn === 0 && Buffer.from(r).equals(Buffer.from(root));
}

const B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
function b58decode(s: string): Uint8Array {
  let n = 0n;
  for (const c of s) {
    const i = B58.indexOf(c);
    if (i < 0) throw new Error("invalid base58 character");
    n = n * 58n + BigInt(i);
  }
  const bytes: number[] = [];
  while (n > 0n) { bytes.unshift(Number(n & 0xffn)); n >>= 8n; }
  let zeros = 0;
  while (s[zeros] === "1") zeros++;
  return Uint8Array.from([...new Array(zeros).fill(0), ...bytes]);
}

/** did:key:z6Mk... -> 32-byte Ed25519 public key (multicodec 0xed01). */
export function didKeyToEd25519(did: string): Uint8Array {
  const m = /^did:key:z([1-9A-HJ-NP-Za-km-z]+)(?:#.*)?$/.exec(did);
  if (!m) throw new Error("not a base58btc did:key");
  const raw = b58decode(m[1]);
  if (raw.length !== 34 || raw[0] !== 0xed || raw[1] !== 0x01) throw new Error("not an Ed25519 did:key");
  return raw.slice(2);
}

// RFC 8032: p = 2**255 - 19; L is the prime order of the base point.
const ED25519_P = (1n << 255n) - 19n;
const ED25519_L = (1n << 252n) + 27742317777372353535851937790883648493n;

// The eight points of order 1, 2, 4 or 8 on edwards25519, compressed.
// RFC 8032 §8: implementations disagree on signatures that use these as A or R.
// Both verifiers reject them. Encodings also appear in fixtures/ed25519-strict-vectors.json.
const ED25519_SMALL_ORDER = new Set([
  "0100000000000000000000000000000000000000000000000000000000000000", // identity
  "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // order 2
  "0000000000000000000000000000000000000000000000000000000000000000", // order 4
  "0000000000000000000000000000000000000000000000000000000000000080", // order 4
  "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05", // order 8
  "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85", // order 8
  "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a", // order 8
  "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa", // order 8
]);

function leInt(b: Uint8Array): bigint {
  let n = 0n;
  for (let i = b.length - 1; i >= 0; i--) n = (n << 8n) + BigInt(b[i]!);
  return n;
}

// y-coordinates of the small-order points (sign bit cleared). Matching on y alone also
// catches the non-canonical "x = 0 but sign bit set" encodings 01..80 and ec..ff.
const clearSign = (pt: Uint8Array) => { const b = Buffer.from(pt); b[31] = b[31]! & 0x7f; return b.toString("hex"); };
const ED25519_SMALL_ORDER_Y = new Set([...ED25519_SMALL_ORDER].map((h) => clearSign(Buffer.from(h, "hex"))));

function ed25519PointRejected(pt: Uint8Array): boolean {
  if (pt.length !== 32) return true;
  const y = leInt(pt) & ((1n << 255n) - 1n);
  return y >= ED25519_P || ED25519_SMALL_ORDER_Y.has(clearSign(pt));
}

/** §3.5: Ed25519 verification as both verifiers implement it.
 *  RFC 8032 §5.1.3 (reject a point with y >= p), §5.1.7 (reject S >= L), plus
 *  rejection of the eight small-order points as A or R, then the RFC 8032
 *  verification equation. */
export function ed25519Ok(pub: Uint8Array, sigB64url: unknown, msg: Uint8Array): boolean {
  if (typeof sigB64url !== "string" || !sigB64url) return false;
  if (pub.length !== 32) return false;
  let sig: Buffer;
  try { sig = Buffer.from(sigB64url.trim(), "base64url"); } catch { return false; }
  if (sig.length !== 64) return false;
  if (leInt(sig.subarray(32)) >= ED25519_L) return false;
  if (ed25519PointRejected(pub) || ed25519PointRejected(sig.subarray(0, 32))) return false;
  try {
    const key = createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: Buffer.from(pub).toString("base64url") }, format: "jwk" });
    return edVerify(null, msg, key, sig);
  } catch {
    return false;
  }
}

/** A pinned key, a list of pinned keys (the published key ring), or nothing. */
export type PinnedKeys = string | string[] | undefined;

const bareDid = (k: string) => k.split("#")[0];
const pinnedSet = (p: PinnedKeys) =>
  p === undefined || (Array.isArray(p) && p.length === 0) ? undefined : new Set([p].flat().map(bareDid));
const SELF_ASSERTED =
  "server key taken from the file itself (self-asserted). Pin it with --server-key: the 'evidence' key from GET https://api.prokura.network/v1/public/keys, or the 'server' of a signed daily root";
/** Missing or null top-level proof. Not used for a proof that is present (that stays OK or FAIL). */
const EXPORT_PROOF_ABSENT =
  "export has no top-level proof: subject, credential and the other top-level fields are not bound by a signature (§3.7)";

// §2.4 / §3.8. Sequences stay inside a safe integer so both verifiers agree.
const MAX_SEQ = Number.MAX_SAFE_INTEGER;
const OFFSET_TIME = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(\.\d{1,3})?(Z|[+-](\d{2}):(\d{2}))$/;
const MONTH_DAYS = [0, 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
const RECEIPT_KEYS = ["requestedBy", "receivedAt", "receivedAtClock", "revocationSeq"] as const;

function isSeq(n: unknown, lo: number): n is number {
  return typeof n === "number" && Number.isFinite(n) && Number.isInteger(n) && n >= lo && n <= MAX_SEQ;
}

function leap(year: number): boolean {
  return year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0);
}

/** Days since 1970-01-01 (Howard Hinnant). year/month/day are a real civil date. */
function daysFromCivil(year: number, month: number, day: number): number {
  year -= month <= 2 ? 1 : 0;
  const era = Math.floor((year >= 0 ? year : year - 399) / 400);
  const yoe = year - era * 400;
  const mp = month > 2 ? month - 3 : month + 9;
  const doy = Math.floor((153 * mp + 2) / 5) + day - 1;
  const doe = yoe * 365 + Math.floor(yoe / 4) - Math.floor(yoe / 100) + doy;
  return era * 146097 + doe - 719468;
}

/** §2.4 time as UTC milliseconds, or null. An offset is applied; the text is not ordered as a string. */
function epochMs(value: unknown): number | null {
  if (typeof value !== "string") return null;
  const m = OFFSET_TIME.exec(value);
  if (!m) return null;
  const year = Number(m[1]), month = Number(m[2]), day = Number(m[3]);
  const hour = Number(m[4]), minute = Number(m[5]), second = Number(m[6]);
  if (month < 1 || month > 12 || hour > 23 || minute > 59 || second > 59) return null;
  const dim = month === 2 && leap(year) ? 29 : MONTH_DAYS[month]!;
  if (day < 1 || day > dim) return null;
  const millis = m[7] ? Number(m[7].slice(1).padEnd(3, "0")) : 0;
  const tz = m[8]!;
  let offset = 0;
  if (tz !== "Z") {
    const offH = Number(m[9]), offM = Number(m[10]);
    if (offH > 23 || offM > 59) return null;
    offset = (tz[0] === "+" ? 1 : -1) * (offH * 60 + offM) * 60 * 1000;
  }
  const local = daysFromCivil(year, month, day) * 86400000 + ((hour * 60 + minute) * 60 + second) * 1000 + millis;
  return local - offset;
}

function requestedByOk(value: unknown): boolean {
  return typeof value === "string" && value.length >= 1 && value.length <= 512 && [...value].every((ch) => ch.charCodeAt(0) >= 0x20);
}

function revocationShape(record: NachweisRecord, duplicate: boolean): string {
  if (Object.hasOwn(record, "requestedBy") && !requestedByOk(record.requestedBy)) {
    return "FAIL (requestedBy must be a non-empty string)";
  }
  if (Object.hasOwn(record, "receivedAt")) {
    const received = epochMs(record.receivedAt);
    if (received === null) return "FAIL (receivedAt is not an ISO 8601 time with an offset)";
    const written = epochMs(record.createdAt);
    if (written === null) return "FAIL (receivedAt cannot be ordered against createdAt)";
    if (received > written) return "FAIL (receivedAt is after createdAt)";
  }
  if (Object.hasOwn(record, "receivedAtClock") && record.receivedAtClock !== "operator") {
    return 'FAIL (receivedAtClock must be "operator")';
  }
  if (Object.hasOwn(record, "revocationSeq") && !isSeq(record.revocationSeq, 1)) {
    return "FAIL (revocationSeq must be an integer >= 1)";
  }
  if (duplicate) return "FAIL (duplicate revocationSeq for this mandate)";
  return "OK";
}

function submissionShape(value: unknown): string {
  if (!value || typeof value !== "object" || Array.isArray(value)) return "FAIL (statusAtSubmission must be an object)";
  const status = value as Record<string, unknown>;
  if (!Object.hasOwn(status, "readAt") || !Object.hasOwn(status, "revocationSeq")) {
    return "FAIL (statusAtSubmission needs readAt and revocationSeq)";
  }
  if (epochMs(status.readAt) === null) return "FAIL (statusAtSubmission.readAt is not an ISO 8601 time with an offset)";
  if (!isSeq(status.revocationSeq, 0)) return "FAIL (statusAtSubmission.revocationSeq must be an integer >= 0)";
  return "OK";
}

/** Absent timing keys, or null when both `receivedAt` and `revocationSeq` are present. */
function omittedTiming(rev: NachweisRecord): string | null {
  const missing: string[] = [];
  if (!Object.hasOwn(rev, "receivedAt")) missing.push("receivedAt");
  if (!Object.hasOwn(rev, "revocationSeq")) missing.push("revocationSeq");
  return missing.length === 0 ? null : missing.join(" and ");
}

/**
 * §3.8. Shape of optional fields, then LAG when a revocation was received before
 * the execution's status read, or at the same instant with a higher sequence.
 * A same-mandate revocation that omits receivedAt or revocationSeq is NOT_COMPARED
 * when nothing qualifies as LAG. Returns how many execution records are LAG.
 * LAG and NOT_COMPARED do not fail the export. An execution's createdAt is not
 * compared with readAt.
 */
function applyRevocationChecks(records: NachweisRecord[], results: RecordResult[]): number {
  const seqs = new Map<unknown, number[]>();
  for (const record of records) {
    if (record.kind !== "revocation" || !RECEIPT_KEYS.some((k) => Object.hasOwn(record, k))) continue;
    const mandate = record.mandateId;
    if (isSeq(record.revocationSeq, 1) && (mandate === null || typeof mandate === "string")) {
      const list = seqs.get(mandate) ?? [];
      list.push(record.revocationSeq);
      seqs.set(mandate, list);
    }
  }
  const usable: NachweisRecord[] = [];
  records.forEach((record, i) => {
    if (record.kind === "revocation" && RECEIPT_KEYS.some((k) => Object.hasOwn(record, k))) {
      const seq = record.revocationSeq;
      const list = seqs.get(record.mandateId) ?? [];
      const duplicate = isSeq(seq, 1) && list.filter((s) => s === seq).length > 1;
      const shape = revocationShape(record, duplicate);
      results[i]!.revocation = shape;
      if (shape === "OK" && Object.hasOwn(record, "receivedAt") && Object.hasOwn(record, "revocationSeq")) usable.push(record);
    }
    if (record.kind === "execution" && Object.hasOwn(record, "statusAtSubmission")) {
      results[i]!.revocationRead = submissionShape(record.statusAtSubmission);
    }
  });
  records.forEach((record, i) => {
    if (results[i]!.revocationRead !== "OK") return;
    const status = record.statusAtSubmission as Record<string, unknown>;
    const readAt = epochMs(status.readAt);
    const seen = status.revocationSeq;
    const mandate = record.mandateId;
    if (typeof mandate !== "string" || readAt === null || !isSeq(seen, 0)) return;
    const lagged = usable.filter((rev) => {
      if (rev.mandateId !== mandate) return false;
      const got = epochMs(rev.receivedAt);
      const seq = rev.revocationSeq;
      return got !== null && isSeq(seq, 1) && got <= readAt && seq > seen;
    });
    if (lagged.length > 0) {
      lagged.sort((a, b) => {
        const bySeq = (a.revocationSeq as number) - (b.revocationSeq as number);
        if (bySeq !== 0) return bySeq;
        const ai = idSort(a.id), bi = idSort(b.id);
        return ai < bi ? -1 : ai > bi ? 1 : 0;
      });
      const rev = lagged[0]!;
      const got = epochMs(rev.receivedAt);
      const rid = typeof rev.id === "string" ? rev.id : "?";
      const detail = got === readAt
        ? `equals readAt ${status.readAt} and is above revocationSeq ${seen}`
        : `is before readAt ${status.readAt} and above revocationSeq ${seen}`;
      results[i]!.revocationRead =
        `LAG (revocation ${rid} seq ${rev.revocationSeq} receivedAt ${rev.receivedAt} ${detail})`;
      return;
    }
    const incomparable = records.filter((rev) => rev.kind === "revocation" && rev.mandateId === mandate && omittedTiming(rev) !== null);
    if (incomparable.length === 0) return;
    incomparable.sort((a, b) => {
      const ai = idSort(a.id), bi = idSort(b.id);
      return ai < bi ? -1 : ai > bi ? 1 : 0;
    });
    const rev = incomparable[0]!;
    const rid = typeof rev.id === "string" ? rev.id : "?";
    results[i]!.revocationRead = `NOT_COMPARED (revocation ${rid} omits ${omittedTiming(rev)})`;
  });
  return results.filter((rec) => typeof rec.revocationRead === "string" && rec.revocationRead.startsWith("LAG")).length;
}

function idSort(value: unknown): string {
  return typeof value === "string" ? value : "";
}

/** §4: the key that signed a record: the serverKeys window that contains its createdAt, else `server`. */
export function serverKeyAt(keys: unknown, createdAt: unknown, fallback: string): string {
  if (!Array.isArray(keys) || typeof createdAt !== "string") return fallback;
  const t = Date.parse(createdAt);
  const k = keys.find(
    (w: any) => w && typeof w.id === "string" && Date.parse(w.validFrom) <= t && (w.validUntil == null || t < Date.parse(w.validUntil)),
  );
  return k?.id ?? fallback;
}

/** Ed25519 public key for a did:key, or null if it is not one. */
function keyBytes(did: string): Uint8Array | null {
  try { return didKeyToEd25519(did); } catch { return null; }
}

export interface RecordResult { id: unknown; kind: unknown; decision: unknown; [check: string]: unknown }
export interface Report {
  ok: boolean;
  records: RecordResult[];
  /** "OK", a "FAIL…" reason, or "ABSENT" when an export's top-level proof is missing or null. */
  exportProof?: string;
  /** Set only on failure: the export's server key is not among the pinned keys. */
  serverKey?: string;
  /** Set when the export carries serverKeys (a key rotation). */
  serverKeys?: string;
  warnings: string[];
  /**
   * "verified" when the slice is contiguous, "verified_session" when the only
   * non-passing global links are GAP, "not_verified" otherwise. Absent on
   * roots and proofs.
   */
  verdict?: "verified" | "verified_session" | "not_verified";
  /** How many global prevHash links name a record this export does not contain. */
  globalLinksNotCheckable?: number;
  /** How many execution records record a status read that lags a revocation already received (§3.8). 0 when none. */
  revocationReadsLagging?: number;
}

const isFail = (v: unknown) => typeof v === "string" && v.startsWith("FAIL");

function lagClause(n: number): string {
  const noun = n === 1 ? "read" : "reads";
  const verb = n === 1 ? "lags" : "lag";
  return `${n} revocation ${noun} ${verb} a revocation received earlier`;
}

/** Plain VERIFIED, a session-chain or revocation-read qualification, or NOT VERIFIED. Both verified forms pass. */
export function verdictLine(report: {
  ok?: boolean;
  verdict?: string;
  globalLinksNotCheckable?: number;
  revocationReadsLagging?: number;
}): string {
  const lags = report.revocationReadsLagging ?? 0;
  const lag = Number.isInteger(lags) && lags > 0 ? lagClause(lags) : "";
  if (report.verdict === "verified_session") {
    const n = report.globalLinksNotCheckable ?? 0;
    const noun = n === 1 ? "link" : "links";
    const base = `VERIFIED (session chain; ${n} global ${noun} not checkable in this export`;
    return lag ? `${base}; ${lag})` : `${base})`;
  }
  if (report.ok) return lag ? `VERIFIED (${lag})` : "VERIFIED";
  return "NOT VERIFIED";
}

export function verifyNachweis(input: unknown, opts: { serverKey?: PinnedKeys } = {}): Report {
  const warnings: string[] = [];
  // A bare list is not an export: it has no proof slot. Only a JSON object can be ABSENT.
  const isExport = !!input && typeof input === "object" && !Array.isArray(input);
  const doc = (Array.isArray(input) ? {} : (input ?? {})) as Record<string, any>;
  const records = (Array.isArray(input) ? input : doc.records) as NachweisRecord[] | undefined;
  if (!Array.isArray(records) || records.length === 0) throw new Error("no records found");
  if (doc.format !== undefined && doc.format !== "nachweis/v1") warnings.push(`unknown format ${JSON.stringify(doc.format)}`);

  const pinned = pinnedSet(opts.serverKey);
  // A bare list of records has no `server`; a single pinned key stands in for it.
  const server: string | undefined =
    typeof doc.server === "string" ? bareDid(doc.server) : pinned?.size === 1 ? [...pinned][0] : undefined;
  if (!server) warnings.push("no server key: record signatures not checked");
  else if (!pinned) warnings.push(SELF_ASSERTED);
  const subjectId: string | undefined = doc.credential?.credentialSubject?.id;

  const results: RecordResult[] = [];
  let failures = 0;
  let prev: string | undefined;
  const lastByMandate = new Map<unknown, NachweisRecord>();
  const hashesInFile = new Set(records.map((rec) => rec.hash).filter((h): h is string => typeof h === "string"));

  const report: Report = { ok: false, records: results, warnings };
  if (pinned && server && !pinned.has(server)) {
    report.serverKey = `FAIL (${server} is not a pinned key)`;
    failures++;
  }
  if (doc.serverKeys !== undefined) {
    const listed = Array.isArray(doc.serverKeys) && doc.serverKeys.some((k: any) => k?.id === doc.server);
    report.serverKeys = listed ? "OK" : "FAIL (serverKeys does not list the export's server key)";
    if (!listed) failures++;
  }

  records.forEach((r, i) => {
    const res: RecordResult = { id: r.id, kind: r.kind, decision: r.decision };
    try { res.hash = recordHash(r) === r.hash ? "OK" : "FAIL"; } catch (e) { res.hash = `FAIL (${(e as Error).message})`; }

    // §3.3: mandate link first. A global gap is only allowed when it is intact.
    if (r.v === 2) {
      const last = lastByMandate.get(r.mandateId);
      if (last) {
        res.mandateLink = r.mandatePrevHash === last.hash && r.mandateSeq === ((last.mandateSeq as number) ?? 0) + 1 ? "OK" : "FAIL";
      } else if (r.mandateSeq === 1) {
        res.mandateLink = r.mandatePrevHash === GENESIS ? "OK (genesis)" : "FAIL";
      } else {
        res.mandateLink = "EXTERNAL (earlier records of this mandate are not in this file)";
      }
      lastByMandate.set(r.mandateId, r);
    }

    // §3.3: global chain. First record of a slice stays EXTERNAL. A later prevHash
    // that names no record in this file is GAP when the mandate link is intact.
    const mandateOk = typeof res.mandateLink === "string" && res.mandateLink.startsWith("OK");
    if (i === 0) res.link = r.prevHash === GENESIS ? "OK (genesis)" : "EXTERNAL (chain starts before this file)";
    else if (r.prevHash === prev) res.link = "OK";
    else if (typeof r.prevHash === "string" && hashesInFile.has(r.prevHash)) res.link = "FAIL";
    else if (mandateOk) res.link = "GAP (global prevHash is not in this export)";
    else res.link = "FAIL";
    prev = r.hash as string;

    if (server) {
      const key = serverKeyAt(doc.serverKeys, r.createdAt, server);
      const pub = keyBytes(key);
      const h = typeof r.hash === "string" && /^[0-9a-f]{64}$/.test(r.hash) ? Buffer.from(r.hash, "hex") : null;
      if (pinned && !pinned.has(key)) res.signature = `FAIL (signed by ${key}, which is not pinned)`;
      else res.signature = pub && h && ed25519Ok(pub, r.signature, h) ? "OK" : "FAIL";
    }

    const intent = r.intent as Record<string, any> | undefined;
    if (intent && typeof intent === "object" && "intentHash" in r) res.intentHash = intentHash(intent) === r.intentHash ? "OK" : "FAIL";
    if (intent && typeof intent === "object" && intent.agentSignature && intent.agentId) {
      const { agentSignature, ...unsigned } = intent;
      try {
        res.agentSignature = ed25519Ok(didKeyToEd25519(intent.agentId), agentSignature, Buffer.from(canonicalize(unsigned))) ? "OK" : "FAIL";
      } catch {
        res.agentSignature = "UNSUPPORTED (agentId is not an Ed25519 did:key)";
      }
      if (subjectId) res.agentIsCredentialSubject = intent.agentId === subjectId ? "OK" : "FAIL";
    }

    results.push(res);
  });

  // §3.8. Counted with the other record failures below, once per record.
  report.revocationReadsLagging = applyRevocationChecks(records, results);
  for (const res of results) {
    if (Object.entries(res).some(([k, v]) => !["id", "kind", "decision"].includes(k) && isFail(v))) failures++;
  }

  // §3.7: a present proof object is OK or FAIL, exactly as before. Missing or null
  // is ABSENT, and that fails the verdict: the binding is not there to check.
  if (doc.proof && typeof doc.proof === "object" && typeof doc.server === "string") {
    const { proof, ...body } = doc;
    const pub = keyBytes(bareDid(doc.server));
    const ok = !!pub && ed25519Ok(pub, proof.signature, Buffer.from(canonicalize(body)));
    const byServer = typeof proof.verificationMethod !== "string" || bareDid(proof.verificationMethod) === bareDid(doc.server);
    report.exportProof = ok && byServer ? "OK" : byServer ? "FAIL" : "FAIL (proof.verificationMethod is not the server key)";
    if (!ok || !byServer) failures++;
  } else if (isExport && (doc.proof === undefined || doc.proof === null)) {
    report.exportProof = "ABSENT";
    warnings.push(EXPORT_PROOF_ABSENT);
    failures++;
  }
  report.ok = failures === 0;
  const gaps = results.filter((rec) => typeof rec.link === "string" && rec.link.startsWith("GAP")).length;
  report.globalLinksNotCheckable = gaps;
  report.verdict = !report.ok ? "not_verified" : gaps ? "verified_session" : "verified";
  return report;
}

const SIGNED_TREE_HEADS = ["merkle-root/v1", "merkle-checkpoint/v1"];

/** §6: a signed daily root or hourly checkpoint: Ed25519 by `server` over JCS(document without "signature"). */
export function verifyRoot(doc: Record<string, any>, opts: { serverKey?: PinnedKeys } = {}) {
  const warnings: string[] = [];
  if (!doc || typeof doc !== "object") throw new Error("not a JSON object");
  if (doc.format !== undefined && !SIGNED_TREE_HEADS.includes(doc.format)) warnings.push(`unknown format ${JSON.stringify(doc.format)}`);
  const pinned = pinnedSet(opts.serverKey);
  const server = typeof doc.server === "string" ? bareDid(doc.server) : pinned?.size === 1 ? [...pinned][0] : undefined;
  if (!server) throw new Error("no server key");
  if (!pinned) warnings.push(SELF_ASSERTED);
  const pub = keyBytes(server);
  const { signature, ...body } = doc;
  let sig: string;
  if (pinned && !pinned.has(server)) sig = `FAIL (${server} is not a pinned key)`;
  else sig = pub && ed25519Ok(pub, signature, Buffer.from(canonicalize(body))) ? "OK" : "FAIL";
  return {
    format: doc.format, date: doc.date, id: doc.id, root: doc.root, treeSize: doc.treeSize,
    signature: sig, warnings, ok: sig === "OK",
  };
}

const HEX64 = /^[0-9a-f]{64}$/;

/**
 * §5: an inclusion proof (merkle-proof/v1 with `root`, or merkle-checkpoint-proof/v1
 * with `checkpoint`): the signed tree head verifies, and the record's leaf is in it.
 * Pass `recordHash` (the `hash` of the record in your Nachweis) to bind the proof to it.
 */
export function verifyProof(doc: Record<string, any>, opts: { serverKey?: PinnedKeys; recordHash?: string } = {}) {
  if (!doc || typeof doc !== "object") throw new Error("not a JSON object");
  const head = doc.format === "merkle-checkpoint-proof/v1" ? doc.checkpoint : doc.root;
  const headFormat = doc.format === "merkle-checkpoint-proof/v1" ? "merkle-checkpoint/v1" : "merkle-root/v1";
  if (!head || typeof head !== "object") throw new Error(`proof has no ${headFormat} document`);
  const signed = verifyRoot(head, opts);
  const warnings = [...signed.warnings];
  const fail = (m: string) => `FAIL (${m})`;
  let inclusion: string;
  if (head.format !== headFormat) inclusion = fail(`expected a ${headFormat} document`);
  else if (typeof doc.recordHash !== "string" || !HEX64.test(doc.recordHash)) inclusion = fail("recordHash is not 64 hex");
  else if (typeof head.root !== "string" || !HEX64.test(head.root)) inclusion = fail("root is not 64 hex");
  else if (!Array.isArray(doc.auditPath) || !doc.auditPath.every((h: unknown) => typeof h === "string" && HEX64.test(h)))
    inclusion = fail("auditPath must be a list of 64-hex hashes");
  else
    inclusion = verifyInclusion(
      recordLeaf(doc.recordHash), doc.leafIndex, head.treeSize,
      doc.auditPath.map((h: string) => Buffer.from(h, "hex")), Buffer.from(head.root, "hex"),
    ) ? "OK" : "FAIL";
  let record: string | undefined;
  if (opts.recordHash !== undefined) record = opts.recordHash === doc.recordHash ? "OK" : fail("proof is for a different record hash");
  else warnings.push("proof not bound to a record: pass the record's hash (--record-hash) to check it is the one in your Nachweis");
  const ok = signed.ok && inclusion === "OK" && (record === undefined || record === "OK");
  return {
    format: doc.format, recordId: doc.recordId, recordHash: doc.recordHash, leafIndex: doc.leafIndex,
    treeSize: head.treeSize, signature: signed.signature, inclusion, ...(record ? { record } : {}), warnings, ok,
  };
}

const VIEW_TITLE = { en: "Payment authorisation evidence", de: "Nachweis der Zahlungsfreigabe" } as const;
const VIEW_FOOTER = {
  en: "This page is a readable view; the signed record is the evidence.",
  de: "Diese Seite ist eine Leseansicht; der signierte Datensatz ist der Beleg.",
} as const;
const VIEW_ABSENT = "view is absent; the signed record is the evidence";

function nestedFail(prefix: string, result: string): string {
  if (result === "FAIL") return `FAIL (${prefix})`;
  if (result.startsWith("FAIL (") && result.endsWith(")")) return `FAIL (${prefix}: ${result.slice(6, -1)})`;
  return `FAIL (${prefix})`;
}

function asText(v: unknown): string {
  if (typeof v === "string") return v;
  if (typeof v === "boolean") return v ? "true" : "false";
  if (typeof v === "number" && Number.isFinite(v)) return String(v);
  return "";
}

function jsonOrNull(record: NachweisRecord, key: string): unknown {
  return Object.hasOwn(record, key) ? record[key] : null;
}

/** §9.2: one evidence record inside an authorisation-evidence document. */
function evidenceRecordResult(
  r: NachweisRecord,
  server: string | undefined,
  pinned: Set<string> | undefined,
  subjectId: string | undefined,
  decisionId?: unknown,
): RecordResult {
  const res: RecordResult = {
    id: jsonOrNull(r, "id"),
    kind: jsonOrNull(r, "kind"),
    decision: jsonOrNull(r, "decision"),
  };
  try { res.hash = recordHash(r) === r.hash ? "OK" : "FAIL"; } catch (e) { res.hash = `FAIL (${(e as Error).message})`; }
  if (!server) res.signature = "FAIL (no server key)";
  else if (pinned && !pinned.has(server)) res.signature = `FAIL (signed by ${server}, which is not pinned)`;
  else {
    const pub = keyBytes(server);
    const h = typeof r.hash === "string" && HEX64.test(r.hash) ? Buffer.from(r.hash, "hex") : null;
    res.signature = pub && h && ed25519Ok(pub, r.signature, h) ? "OK" : "FAIL";
  }
  const intent = r.intent as Record<string, any> | null | undefined;
  const intentObj = !!intent && typeof intent === "object" && !Array.isArray(intent);
  if (intentObj && Object.hasOwn(r, "intentHash")) res.intentHash = intentHash(intent) === r.intentHash ? "OK" : "FAIL";
  if (intentObj && intent.agentSignature && intent.agentId) {
    const { agentSignature, ...unsigned } = intent;
    try {
      res.agentSignature = ed25519Ok(didKeyToEd25519(String(intent.agentId)), agentSignature, Buffer.from(canonicalize(unsigned))) ? "OK" : "FAIL";
    } catch {
      res.agentSignature = "UNSUPPORTED (agentId is not an Ed25519 did:key)";
    }
    if (subjectId) res.agentIsCredentialSubject = intent.agentId === subjectId ? "OK" : "FAIL";
  }
  if (decisionId !== undefined) {
    const ref = jsonOrNull(r, "refId");
    res.refId = ref === decisionId ? "OK" : "FAIL (approval does not refer to this decision)";
  }
  return res;
}

/** §9.2: the chain object against the record. The predecessor itself is not in the file. */
function chainResult(record: NachweisRecord, chain: unknown): string {
  if (!chain || typeof chain !== "object" || Array.isArray(chain)) return "FAIL (chain is not an object)";
  const c = chain as Record<string, unknown>;
  const field = (key: string) => Object.hasOwn(c, key) ? c[key] : null;
  const prev = jsonOrNull(record, "prevHash");
  const hash = jsonOrNull(record, "hash");
  const seq = jsonOrNull(record, "mandateSeq");
  const mprev = jsonOrNull(record, "mandatePrevHash");
  if (field("prevHash") !== prev) return "FAIL (chain.prevHash does not match the record)";
  if (field("hash") !== hash) return "FAIL (chain.hash does not match the record)";
  const v2 = record.v === 2;
  if (!v2) {
    if (field("mandateSeq") !== null) return "FAIL (chain.mandateSeq is set on a hash version 1 record)";
    if (field("mandatePrevHash") !== null) return "FAIL (chain.mandatePrevHash is set on a hash version 1 record)";
  } else {
    if (field("mandateSeq") !== seq) return "FAIL (chain.mandateSeq does not match the record)";
    if (field("mandatePrevHash") !== mprev) return "FAIL (chain.mandatePrevHash does not match the record)";
    if (seq === 1 && mprev !== GENESIS) return "FAIL (first record of a mandate must link to genesis)";
  }
  const storedPrev = field("prevHash");
  const storedMprev = field("mandatePrevHash");
  if (typeof storedPrev !== "string" || !HEX64.test(storedPrev)) return "FAIL (chain.prevHash is not 64 hex)";
  if (v2 && (typeof storedMprev !== "string" || !HEX64.test(storedMprev))) {
    return "FAIL (chain.mandatePrevHash is not 64 hex)";
  }
  return "OK";
}

function mandateResult(credential: unknown, record: NachweisRecord): string {
  if (!credential || typeof credential !== "object" || Array.isArray(credential)) return "FAIL (mandate credential is absent)";
  const id = (credential as Record<string, unknown>).id;
  const mandateId = record.mandateId;
  if (typeof id !== "string" || typeof mandateId !== "string") return "FAIL (mandate is not the one on the record)";
  return id.replace(/^urn:ulid:/, "") === mandateId ? "OK" : "FAIL (mandate is not the one on the record)";
}

function expectReason(intent: any): string {
  const desc = intent?.reference?.description;
  return typeof desc === "string" && desc.trim() ? desc : "";
}

function payeeText(p: any): string {
  if (!p || typeof p !== "object" || Array.isArray(p)) return "";
  const kind = p.type === "iban" ? "IBAN" : "domain";
  const value = typeof p.value === "string" ? p.value : "";
  const suffix = typeof p.name === "string" && p.name ? ` (${p.name})` : "";
  return `${kind} ${value}${suffix}`;
}

function chainPosition(record: any, lang: "en" | "de"): string {
  const seq = jsonOrNull(record, "mandateSeq");
  const mph = jsonOrNull(record, "mandatePrevHash");
  const prev = asText(jsonOrNull(record, "prevHash"));
  if (seq && mph) {
    return lang === "de"
      ? `Datensatz ${asText(seq)} dieser Vollmacht. Vorheriger Datensatz ${asText(mph)}. Ketten-Vorgänger ${prev}.`
      : `Record ${asText(seq)} of this mandate. Previous record ${asText(mph)}. Chain previous ${prev}.`;
  }
  return lang === "de"
    ? `Vorgänger ${prev}. Dieser Datensatz hat keine laufende Nummer innerhalb der Vollmacht.`
    : `Previous hash ${prev}. This record has no per-mandate sequence.`;
}

function dailySentence(daily: unknown, lang: "en" | "de"): string {
  const no = lang === "de"
    ? "Kein signiertes Tages-Root deckt diesen Datensatz ab."
    : "No signed daily root covers this record.";
  if (!daily || typeof daily !== "object" || Array.isArray(daily)) return no;
  const root = (daily as { root?: unknown }).root;
  if (!root || typeof root !== "object" || Array.isArray(root)) return no;
  const head = root as Record<string, unknown>;
  const text = lang === "de"
    ? `Signiertes Tages-Root ${asText(head.root)} für ${asText(head.date)}, Blatt ${asText((daily as { leafIndex?: unknown }).leafIndex)} von ${asText(head.treeSize)}.`
    : `Signed daily root ${asText(head.root)} for ${asText(head.date)}, leaf ${asText((daily as { leafIndex?: unknown }).leafIndex)} of ${asText(head.treeSize)}.`;
  return text;
}

function readPath(obj: unknown, parts: string[]): { found: boolean; value: unknown } {
  let cur: unknown = obj;
  for (const p of parts) {
    if (!cur || typeof cur !== "object" || Array.isArray(cur) || !Object.hasOwn(cur, p)) return { found: false, value: undefined };
    cur = (cur as Record<string, unknown>)[p];
  }
  return { found: true, value: cur };
}

/** §9.3: compare the view fields we recompute. The first difference wins. */
function viewResult(doc: any, record: any): string {
  if (!Object.hasOwn(doc, "view") || doc.view === null) return "ABSENT";
  if (typeof doc.view !== "object" || Array.isArray(doc.view)) return "DISAGREES (view)";
  const credential = doc.credential;
  const issuer = credential && typeof credential === "object" && typeof credential.issuer === "string" ? credential.issuer : "";
  const serverKey = typeof doc.serverKey === "string" ? doc.serverKey : "";
  const verify = `How to verify yourself: prokura-verify <file> --server-key ${serverKey}`;
  const intent = record.intent && typeof record.intent === "object" && !Array.isArray(record.intent) ? record.intent : null;
  for (const lang of ["en", "de"] as const) {
    const block = doc.view[lang];
    if (!block || typeof block !== "object" || Array.isArray(block)) return `DISAGREES (${lang})`;
    const expect: Array<[string, unknown, string[]]> = [
      [`${lang}.title`, VIEW_TITLE[lang], ["title"]],
      [`${lang}.footer`, VIEW_FOOTER[lang], ["footer"]],
      [`${lang}.mandate.issuer`, issuer, ["mandate", "issuer"]],
    ];
    if (!intent) expect.push([`${lang}.intent`, null, ["intent"]]);
    else {
      const reason = expectReason(intent);
      const agentId = typeof intent.agentId === "string" ? intent.agentId : "";
      const agentName = typeof record.agentName === "string" && record.agentName ? record.agentName : "";
      const reference = intent.reference && typeof intent.reference === "object" ? intent.reference : null;
      const po = reference && typeof reference.po === "string" ? reference.po : "";
      const amount = typeof intent.amount === "string" && typeof intent.currency === "string" ? `${intent.amount} ${intent.currency}` : "";
      const purpose = typeof intent.purpose === "string" ? intent.purpose : "";
      const label = reason ? (lang === "de" ? "Begründung des Agenten:" : "From your agent:") : "";
      expect.push(
        [`${lang}.intent.agent`, agentName ? `${agentName} (${agentId})` : agentId, ["intent", "agent"]],
        [`${lang}.intent.payee`, payeeText(intent.payee), ["intent", "payee"]],
        [`${lang}.intent.amount`, amount, ["intent", "amount"]],
        [`${lang}.intent.purpose`, purpose, ["intent", "purpose"]],
        [`${lang}.intent.reasonLabel`, label, ["intent", "reasonLabel"]],
        [`${lang}.intent.reason`, reason, ["intent", "reason"]],
        [`${lang}.intent.po`, po, ["intent", "po"]],
      );
    }
    expect.push(
      [`${lang}.recordHash`, typeof record.hash === "string" ? record.hash : "", ["recordHash"]],
      [`${lang}.chainPosition`, chainPosition(record, lang), ["chainPosition"]],
      [`${lang}.dailyRoot`, dailySentence(Object.hasOwn(doc, "dailyRoot") ? doc.dailyRoot : null, lang), ["dailyRoot"]],
      [`${lang}.verify`, verify, ["verify"]],
    );
    for (const [path, expected, parts] of expect) {
      const got = readPath(block, parts);
      if (!got.found || got.value !== expected) return `DISAGREES (${path})`;
    }
  }
  return "OK";
}

function viewWarning(result: string): string | undefined {
  if (result === "OK") return undefined;
  if (result === "ABSENT") return VIEW_ABSENT;
  const m = /^DISAGREES \((.*)\)$/.exec(result);
  return `view ${m ? m[1] : result} does not match the signed record; the signed record is the evidence`;
}

function checkDaily(daily: unknown, record: NachweisRecord, opts: { serverKey?: PinnedKeys }): { result: string; warnings: string[] } {
  if (!daily || typeof daily !== "object" || Array.isArray(daily)) return { result: "FAIL (daily root is not an object)", warnings: [] };
  const d = daily as Record<string, any>;
  if (d.format !== "merkle-proof/v1") return { result: "FAIL (daily root proof is not a signed daily root)", warnings: [] };
  if ((d.recordId ?? null) !== (record.id ?? null)) return { result: "FAIL (daily root proof is for a different record)", warnings: [] };
  if ((d.recordHash ?? null) !== (record.hash ?? null)) return { result: "FAIL (daily root proof is for a different record hash)", warnings: [] };
  let proof: ReturnType<typeof verifyProof>;
  try {
    proof = verifyProof(d, { serverKey: opts.serverKey, recordHash: typeof record.hash === "string" ? record.hash : undefined });
  } catch (e) {
    return { result: `FAIL (${(e as Error).message})`, warnings: [] };
  }
  const warnings = proof.warnings.filter((w) => w !== SELF_ASSERTED);
  if (proof.signature !== "OK") return { result: nestedFail("daily root signature", proof.signature), warnings };
  if (proof.inclusion !== "OK") return { result: nestedFail("inclusion", proof.inclusion), warnings };
  return { result: "OK", warnings };
}

function evidenceFailed(report: { record: RecordResult; chain: string; approval: unknown; dailyRoot: string; mandate: string; serverKey?: string }): boolean {
  const bad = (v: unknown) => isFail(v);
  if (Object.entries(report.record).some(([k, v]) => !["id", "kind", "decision"].includes(k) && bad(v))) return true;
  if (bad(report.chain) || bad(report.dailyRoot) || bad(report.mandate) || bad(report.serverKey)) return true;
  if (typeof report.approval === "string") return bad(report.approval);
  if (report.approval && typeof report.approval === "object") {
    return Object.entries(report.approval as Record<string, unknown>).some(([k, v]) => !["id", "kind", "decision"].includes(k) && bad(v));
  }
  return false;
}

/**
 * §9: an authorisation-evidence/v1 document. The `verification` hint is ignored.
 * `dailyRoot: null` is NOT_COMPARED and does not fail the document. A view that
 * disagrees with the signed record is reported and does not fail it either.
 */
export function verifyAuthorisationEvidence(doc: any, opts: { serverKey?: PinnedKeys } = {}) {
  if (!doc || typeof doc !== "object" || Array.isArray(doc)) throw new Error("not a JSON object");
  const record = doc.record as NachweisRecord;
  if (!record || typeof record !== "object" || Array.isArray(record)) throw new Error("authorisation evidence has no record");
  const warnings: string[] = [];
  const pinned = pinnedSet(opts.serverKey);
  const server = typeof doc.serverKey === "string" ? bareDid(doc.serverKey) : undefined;
  if (server && !pinned) warnings.push(SELF_ASSERTED);
  const cred = doc.credential;
  const subjectId = cred && typeof cred === "object" && typeof cred.credentialSubject?.id === "string"
    ? cred.credentialSubject.id as string
    : undefined;
  const approval = doc.approval === undefined || doc.approval === null
    ? null
    : (typeof doc.approval !== "object" || Array.isArray(doc.approval)
      ? "FAIL (approval is not a record)"
      : evidenceRecordResult(doc.approval, server, pinned, subjectId, record.id ?? null));
  const daily = doc.dailyRoot === undefined || doc.dailyRoot === null
    ? { result: "NOT_COMPARED", warnings: [] as string[] }
    : checkDaily(doc.dailyRoot, record, opts);
  for (const w of daily.warnings) if (!warnings.includes(w)) warnings.push(w);
  const view = viewResult(doc, record);
  const vw = viewWarning(view);
  if (vw) warnings.push(vw);
  const report = {
    kind: "authorisation-evidence" as const,
    format: "authorisation-evidence/v1",
    ok: false,
    verdict: "not_verified" as "verified" | "not_verified",
    id: record.id ?? null,
    record: evidenceRecordResult(record, server, pinned, subjectId),
    chain: chainResult(record, doc.chain),
    approval,
    dailyRoot: daily.result,
    view,
    mandate: mandateResult(cred, record),
    credentialProof: "NOT_CHECKED" as const,
    warnings,
    ...(pinned && server && !pinned.has(server) ? { serverKey: `FAIL (${server} is not a pinned key)` } : {}),
  };
  report.ok = !evidenceFailed(report);
  report.verdict = report.ok ? "verified" : "not_verified";
  return report;
}

export { verifyAcpApprovedStateBinding, verifyX402SignedDeliveryReceipt };

/** Dispatch on `format`: authorisation evidence, a Nachweis export, a signed root or checkpoint, an inclusion proof, or an interop fixture. */
export function verifyAny(doc: any, opts: { serverKey?: PinnedKeys; recordHash?: string } = {}) {
  const f = doc?.format;
  if (f === "authorisation-evidence/v1") return verifyAuthorisationEvidence(doc, opts);
  if (f === "merkle-root/v1" || f === "merkle-checkpoint/v1") return { kind: "tree-head" as const, ...verifyRoot(doc, opts) };
  if (f === "merkle-proof/v1" || f === "merkle-checkpoint-proof/v1") return { kind: "proof" as const, ...verifyProof(doc, opts) };
  if (f === "acp-approved-state-binding/v1") return verifyAcpApprovedStateBinding(doc, opts);
  if (f === "x402-signed-delivery-receipt/v1") return verifyX402SignedDeliveryReceipt(doc, opts);
  return { kind: "nachweis" as const, ...verifyNachweis(doc, opts) };
}

// ---------------------------------------------------------------------------
// §8: resolving a receipt_id (VAR/1 `profile: "nachweis/v1"`)
// ---------------------------------------------------------------------------

export const RECEIPT_PROFILE = "nachweis/v1";
const RECEIPT_BOUNDARY =
  "recomputes every record reached from the id and derives the intent hash; " +
  "no signature, credential, revocation or gate check (run verify_nachweis with a pinned key for signatures)";
const DRIFT_FIELDS = ["amount", "currency", "rail"] as const;
// §8.2: the kinds that are a decision. The gate writes its decisions as `check` and `pay`
// records; approval, rejection, execution, rail_status, revocation, delegation and expiry
// are events (§2), so an execution whose refId names one of those does not reach a decision.
const DECISION_KINDS: readonly unknown[] = ["check", "pay"];
const MISSING = Symbol("missing");

type Obj = Record<string, unknown>;
type Hash = "MATCH" | "MISMATCH";
export type ReceiptResolution = {
  profile: string;
  receiptId: unknown;
  ok: boolean;
  codes: string[];
  record: { id: unknown; kind: unknown; hash: Hash } | null;
  decision: { id: unknown; kind: unknown; decision: unknown; reasons: unknown[]; hash: Hash | "EXTERNAL" } | null;
  reached: { id: unknown; kind: unknown; hash: Hash | "EXTERNAL" }[];
  intent: "MATCH" | "MISMATCH" | "NOT_CHECKED";
  drift: string[] | "NOT_CHECKED";
  boundary: string;
};

const isObj = (v: unknown): v is Obj => !!v && typeof v === "object" && !Array.isArray(v);
/** A key's value, or null when absent, so the report matches the Python one field for field. */
const val = (r: Obj, k: string) => (r[k] === undefined ? null : r[k]);
const field = (r: unknown, k: string): unknown => (isObj(r) && Object.hasOwn(r, k) ? r[k] : MISSING);
/** §8.4: two JSON values are the same when both are absent or their RFC 8785 forms are equal. */
const same = (a: unknown, b: unknown) =>
  a === MISSING || b === MISSING ? a === MISSING && b === MISSING : canonicalize(a) === canonicalize(b);
const payeeValue = (r: unknown) => field(field(r, "payee"), "value");
const derivedIntentMatches = (r: Obj, intent: unknown) =>
  typeof r.intentHash === "string" && isObj(intent) && intentHash(intent) === r.intentHash;

/**
 * §8: resolve a VAR/1 `receipt_id` against a Nachweis export the holder supplies.
 *
 * The id names an execution record. Its hash is recomputed, `refId` is followed to the
 * decision and on through every further `refId` inside the export, and each record reached
 * is recomputed too (`REF_HASH_MISMATCH`). The intent hash is derived from `decision.intent`
 * with §3.4, never taken from a stored string. Drift (§8.4) compares the execution with the
 * approved intent; pass `{ drift: false }` to skip that optional layer.
 *
 * This does not check server signatures: a record rewritten together with its own `hash`
 * recomputes. `verifyNachweis` with a pinned server key catches that.
 */
export function resolveReceipt(exportDoc: unknown, receiptId: unknown, opts: { drift?: boolean } = {}): ReceiptResolution {
  const drift = opts.drift ?? true;
  const driftList: string[] = [];
  const codes: string[] = [];
  const reached: ReceiptResolution["reached"] = [];
  const out: ReceiptResolution = {
    profile: RECEIPT_PROFILE, receiptId: receiptId === undefined ? null : receiptId, ok: false, codes,
    record: null, decision: null, reached, intent: "NOT_CHECKED", drift: drift ? driftList : "NOT_CHECKED",
    boundary: RECEIPT_BOUNDARY,
  };
  const records = Array.isArray(exportDoc) ? exportDoc : isObj(exportDoc) ? exportDoc.records : undefined;
  if (!Array.isArray(records) || records.length === 0) {
    codes.push("NO_RECORDS");
    return out;
  }
  if (typeof receiptId !== "string" || !HEX64.test(receiptId)) {
    codes.push("INVALID_RECEIPT_ID");
    return out;
  }
  const objs = records.filter(isObj);
  const named = objs.filter((r) => r.hash === receiptId);
  if (named.length === 0) {
    codes.push("RECORD_NOT_FOUND");
    return out;
  }
  if (named.length > 1) {
    codes.push("AMBIGUOUS_RECORD");
    return out;
  }
  const ex = named[0];

  // §8.1: the record the id names.
  const exOk = recordHash(ex as NachweisRecord) === receiptId;
  out.record = { id: val(ex, "id"), kind: val(ex, "kind"), hash: exOk ? "MATCH" : "MISMATCH" };
  if (!exOk) codes.push("HASH_MISMATCH");
  if (ex.kind !== "execution") codes.push("UNEXPECTED_KIND");

  // §8.2: every record reached from the id, each one recomputed.
  const ref = ex.refId;
  const hits = typeof ref === "string" ? objs.filter((r) => r.id === ref) : [];
  if (hits.length === 0) {
    codes.push("REF_MISSING");
    return out;
  }
  if (hits.length > 1) {
    codes.push("AMBIGUOUS_REF");
    return out;
  }
  const dec = hits[0];
  // §8.2: the record the execution's refId names must be a decision.
  const refKindOk = DECISION_KINDS.includes(dec.kind);
  let refMismatch = false;
  const seen = new Set<string>(typeof ex.id === "string" ? [ex.id] : []);
  let cur: Obj | undefined = dec;
  while (cur !== undefined) {
    const curOk = recordHash(cur as NachweisRecord) === cur.hash;
    refMismatch = refMismatch || !curOk;
    reached.push({ id: val(cur, "id"), kind: val(cur, "kind"), hash: curOk ? "MATCH" : "MISMATCH" });
    if (typeof cur.id === "string") seen.add(cur.id);
    const next: unknown = cur.refId;
    if (typeof next !== "string") break;
    if (seen.has(next)) {
      codes.push("REF_CYCLE");
      break;
    }
    const found: Obj[] = objs.filter((r) => r.id === next);
    if (found.length > 1) {
      codes.push("AMBIGUOUS_REF");
      break;
    }
    if (found.length === 0) {
      reached.push({ id: next, kind: null, hash: "EXTERNAL" });
      break;
    }
    cur = found[0];
  }
  if (!refKindOk) codes.push("UNEXPECTED_REF_KIND");
  if (refMismatch) codes.push("REF_HASH_MISMATCH");
  out.decision = {
    id: val(dec, "id"), kind: val(dec, "kind"), decision: val(dec, "decision"),
    reasons: Array.isArray(dec.reasons) ? dec.reasons : [], hash: reached[0].hash,
  };

  // §8.3: derive the intent hash from decision.intent; never compare two stored strings.
  const approved = dec.intent;
  if (!isObj(approved)) {
    codes.push("INTENT_MISSING");
    out.intent = "MISMATCH";
  } else {
    let intentOk = derivedIntentMatches(ex, approved) && derivedIntentMatches(dec, approved);
    // §8.3: "intent": null is the absence form (§2), not an intent object to derive from.
    // (val() reads an absent key as null, so an absent intent is treated the same way.)
    if (val(ex, "intent") !== null) intentOk = intentOk && derivedIntentMatches(ex, ex.intent);
    out.intent = intentOk ? "MATCH" : "MISMATCH";
    if (!intentOk) codes.push("INTENT_HASH_MISMATCH");
  }

  // §8.4: optional drift layer, only against an intent whose hash was derived and matched.
  if (drift && out.intent === "MATCH") {
    for (const f of DRIFT_FIELDS) {
      if (!same(field(ex, f), field(approved, f))) {
        codes.push(f.toUpperCase() + "_DRIFT");
        driftList.push(f);
      }
    }
    if (!same(payeeValue(ex), payeeValue(approved))) {
      codes.push("PAYEE_DRIFT");
      driftList.push("payee");
    }
  }

  out.ok = codes.length === 0;
  return out;
}
