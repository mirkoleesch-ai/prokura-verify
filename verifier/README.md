# Nachweis verifiers

Two independent implementations of [`../docs/nachweis-format.md`](../docs/nachweis-format.md), in Python and TypeScript. Both pass the same fixtures.

| | Install | Run | Test |
|---|---|---|---|
| Python 3.9+ | `pip install "git+https://github.com/prokura-network/prokura-verify#subdirectory=verifier/python"`, or `cd python && pip install -e .` from a clone | `prokura-verify FILE [--server-key did:key:…[,did:key:…]] [--record-hash HEX] [--json]` | `pip install -e '.[test]' && pytest` |
| TypeScript, Node 20+ | `cd typescript && npm install` | `npm run verify -- FILE [same options]` | `npm test` |

`FILE` is any of the documents we sign, recognised by its `format`:

| `format` | What is checked |
|---|---|
| `nachweis/v1` | every record's hash, chain links, server signature, intent hash and agent signature, and the export proof (§3, §4). When §2.4 fields are present, their shape and the revocation-read ordering (§3.8) |
| `authorisation-evidence/v1` | one decision: record hash, chain block, server and agent signatures, the approval when present, and daily-root inclusion when `dailyRoot` is present (§9). `dailyRoot: null` is `NOT_COMPARED` and does not fail the file. The `verification` hint is ignored. A view that disagrees with the signed fields we recompute is `DISAGREES` and does not fail the signed checks |
| `merkle-root/v1`, `merkle-checkpoint/v1` | the signature on a daily root or hourly checkpoint (§6) |
| `merkle-proof/v1`, `merkle-checkpoint-proof/v1` | the signed root or checkpoint inside, and that the record is in its tree (§5). Add `--record-hash` with the record's `hash` from your Nachweis to bind the proof to that record. |
| `acp-approved-state-binding/v1` | interop fixture: canonical approved-state digest, buyer and seller Ed25519 signatures, match or signed refusal |

ACP PR #343 official vectors are executed separately: `npm run acp343-conformance` in `typescript/`, or `python3 -m prokura_verify.acp343_conformance` in `python/`. See [`../fixtures/interop/acp-343-approved-state-binding/CONFORMANCE.md`](../fixtures/interop/acp-343-approved-state-binding/CONFORMANCE.md).
| `x402-signed-delivery-receipt/v1` | interop fixture: seller-signed delivery or refusal receipts on an append-only hash chain, optional buyer countersignature |

Neither package is published on PyPI or npm yet.

`--server-key` pins our key; after a key rotation, pass the whole ring comma-separated. Get the keys from `GET https://api.prokura.network/v1/public/keys`. Exit codes: `0` verified, including a session export whose only unchecked global links are gaps (`VERIFIED (session chain; …)`) and an intact export whose execution records lag a revocation already received (`VERIFIED (N revocation read lags …)`), `1` not verified, `2` usage or read error. A gap means the record's `prevHash` names a record this file does not contain and the mandate link in the file is intact. It proves the records and the mandate chain in the file, not that the global chain has no other records. The JSON fields are `verdict` and `globalLinksNotCheckable`. `revocationRead=LAG` (§3.8) means a revocation's `receivedAt` is before an execution's `statusAtSubmission.readAt`, or the two instants are equal and `revocationSeq` is above the sequence that read recorded. `ok` stays true. The JSON field is `revocationReadsLagging`. `revocationRead=NOT_COMPARED` means a revocation of the same mandate omits `receivedAt` or `revocationSeq`, so the read was not ordered against it. That is not `OK`, and it is not the receipt resolver's `NOT_CHECKED` (§8.4). `NOT_COMPARED` does not fail `ok` and is not counted in `revocationReadsLagging`. That is a check of values recorded in the file, not a decision about the payment. The verifiers do not compare an execution's `createdAt` with `readAt`. Records that omit the §2.4 fields are unchanged. A malformed field is exit `1`.

As a library:

```python
from prokura_verify import verify_nachweis, verify_proof
report = verify_nachweis(doc, server_key="did:key:z6Mk…")   # report["ok"], report["records"], report["exportProof"]
proof = verify_proof(proof_doc, server_key="did:key:z6Mk…", record_hash=record["hash"])
```

```ts
import { verifyNachweis, verifyProof } from "@prokura/verify";
const report = verifyNachweis(doc, { serverKey: "did:key:z6Mk…" });
const proof = verifyProof(proofDoc, { serverKey: ["did:key:z6Mk…"], recordHash: record.hash });
```

An export with no top-level `proof` (missing or null) has `exportProof` `"ABSENT"`, a warning, and `ok` false even when every record passed. A proof that is present is still `"OK"` or `"FAIL"`. A bare list of records has no `exportProof`. The check is that signature only.

To resolve a VAR/1 `receipt_id` (`profile: "nachweis/v1"`) against an export, see §8 of the format document:

```python
from prokura_verify import resolve_receipt
r = resolve_receipt(doc, receipt_id)   # r["ok"], r["codes"], r["decision"]
```

```ts
import { resolveReceipt } from "@prokura/verify";
const r = resolveReceipt(doc, receiptId);
```

Resolution recomputes hashes; it does not check signatures. Run `verify_nachweis` / `verifyNachweis` with a pinned key on the same export too.

Section numbers in the source (§n) refer to the format document.
