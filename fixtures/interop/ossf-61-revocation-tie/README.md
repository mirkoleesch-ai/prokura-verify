# OpenSSF AI/ML Security WG #61: revocation timestamp tie

Paired vector for the January WG comparison table on [OpenSSF AI/ML Security WG issue #61](https://github.com/ossf/ai-ml-security/issues/61): `TC-ITU-001`, AMEP I6, and this Prokura pair. The case is a revocation and a status read recorded at the same instant, with no extra ordering beyond what the file itself carries.

All keys are throwaway test keys (`TEST KEY` in each bundle `note`). They are not Prokura production keys. Both files use the same throwaway server and agent keys so the pair is comparable.

`nachweis/v1` §2.4 timestamps include seconds. The minute-precision tie is represented as the same recorded instant `2026-12-20T10:15:30.000Z` on the revocation `receivedAt` and the execution `statusAtSubmission.readAt`. A minute-only string without seconds is not a well-formed §2.4 time.

## Files

| File | Role |
|---|---|
| [`bundle-revocation-tie-a.json`](bundle-revocation-tie-a.json) | Pair A. Same instant, **with** `revocationSeq` 1 on the revocation and `revocationSeq` 0 on the read. The counter decides: `revocationRead=LAG`. |
| [`verify-revocation-tie-a.json`](verify-revocation-tie-a.json) | TypeScript CLI report for pair A. Hashes and signatures `OK`. `ok` true. `LAG` does not fail the export. |
| [`bundle-revocation-tie-b.json`](bundle-revocation-tie-b.json) | Pair B. Same instant, revocation keeps `receivedAt` and **omits `revocationSeq`**. |
| [`verify-revocation-tie-b.json`](verify-revocation-tie-b.json) | TypeScript CLI report for pair B. Hashes and signatures `OK`. `ok` true. `revocationRead=NOT_COMPARED (revocation M1-REVOKE omits revocationSeq)`. |

Verify:

```bash
prokura-verify bundle-revocation-tie-a.json --server-key "$(python3 -c 'import json; print(json.load(open("bundle-revocation-tie-a.json"))["server"])')" --json
prokura-verify bundle-revocation-tie-b.json --server-key "$(python3 -c 'import json; print(json.load(open("bundle-revocation-tie-b.json"))["server"])')" --json
```

## Boundary

`prokura-verify` checks cryptographic integrity and signatures independently of wall-clock ordering. Both pairs verify as intact signed exports.

Same-minute / same-instant ordering is a separate §3.8 check of recorded fields:

- With `revocationSeq`, equal instants are ordered by the counter (`LAG` when the revocation sequence is above the sequence the read recorded).
- Without `revocationSeq`, the missing field is named in the result: `NOT_COMPARED (… omits revocationSeq)`. `NOT_COMPARED` is not `OK` and not a failed integrity check.

`nachweis/v1` has no `NOT_EVALUABLE` token. For the WG table, pair B's `NOT_COMPARED` is the Prokura result that leaves ordering unevaluable from the file: integrity passed, the ordering input is missing, and the verifier does not guess violated or preserved. The verifiers do not re-run the gate, check a status list, or decide whether authority was in force at submission ([format §3.8, §7](../../docs/nachweis-format.md)).
