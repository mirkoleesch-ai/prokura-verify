# ACP PR #343: approved-state binding

Worked material for [ACP pull request #343](https://github.com/agentic-commerce-protocol/agentic-commerce-protocol/pull/343) (SEP #325): `/complete` is bound to the session state the buyer approved.

Two layers live here.

1. **Official conformance vectors.** [`conformance.approved_completion.json`](conformance.approved_completion.json) is the file from PR #343 at commit `13b9b7ac2bdbf46228d3091b56be6c03b5348fb2`. [`CONFORMANCE.md`](CONFORMANCE.md) records the vector-by-vector run. §4.4.1 `approved_purchase` carries `amount`, `currency` and `line_items_hash`: SHA-256 over the RFC 8785 serialization of `[[id, quantity, total], ...]`. The seller recomputes that digest from the session it is about to charge and refuses with `409 purchase_changed`. A §6.9 retry is compared with the digest stored with the first outcome. Each `409` is retained with the approved and recomputed values.
2. **Earlier Prokura signed-state fixtures.** The `canonical-approved-state.json` and `vector-*.json` files hash `{ total, currency, line_items, merchant, allowance }` and add a buyer signature plus a seller-signed refusal. That digest is not the §4.4.1 digest. Those files still show offline verification of a signed match and a signed refusal.

All keys are throwaway test keys (`TEST KEY` in the file `note`). They are not Prokura production keys. Verification uses public keys only.

## Official vectors

| File | Role |
|---|---|
| [`conformance.approved_completion.json`](conformance.approved_completion.json) | The 31 cases from ACP PR #343. |
| [`CONFORMANCE.md`](CONFORMANCE.md) | Vector-by-vector expected vs actual results against commit `13b9b7ac2bdbf46228d3091b56be6c03b5348fb2`. |

```bash
cd verifier/typescript && npx tsx src/acp343-conformance.ts
cd verifier/python && python3 -m prokura_verify.acp343_conformance
```

## Signed-state fixtures

| File | Role |
|---|---|
| [`canonical-approved-state.json`](canonical-approved-state.json) | Canonical serialization and `approved_state_hash` of the earlier Prokura approved-state object. Amounts are integer minor units. |
| [`verify-canonical-approved-state.json`](verify-canonical-approved-state.json) | TypeScript `prokura-verify --json` report. `ok` is true. |
| [`vector-match.json`](vector-match.json) | Live session equals the approved state. Buyer signature, seller complete receipt, `charged: true`, `recalculated: false`. |
| [`verify-match.json`](verify-match.json) | Matching report: `binding` is `MATCH`, signatures `OK`. |
| [`vector-tampered-session.json`](vector-tampered-session.json) | A `li_service_fee` line appeared after approval. `/complete` refuses and the signed refusal names both hashes. |
| [`verify-tampered-session.json`](verify-tampered-session.json) | Matching report: `binding` is `MISMATCH`, refusal signature `OK`, `charged` false, `ok` true. |
| [`vector-tampered-claimed-match.json`](vector-tampered-claimed-match.json) | Same drifted session, but `/complete` still claims a charge. Original complete signature left in place. |
| [`verify-tampered-claimed-match.json`](verify-tampered-claimed-match.json) | Failing report: `binding` is `MISMATCH`, `outcome` is `FAIL`, `ok` is false. |

Verify offline, pinning the throwaway seller key named in the signed vectors:

```bash
SELLER="$(python3 -c 'import json; print(json.load(open("vector-match.json"))["server"])')"
prokura-verify canonical-approved-state.json --server-key "$SELLER" --json
prokura-verify vector-match.json --server-key "$SELLER" --json
prokura-verify vector-tampered-session.json --server-key "$SELLER" --json
prokura-verify vector-tampered-claimed-match.json --server-key "$SELLER" --json
```

From a clone, TypeScript: `cd verifier/typescript && npm run verify -- FILE --server-key "$SELLER" --json`.

## What this shows

The conformance runner executes every official case: JCS `line_items_hash`, `409 purchase_changed` without a charge, `expected_revision` before the digest, §6.9 retries against the stored digest, and §6.9 refusal retention (`8a`). On a `409` it retains the approved and recomputed values and also emits a seller-signed refusal that names both digests.

The signed-state fixtures show a buyer signature over the earlier Prokura object. The verifier recomputes both hashes from the recorded objects; it does not trust a stored digest alone. A matching live session can complete. A drifted session that still claims a charge fails. A drifted session whose refusal is signed, uncharged and un-recalculated verifies as intact refusal evidence.

`prokura-verify` checks canonical bytes, hashes and signatures. The conformance runner models the seller checks in §4.4.1 and §6.9. Neither moves money.
