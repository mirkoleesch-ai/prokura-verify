# ACP PR #343: approved-state binding

Worked vectors for [ACP pull request #343](https://github.com/agentic-commerce-protocol/agentic-commerce-protocol/pull/343) (SEP #325): `/complete` is bound to the session state the buyer approved. The digest is SHA-256 over the RFC 8785 canonical JSON of `{ total, currency, line_items, merchant, allowance }`. The buyer signs that state with Ed25519. If the live session hash differs, `/complete` refuses, does not recalculate or charge, and emits a seller-signed refusal that carries both `approved_state_hash` and `live_session_hash`.

All keys are throwaway test keys (`TEST KEY` in the file `note`). They are not Prokura production keys. Verification uses public keys only.

## Files

| File | Role |
|---|---|
| [`canonical-approved-state.json`](canonical-approved-state.json) | Canonical serialization and `approved_state_hash` of the approved checkout state. Amounts are integer minor units. |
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

The buyer signature covers the canonical approved state. The verifier recomputes both hashes from the recorded objects; it does not trust a stored digest alone. A matching live session can complete. A drifted session that still claims a charge fails. A drifted session whose refusal is signed, uncharged and un-recalculated verifies as intact refusal evidence.

`prokura-verify` checks canonical bytes, hashes and signatures. It does not run a checkout or move money.
