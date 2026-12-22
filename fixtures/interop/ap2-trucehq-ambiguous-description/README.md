# AP2 #393 / TruceHQ: ambiguous description

Worked vector for [Google AP2 issue #393](https://github.com/google-agentic-commerce/AP2/issues/393), including the TruceHQ remainder: the signed request says `"running shoes, size 42, not white, under $120"`, the payment is for a cream item at 95.00 USD (9500 minor units) under a 120.00 USD cap, and the gate recorded `allow`.

All keys are throwaway test keys (`TEST KEY` in the bundle `note`). They are not Prokura production keys.

## Files

| File | Role |
|---|---|
| [`bundle-allow.json`](bundle-allow.json) | Signed `nachweis/v1` export. `intent.reference.description` holds the user's words. `intent.reference.item` names the cream item. `decision` is `allow`, `reasons` is `["OK"]`. Amount `"95.00"`, currency `"USD"`. |
| [`verify-allow.json`](verify-allow.json) | TypeScript `prokura-verify --json` report for `bundle-allow.json`. `ok` is true, `exportProof` is `OK`, and the record's `intentHash` is `OK`. |
| [`bundle-tampered-description.json`](bundle-tampered-description.json) | Exact copy of `bundle-allow.json` with `reference.description` edited after signing (`"not white"` → `"white or cream"`). Hashes and signatures are unchanged. |
| [`verify-tampered-description.json`](verify-tampered-description.json) | Matching failing report: `hash`, `intentHash` and `agentSignature` are `FAIL`, `exportProof` is `FAIL`, `ok` is false. The record `signature` still matches the stored `hash` bytes; the hash no longer matches the edited intent. |

Verify offline, pinning the throwaway server key named in the bundle:

```bash
prokura-verify bundle-allow.json --server-key "$(python3 -c 'import json; print(json.load(open("bundle-allow.json"))["server"])')" --json
prokura-verify bundle-tampered-description.json --server-key "$(python3 -c 'import json; print(json.load(open("bundle-tampered-description.json"))["server"])')" --json
```

## Boundary

Prokura's gate (not in this repository) enforces deterministic mandate bounds and recorded `allow` for this payment: amount under the cap, allowed payee, allowed purpose, allowed rail.

`prokura-verify` proves offline that the export, the record hash, the server signature, `intentHash` and `agentSignature` still match what was signed. `intentHash` commits the whole signed intent, including `reference.description` ([format §2.1, §3.4](../../docs/nachweis-format.md)).

The verifier does not interpret `"not white"` against a cream item. That semantic question is outside integrity verification. A complete, intact record can still be handed to an interpretation or dispute layer such as TruceHQ Agent Truce, with `intentHash` as the ref that binds the signed words to the payment.

A description edited after signing is not that hand-off. It is a broken record: verification fails.
