# OpenSSF AI/ML Security WG #66: signed-refusal replay

Negative vectors for the signed-refusal replay discussion on [OpenSSF AI/ML Security WG issue #66](https://github.com/ossf/ai-ml-security/issues/66): a refusal issued against one payment must not verify when the same signatures are presented against a different request. The mutated-amount case follows [`@eshaanjain26`'s first replay note](https://github.com/ossf/ai-ml-security/issues/66#issuecomment-7923255787). The same-amount / different-payee case follows [the field-level binding note](https://github.com/ossf/ai-ml-security/issues/66#issuecomment-7980057631): a refusal that binds amount and mandate but not payee would still verify against a payment to someone else.

All keys are throwaway test keys (`TEST KEY` in the bundle `note`). They are not Prokura production keys.

## Files

| File | Role |
|---|---|
| [`refusal-original.json`](refusal-original.json) | Signed `nachweis/v1` `deny`. Intent amount `"150.00"` USD exceeds the mandate `capPerTx` `"120.00"`. Payee is `shop.example`. The record binds `mandateId`, `mandateSeq`, the full `intent` (amount, currency, payee, nonce, `agentSignature`), `intentHash`, `decision: "deny"` and `reasons: ["CAP_PER_TX_EXCEEDED"]` under the record hash and server signature ([format §3.2, §3.5](../../docs/nachweis-format.md)). |
| [`verify-original.json`](verify-original.json) | TypeScript `prokura-verify --json` report for the original refusal. `ok` is true. |
| [`refusal-mutated-amount.json`](refusal-mutated-amount.json) | Same signatures and original `intentHash` as `refusal-original.json`, with `intent.amount` and record `amount` changed to `"15.00"`. Payee and currency stay as signed. The record `hash` is recomputed over the mutated fields so the replay is not rejected only as a stale hash; the original record signature and export proof are left in place. |
| [`verify-mutated-amount.json`](verify-mutated-amount.json) | Matching failing report: `intentHash` is `FAIL`, record `signature` is `FAIL`, `agentSignature` is `FAIL`, `exportProof` is `FAIL`, `ok` is false. |
| [`refusal-mutated-payee.json`](refusal-mutated-payee.json) | Same signatures and original `intentHash` as `refusal-original.json`. `intent.amount`, record `amount`, `intent.currency` and record `currency` stay `"150.00"` USD. Only the payee is rewritten after signing: `intent.payee` and record `payee` change from `shop.example` / `Example Shop` to `other-shop.example` / `Other Shop`. The record `hash` is recomputed over the mutated fields; the original record signature and export proof are left in place. |
| [`verify-mutated-payee.json`](verify-mutated-payee.json) | Matching failing report: `intentHash` is `FAIL`, record `signature` is `FAIL`, `agentSignature` is `FAIL`, `exportProof` is `FAIL`, `ok` is false. |

Verify offline, pinning the throwaway server key named in the bundle:

```bash
# TypeScript, from a clone
cd verifier/typescript && npm install
npm run verify -- ../../fixtures/interop/ossf-66-signed-refusal-replay/refusal-original.json --server-key "$(python3 -c 'import json; print(json.load(open("../../fixtures/interop/ossf-66-signed-refusal-replay/refusal-original.json"))["server"])')" --json
npm run verify -- ../../fixtures/interop/ossf-66-signed-refusal-replay/refusal-mutated-amount.json --server-key "$(python3 -c 'import json; print(json.load(open("../../fixtures/interop/ossf-66-signed-refusal-replay/refusal-mutated-amount.json"))["server"])')" --json
npm run verify -- ../../fixtures/interop/ossf-66-signed-refusal-replay/refusal-mutated-payee.json --server-key "$(python3 -c 'import json; print(json.load(open("../../fixtures/interop/ossf-66-signed-refusal-replay/refusal-mutated-payee.json"))["server"])')" --json

# Python
prokura-verify fixtures/interop/ossf-66-signed-refusal-replay/refusal-original.json --server-key "$(python3 -c 'import json; print(json.load(open("fixtures/interop/ossf-66-signed-refusal-replay/refusal-original.json"))["server"])')" --json
prokura-verify fixtures/interop/ossf-66-signed-refusal-replay/refusal-mutated-amount.json --server-key "$(python3 -c 'import json; print(json.load(open("fixtures/interop/ossf-66-signed-refusal-replay/refusal-mutated-amount.json"))["server"])')" --json
prokura-verify fixtures/interop/ossf-66-signed-refusal-replay/refusal-mutated-payee.json --server-key "$(python3 -c 'import json; print(json.load(open("fixtures/interop/ossf-66-signed-refusal-replay/refusal-mutated-payee.json"))["server"])')" --json
```

From inside this directory the same commands apply:

```bash
prokura-verify refusal-original.json --server-key "$(python3 -c 'import json; print(json.load(open("refusal-original.json"))["server"])')" --json
prokura-verify refusal-mutated-amount.json --server-key "$(python3 -c 'import json; print(json.load(open("refusal-mutated-amount.json"))["server"])')" --json
prokura-verify refusal-mutated-payee.json --server-key "$(python3 -c 'import json; print(json.load(open("refusal-mutated-payee.json"))["server"])')" --json
```

The original refusal exits 0 with `ok: true` / `verdict: "verified"`. Both mutated files exit 1 with `ok: false` / `verdict: "not_verified"`.

## What this shows

In `nachweis/v1` a `deny` is an evidence record like any other decision. The refused request is inside the signed intent. Presenting that signed refusal against a different amount fails `intentHash` (the stored digest is of the original 150.00 intent) and the record signature (the signature is over the original hash, not the rewritten one).

The same-amount / different-payee vector keeps `"150.00"` USD and rewrites only the payee. `intentHash` is SHA-256 over the RFC 8785 canonical JSON of the whole signed intent, including payee and currency ([format §2.1, §3.4](../../docs/nachweis-format.md)). `agentSignature` covers the same object with `agentSignature` removed. A verifier that hashed only the amount would still accept `refusal-mutated-payee.json`; both `prokura-verify` engines reject it.

`prokura-verify` checks integrity and signatures. It does not re-run the gate ([format §7](../../docs/nachweis-format.md#7-what-the-offline-verifiers-in-this-repository-check)). The `CAP_PER_TX_EXCEEDED` reason is the recorded gate outcome in the original vector.
