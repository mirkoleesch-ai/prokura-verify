# OpenSSF AI/ML Security WG #66: signed-refusal replay

Negative vector for the signed-refusal replay discussion on [OpenSSF AI/ML Security WG issue #66](https://github.com/ossf/ai-ml-security/issues/66): a refusal issued against one payment amount must not verify when the same signatures are presented against a different amount.

All keys are throwaway test keys (`TEST KEY` in the bundle `note`). They are not Prokura production keys.

## Files

| File | Role |
|---|---|
| [`refusal-original.json`](refusal-original.json) | Signed `nachweis/v1` `deny`. Intent amount `"150.00"` USD exceeds the mandate `capPerTx` `"120.00"`. The record binds `mandateId`, `mandateSeq`, the full `intent`, `intentHash`, `decision: "deny"` and `reasons: ["CAP_PER_TX_EXCEEDED"]` under the record hash and server signature ([format §3.2, §3.5](../../docs/nachweis-format.md)). |
| [`verify-original.json`](verify-original.json) | TypeScript `prokura-verify --json` report for the original refusal. `ok` is true. |
| [`refusal-mutated-amount.json`](refusal-mutated-amount.json) | Same signatures and original `intentHash` as `refusal-original.json`, with `intent.amount` and record `amount` changed to `"15.00"`. The record `hash` is recomputed over the mutated fields so the replay is not rejected only as a stale hash; the original record signature and export proof are left in place. |
| [`verify-mutated-amount.json`](verify-mutated-amount.json) | Matching failing report: `intentHash` is `FAIL`, record `signature` is `FAIL`, `agentSignature` is `FAIL`, `exportProof` is `FAIL`, `ok` is false. |

Verify:

```bash
prokura-verify refusal-original.json --server-key "$(python3 -c 'import json; print(json.load(open("refusal-original.json"))["server"])')" --json
prokura-verify refusal-mutated-amount.json --server-key "$(python3 -c 'import json; print(json.load(open("refusal-mutated-amount.json"))["server"])')" --json
```

## What this shows

In `nachweis/v1` a `deny` is an evidence record like any other decision. The refused request is inside the signed intent. Presenting that signed refusal against a different amount fails `intentHash` (the stored digest is of the original 150.00 intent) and the record signature (the signature is over the original hash, not the rewritten one).

`prokura-verify` checks integrity and signatures. It does not re-run the gate ([format §7](../../docs/nachweis-format.md#7-what-the-offline-verifiers-in-this-repository-check)). The `CAP_PER_TX_EXCEEDED` reason is the recorded gate outcome in the original vector.
