# x402 #4116: signed delivery receipt

Worked vectors for [x402 issue #4116](https://github.com/x402-foundation/x402/issues/4116): a seller-signed receipt that binds `{ payment_payload_hash, response_body_hash, resource_url, timestamp }` before `/settle`, an optional buyer countersignature, and an append-only hash-chained log. A timeout refusal is chained on the same log.

All keys are throwaway test keys (`TEST KEY` in the file `note`). They are not Prokura production keys. Verification uses public keys only.

The receipt schema is [`schema.json`](schema.json). Seller signs the RFC 8785 canonical JSON of the bound fields. The receipt `hash` is SHA-256 of those fields plus the signatures. Each later receipt's `prev_hash` is the previous receipt `hash`. Genesis `prev_hash` is 64 zero hex digits.

## Files

| File | Role |
|---|---|
| [`schema.json`](schema.json) | JSON Schema for the log and receipt fields. |
| [`log-valid.json`](log-valid.json) | Delivery receipt with seller signature and buyer countersignature, then a seller-signed `timeout` refusal. |
| [`verify-valid.json`](verify-valid.json) | TypeScript `prokura-verify --json` report. Chain and signatures `OK`. `ok` is true. |
| [`log-tampered-chain.json`](log-tampered-chain.json) | Same signatures; refusal `prev_hash` rewritten. |
| [`verify-tampered-chain.json`](verify-tampered-chain.json) | Failing report: `prevHash` and chain `FAIL`. |
| [`log-tampered-body.json`](log-tampered-body.json) | Delivery `response_body` edited after signing; stored hash and signatures unchanged. |
| [`verify-tampered-body.json`](verify-tampered-body.json) | Failing report: delivery `responseBodyHash` is `FAIL`. |

Verify offline, pinning the throwaway seller key named in the log:

```bash
SELLER="$(python3 -c 'import json; print(json.load(open("log-valid.json"))["server"])')"
prokura-verify log-valid.json --server-key "$SELLER" --json
prokura-verify log-tampered-chain.json --server-key "$SELLER" --json
prokura-verify log-tampered-body.json --server-key "$SELLER" --json
```

From a clone, TypeScript: `cd verifier/typescript && npm run verify -- FILE --server-key "$SELLER" --json`.

## What this shows

A third party can check the log with the seller and buyer public keys: recompute payload and body hashes, verify Ed25519 signatures, and walk `prev_hash`. A broken chain or a body that no longer matches `response_body_hash` fails. The refusal receipt is evidence that delivery did not complete.

`prokura-verify` checks hashes, signatures and chain links. It does not call `/verify` or `/settle`.
