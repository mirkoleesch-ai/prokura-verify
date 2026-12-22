# AP2 #393: review_binding and German-terms drift

Worked vector for [Google AP2 issue #393](https://github.com/google-agentic-commerce/AP2/issues/393), covering the rendered-summary / German-terms case raised by `@Lucas-8112` and the `review_binding` shape requested by `@VoiceScapee` and `@trucehq`.

The buyer approved a 24.00 EUR field notebook with 30-day returns. At review the amount, payee and item still match. The review UI language is `en-US`. The 30-day return terms on that screen were rendered in `de-DE`. The gate recorded `allow`.

All keys are throwaway test keys (`TEST KEY` in the bundle `note`). They are not Prokura production keys.

## Files

| File | Role |
|---|---|
| [`rendered-summary.en-US.txt`](rendered-summary.en-US.txt) | Exact UTF-8 bytes of the rendered buyer review summary that `rendered_summary_digest` hashes. English UI chrome, German 30-day return terms. |
| [`rendered-summary.de-DE.txt`](rendered-summary.de-DE.txt) | A full German re-render of the same purchase. Its SHA-256 is different, so a locale re-render cannot match the committed digest. |
| [`bundle-allow.json`](bundle-allow.json) | Signed `nachweis/v1` export. `intent.review_binding` holds `rendered_summary_digest`, `language_tag` (`en-US`) and `terms_locale` (`de-DE`). `decision` is `allow`, `reasons` is `["OK"]`. Amount `"24.00"`, currency `"EUR"`. |
| [`verify-allow.json`](verify-allow.json) | TypeScript `prokura-verify --json` report for `bundle-allow.json`. `ok` is true, `exportProof` is `OK`, and the record's `intentHash` is `OK`. |
| [`bundle-tampered-review-binding.json`](bundle-tampered-review-binding.json) | Exact copy of `bundle-allow.json` with `review_binding.terms_locale` edited after signing (`"de-DE"` → `"en-US"`). Hashes and signatures are unchanged. |
| [`verify-tampered-review-binding.json`](verify-tampered-review-binding.json) | Matching failing report: `hash`, `intentHash` and `agentSignature` are `FAIL`, `exportProof` is `FAIL`, `ok` is false. The record `signature` still matches the stored `hash` bytes; the hash no longer matches the edited intent. |

`review_binding` sits inside the signed `intent`:

```json
"review_binding": {
  "rendered_summary_digest": "sha256:<64 hex>",
  "language_tag": "en-US",
  "terms_locale": "de-DE"
}
```

`rendered_summary_digest` uses the same `sha256:` prefix as `intentHash` ([format §3.4](../../docs/nachweis-format.md)). Recompute it from the summary file:

```bash
python3 -c 'import hashlib, pathlib; p=pathlib.Path("rendered-summary.en-US.txt"); print("sha256:" + hashlib.sha256(p.read_bytes()).hexdigest())'
```

Verify offline, pinning the throwaway server key named in the bundle:

```bash
# TypeScript, from a clone
cd verifier/typescript && npm install
npm run verify -- ../../fixtures/interop/ap2-393-review-binding/bundle-allow.json --server-key "$(python3 -c 'import json; print(json.load(open("../../fixtures/interop/ap2-393-review-binding/bundle-allow.json"))["server"])')" --json
npm run verify -- ../../fixtures/interop/ap2-393-review-binding/bundle-tampered-review-binding.json --server-key "$(python3 -c 'import json; print(json.load(open("../../fixtures/interop/ap2-393-review-binding/bundle-tampered-review-binding.json"))["server"])')" --json

# Python
prokura-verify fixtures/interop/ap2-393-review-binding/bundle-allow.json --server-key "$(python3 -c 'import json; print(json.load(open("fixtures/interop/ap2-393-review-binding/bundle-allow.json"))["server"])')" --json
prokura-verify fixtures/interop/ap2-393-review-binding/bundle-tampered-review-binding.json --server-key "$(python3 -c 'import json; print(json.load(open("fixtures/interop/ap2-393-review-binding/bundle-tampered-review-binding.json"))["server"])')" --json
```

From inside this directory the same commands as the sibling AP2 pack apply:

```bash
prokura-verify bundle-allow.json --server-key "$(python3 -c 'import json; print(json.load(open("bundle-allow.json"))["server"])')" --json
prokura-verify bundle-tampered-review-binding.json --server-key "$(python3 -c 'import json; print(json.load(open("bundle-tampered-review-binding.json"))["server"])')" --json
```

## Boundaries

These three boundaries were agreed with `@VoiceScapee` and `@trucehq` on AP2 #393:

1. `rendered_summary_digest` hashes the exact UTF-8 bytes of the rendered summary shown to the buyer, not a canonical re-serialization of `intent`. Re-rendering in another locale produces a different digest.
2. `language_tag` and `terms_locale` stay separate, so locale drift is explicit even when amount, payee and item match.
3. `prokura-verify` (Apache-2.0) checks offline integrity and Ed25519 signatures only, not the gate or `interpretation: disputed`. A passing allow report stays silent on that semantic question.

Prokura's gate (not in this repository) enforces deterministic mandate bounds and recorded `allow` for this payment: amount under the cap, allowed payee, allowed purpose, allowed rail.

`intentHash` commits the whole signed intent, including `review_binding` ([format §2.1, §3.4](../../docs/nachweis-format.md)). `agentSignature` covers the same object with `agentSignature` removed. A `review_binding` field edited after signing is a broken record: verification fails.

The verifier does not decide whether German 30-day terms on an English review screen were understood, and it does not emit `interpretation: disputed`. A complete, intact record can still be handed to an interpretation or dispute layer such as TruceHQ Agent Truce. Downstream settlement receipts can reference `intentHash` and `rendered_summary_digest` as the refs that bind the signed review summary to the payment. A digest match proves which summary was committed to. It does not prove the buyer understood it.
