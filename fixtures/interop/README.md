# Cross-WG interoperability fixtures

Synthetic vectors for public standards discussions. Each signed file uses a deterministic throwaway Ed25519 key labeled in the file `note`. None of these keys is a Prokura production key. The gate is not in this repository. [`prokura-verify`](../../verifier) checks integrity and signatures only ([format §7](../../docs/nachweis-format.md#7-what-the-offline-verifiers-in-this-repository-check)).

| Directory | Discussion | What the pair shows |
|---|---|---|
| [`ap2-trucehq-ambiguous-description/`](ap2-trucehq-ambiguous-description/) | [Google AP2 #393](https://github.com/google-agentic-commerce/AP2/issues/393) (TruceHQ) | Signed user words `"running shoes, size 42, not white, under $120"` with a cream item at 95.00 USD; a post-signing description edit fails verification |
| [`ap2-393-review-binding/`](ap2-393-review-binding/) | [Google AP2 #393](https://github.com/google-agentic-commerce/AP2/issues/393) (VoiceScapee, TruceHQ, Lucas-8112) | Signed `review_binding` over the rendered review summary; `language_tag` `en-US` and `terms_locale` `de-DE` while amount, payee and item match; a post-signing `terms_locale` edit fails verification |
| [`ossf-66-signed-refusal-replay/`](ossf-66-signed-refusal-replay/) | [OpenSSF AI/ML Security WG #66](https://github.com/ossf/ai-ml-security/issues/66) | Signed `deny` bound to the refused intent; the same signatures presented against a mutated amount, or against the same amount with a different payee, fail `intentHash` and the record signature |
| [`ossf-61-revocation-tie/`](ossf-61-revocation-tie/) | [OpenSSF AI/ML Security WG #61](https://github.com/ossf/ai-ml-security/issues/61) | Same-instant revocation / status-read pair with and without `revocationSeq`; integrity still verifies; ordering is `LAG` or `NOT_COMPARED` |
| [`acp-343-approved-state-binding/`](acp-343-approved-state-binding/) | [ACP PR #343](https://github.com/agentic-commerce-protocol/agentic-commerce-protocol/pull/343) | Official `conformance.approved_completion.json` run (`CONFORMANCE.md`) plus earlier signed-state fixtures: canonical digest, buyer signature, match vector, and a tampered session whose `/complete` refusal carries both hashes |
| [`x402-4116-signed-delivery-receipt/`](x402-4116-signed-delivery-receipt/) | [x402 #4116](https://github.com/x402-foundation/x402/issues/4116) | Seller-signed delivery receipt, buyer countersignature, hash-chained timeout refusal, and tampered-chain / tampered-body negatives |

Regenerate (throwaway keys, deterministic seeds):

```bash
cd verifier/typescript && npx tsx scripts/make-interop-vectors.ts
```

`verify-*.json` is the TypeScript CLI report (`--json`). The Python CLI reports the same fields in a different key order. Tests in both suites pin the committed reports against a fresh CLI run.

These files do not change existing fixtures under `fixtures/` or the verifier.
