# coinbase/agentkit #1748: BaseGuard402 pre-flight receipt ↔ Prokura `nachweis/v1` binding

Worked cross-receipt vectors for [coinbase/agentkit #1748](https://github.com/coinbase/agentkit/issues/1748):

1. **Stateless 402 Offer & Domain-to-`0x` DNS Proof (`BaseGuard402`):** Verifies the canonical HTTP 402 `PAYMENT-REQUIRED` offer (`selected_requirement_digest` over `accepts[i] + x402Version` under RFC 8785 JCS) and proves via `_x402-payto.x402.baseguard402.xyz` DNS TXT (`dns_label_distance: 0`) that the domain authorized in the human mandate vouches for the `0x` `payTo` wallet.
2. **Human-Signed Mandate & Stateful Spend Gate (`Prokura`):** The W3C `AgentAuthorityCredential` (`policy.human_signature`) commits into `policy_digest` (RFC 8785 JCS), while `mandate_id` (`01M8C99TD64W7PVCKF0X97TESV`) and `intent_hash` (`sha256:...`) are signed inside `x402-decision-v1` (`ed25519-rfc8032`) so both receipts join offline without shared runtime state.

All keys in these vectors are throwaway test keys (`TEST KEY`: RFC 8032 §7.1 Vector 1 seed, public key `d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a`).

## Files

| File | What it shows |
|---|---|
| [`bundle-allow.json`](bundle-allow.json) | Domain mandate (`x402.baseguard402.xyz`, `capPerTx: 0.02`, `fourEyesAbove: 0.01`, `rails: ["x402"]`) + DNS `_x402-payto` proof + matching `mandate_id` & `intent_hash` → `verified: true`, `composed_decision: "allow"`. |
| [`bundle-four-eyes-stepup.json`](bundle-four-eyes-stepup.json) | Same `$0.005` 402 offer with `fourEyesAbove: 0.004` and `stepUpApproved: false` → `decision: "escalate"` (`FOUR_EYES_STEP_UP_REQUIRED`), `composed_decision: "step_up"`. |
| [`bundle-tampered-intent.json`](bundle-tampered-intent.json) | Negative vector: presenting a valid pre-flight receipt against a `nachweis/v1` record with a different `intentHash` fails offline verification (`INTENT_HASH_MISMATCH`). |
