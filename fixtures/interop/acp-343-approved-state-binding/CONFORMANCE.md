# ACP PR #343 conformance run

Seller-side run of every case in [`conformance.approved_completion.json`](conformance.approved_completion.json), copied unchanged from [ACP pull request #343](https://github.com/agentic-commerce-protocol/agentic-commerce-protocol/pull/343) at commit `13b9b7ac2bdbf46228d3091b56be6c03b5348fb2`.

| | |
|---|---|
| Source file | `examples/unreleased/conformance.approved_completion.json` |
| Tested commit | `13b9b7ac2bdbf46228d3091b56be6c03b5348fb2` |
| File SHA-256 | `8f8538a44950642ea8afce5c89c144114a39d021ef84c5341aa205d7776b295e` |
| Cases | 31 |
| TypeScript | 31 / 31 matched |
| Python | 31 / 31 matched |

The runner recomputes §4.4.1 `line_items_hash` as lowercase hex SHA-256 over the UTF-8 RFC 8785 serialization of `[[id, quantity, total], ...]`, checks `expected_revision` before `approved_purchase`, refuses a mismatch with `409 purchase_changed` and does not charge, and on a §6.9 retry compares the retry digest with the digest stored with the first recorded outcome. Each `409` is retained as a refusal record with the `approved_purchase` received, the recomputed values, the code, and nothing charged. A `409` is also wrapped in a seller-signed refusal (`charged: false`, `recalculated: false`). The runner does not move money.

```bash
# TypeScript
cd verifier/typescript && npx tsx src/acp343-conformance.ts

# Python
cd verifier/python && python3 -m prokura_verify.acp343_conformance
```

## Hash pins

| Input | Canonical bytes | SHA-256 | Result |
|---|---|---|---|
| `[["cap",1,3000]]` | `[["cap",1,3000]]` | `ebad893fef0800e76ca809a7fad2ef14f37aba1ab54876d1efbcda88e4fe0cba` | MATCH |
| `[["li_café/1",1,3000],["li_2",2,500]]` (JCS / UTF-8) | `[["li_café/1",1,3000],["li_2",2,500]]` | `786e4006c1b8b8d3f66914975e37286d698de73566fde5a5d798008300a2be8a` | MATCH (6a) |
| same items, ASCII `\u00e9` escape | `[["li_caf\u00e9/1",1,3000],["li_2",2,500]]` | `73f38c0ee400682513e79d4d9263289ded3b9f6b938b435425a808a9da1ad729` | MATCH as the 6b refusal digest |

## Vector results

`MATCH` means the runner's outcome equals every asserted field in the vector `expect` object. Signed refusal is a Prokura extension on `409` outcomes; the ACP vectors do not require it. Case `8a` asserts the §6.9 `refusal_record`.

| ID | Expected | Actual | Signed refusal | Result |
|---|---|---|---|---|
| `1-partial-amount` | `409 purchase_changed`, PSP not called | `409 purchase_changed`, charged 0 | OK | MATCH |
| `1b-tax-added-after-approval` | `409 purchase_changed`, PSP not called | `409 purchase_changed`, charged 0 | OK | MATCH |
| `2a-shipping-changed-both-stale` | `409 session_changed` (revision before digest) | `409 session_changed`, charged 0 | OK | MATCH |
| `2b-shipping-changed-digest-stale` | `409 purchase_changed` | `409 purchase_changed`, charged 0 | OK | MATCH |
| `2c-fresh-approval` | `200`, charged 3690 | `200`, charged 3690 | n/a | MATCH |
| `3a-retry-after-commit` | `200`, recorded outcome, charged 3490, PSP not called | `200`, stored digest amount 3490, live session now taxed, charged 3490 | n/a | MATCH |
| `3b-retry-nothing-committed` | `409 session_changed` after a 5xx first attempt | `409 session_changed`, charged 0 | OK | MATCH |
| `3c-same-key-different-digest` | `422 idempotency_conflict` after a committed first complete | `422 idempotency_conflict` | n/a | MATCH |
| `4a-token-expired-before-commit` | refused by delegated token, charged 0 | refused by delegated token, charged 0 | n/a | MATCH |
| `4b-committed-before-expiry-retried-after` | `200`, charged 3490, PSP not called | `200`, charged 3490 | n/a | MATCH |
| `4c-409-does-not-extend-token` | refused by delegated token on the new key after `T` | refused by delegated token, charged 0 | n/a | MATCH |
| `4d-seller-clock-ahead-psp-decides` | `200`, charged 3490 | `200`, charged 3490 | n/a | MATCH |
| `4e-seller-clock-behind-psp-decides` | refused by delegated token, PSP called, charged 0 | refused by delegated token, charged 0 | n/a | MATCH |
| `5a-same-total-final-sale` | `409 session_changed`, `requires_buyer_review` on disclosures | same | OK | MATCH |
| `5b-same-total-disclosure-language` | `409 session_changed`, review `$.locale` | same | OK | MATCH |
| `5c-same-total-return-policy` (proposed) | `409 session_changed`, review `$.links[0]` | same | OK | MATCH |
| `5d-same-total-delivery-window` | `409 session_changed`, review delivery window | same | OK | MATCH |
| `5e-same-total-marketplace-seller` | `409 session_changed`, review marketplace seller | same | OK | MATCH |
| `5f-same-total-without-expected-revision` | not refused by `approved_purchase` | charged 3490; digest still matches | n/a | MATCH |
| `6a-two-items-jcs-hash` | `200`, charged 3990 | `200`, charged 3990 | n/a | MATCH |
| `6b-two-items-escaped-hash` | `409 purchase_changed` | `409 purchase_changed`, charged 0 | OK | MATCH |
| `7a-unchanged-fulfillment-resend` | `200`, revision stays `rev_1`, charged 3490 | same | n/a | MATCH |
| `7b-3ds-second-complete` | `200`, charged 3490 | `200`, charged 3490 | n/a | MATCH |
| `7c-3ds-signalled-as-hold-not-decline` | `200 authentication_required`, revision `rev_1`, charged 0 | same | n/a | MATCH |
| `7d-3ds-no-metadata-is-a-decline` (proposed) | decline, not `authentication_required`, charged 0 | decline, charged 0 | n/a | MATCH |
| `7e-3ds-different-credential-refused` (proposed) | `4xx invalid_request` on the credential, charged 0 | `400`, charged 0 | n/a | MATCH |
| `7f-3ds-hold-ends-at-token-expiry` (proposed) | refused as for an expired token, charged 0 | refused by delegated token, charged 0 | n/a | MATCH |
| `7g-3ds-complete-without-result-while-held` (proposed) | `4xx requires_3ds`, charged 0, no order | `400 requires_3ds`, charged 0 | n/a | MATCH |
| `7h-3ds-update-during-hold-ends-it` (proposed) | `409 session_changed`, charged 0 | `409 session_changed`, charged 0 | OK | MATCH |
| `7i-3ds-second-challenge-declined` (proposed) | decline, not held again, charged 0 | decline, charged 0 | n/a | MATCH |
| `8a-refusal-is-recorded` (proposed) | `409 purchase_changed`, refusal record with approved 3490, recomputed 3778, charged 0 | same | OK | MATCH |

No vector failed.

## Spec and vector notes

- The file at `13b9b7a` has 31 cases (`1` through `8a`).
- §4.4.1 binds `amount`, `currency` and `line_items_hash`. Merchant and allowance are not in that digest. The earlier fixtures in this directory (`canonical-approved-state.json` and the signed match / refusal vectors) hash `{ total, currency, line_items, merchant, allowance }` and a buyer signature. Those files remain as Prokura signed-state examples. They are not the ACP #343 digest.
- `1-partial-amount` sends `amount: 3000` against a session total of 3490. The seller recomputes 3490 and refuses. It does not charge the approved 3000.
- `1b` and `2b` change the session total after approval. The digest check catches the new amount even when `line_items_hash` is unchanged, because `approved_purchase.amount` is the full charge.
- `2a` fails both checks. The response is `session_changed`, as §4.4.1 requires when revision is checked first.
- `3a` is the §6.9 retry case: the first complete committed at 3490, the response was lost, then tax moved the live total. The retry returns the recorded 3490 and compares the stored digest, not the live session.
- `3c` marks the first complete as `committed: true`. The same key with a different `approved_purchase` is `422 idempotency_conflict`.
- `5a`–`5e` keep the same money digest. Only `expected_revision` refuses them. `5f` drops `expected_revision`; the floor is that `approved_purchase` does not refuse a same-total disclosure change, so this runner charges 3490.
- `5e` puts `marketplace_seller_details` on `line_item_fields[0]`. The expected `message_param` is `$.line_items[0].marketplace_seller_details`.
- `6b` is the ASCII-escaped digest of the 6a items. A seller that hashes JCS bytes refuses it.
- `7h` writes the update as `"fulfillment": 990` and `"new_revision": "rev_2"`. The hold ends, revision changes, and the held approval cannot charge the changed session.
- `8a` is the §6.9 refusal-retention case. The buyer approved 3490; tax moved the session the seller would charge to 3778. The runner returns `409 purchase_changed`, charges 0, and retains `approved_purchase` 3490 with recomputed 3778.
- Vectors omit `session.currency`. This runner treats a missing currency as `usd`, matching every `approved_purchase.currency` in the file.
- Cases `5c`, `7d`–`7i` and `8a` are marked `proposed` in the file. They still have expected outcomes, and this run matched them.
- §6.9 now asks the seller to retain each `409` for the same period as the snapshot. Signing that record is left to a separate SEP. The signed refusal on each `409` remains a Prokura extension: a later dispute can check that the seller refused, named both the approved digest and the recomputed digest, and did not charge.

## Earlier signed-state fixtures

The `vector-*.json` files in this directory still verify with `prokura-verify`. They show a buyer-signed approved state and a seller-signed refusal. They do not execute `conformance.approved_completion.json`.
