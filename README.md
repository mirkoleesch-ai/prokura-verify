# prokura-verify

The open specification of the Prokura Nachweis, offline verifiers for it, and examples that drive our public demo over MCP.

**Prokura is the power of attorney for machines**: a signed record of which agent may spend for whom, checked before every payment and provable afterwards.

A human signs a mandate for an AI agent: cap, payees, purposes, expiry. Before any payment, our gate, which has no AI in it, checks the mandate and answers **allow**, **step-up** (a human approves) or **deny**, with reason codes. Every decision becomes a signed, hash-chained record, a **Nachweis**, that anyone can verify offline. The payment network moves the money. Prokura proves the authority behind it.

What Prokura is not: we hold no funds, give no payment guarantees, do no identity checks or KYC, have no LLM in the decision path, and make no consumer app.

This repository is the part you can check without trusting us. The gate and the core service are not in it.

| Path | What |
|---|---|
| [`docs/nachweis-format.md`](docs/nachweis-format.md) | The Nachweis specification: records, hashes, signatures, keys, Merkle trees and proofs |
| [`docs/reason-codes.md`](docs/reason-codes.md) | The closed list of reason codes and the decision rule |
| [`docs/tool-annotations.md`](docs/tool-annotations.md) | What each MCP tool does, and its annotations |
| [`verifier/`](verifier) | Offline verifiers in Python and TypeScript, tested against real demo exports and a real signed root |
| [`examples/`](examples) | TypeScript and Python scripts that drive the public demo over MCP, plus local framework wrappers |
| [`guard/`](guard) | `prokura-guard`: wrap any local stdio MCP server with a spending mandate, no signup |
| [`integrations/`](integrations) | Where Prokura fits with x402, coinbase/agentkit and Google AP2 |
| [`fixtures/interop/`](fixtures/interop) | Cross-WG synthetic vectors (AP2 #393 / TruceHQ, AP2 #393 review_binding, OpenSSF #66, OpenSSF #61, ACP #343, x402 #4116), throwaway keys |
| [`config/`](config) | Ready MCP client configs, and [where each one goes](config/README.md) |
| [`server.json`](server.json) | Our entry in the official MCP Registry |

## Try the demo in your MCP client

Endpoint: `https://prokura.network/mcp` (Streamable HTTP, no auth)

The demo is session-bound: ten minutes, 100.00 EUR per payment, step-up above 50.00 EUR, 150.00 EUR per day, fake money, the fake store only, Mollie test mode. Five grant requests per client address per hour, one active grant per MCP session.

**Cursor** (`~/.cursor/mcp.json` or `.cursor/mcp.json`, [`config/cursor-mcp.json`](config/cursor-mcp.json)), and most clients that take a URL:

```json
{"mcpServers":{"prokura":{"url":"https://prokura.network/mcp"}}}
```

**Claude Desktop / claude.ai** (plans with custom connectors): Settings → Connectors → *Add custom connector*, URL `https://prokura.network/mcp`. If your Claude Desktop only reads `claude_desktop_config.json`, bridge with [`mcp-remote`](https://www.npmjs.com/package/mcp-remote) ([`config/claude_desktop_config.json`](config/claude_desktop_config.json)):

```json
{"mcpServers":{"prokura":{"command":"npx","args":["-y","mcp-remote","https://prokura.network/mcp"]}}}
```

**Claude Code**: `claude mcp add --transport http prokura https://prokura.network/mcp` ([`config/claude-code.sh`](config/claude-code.sh))

**VS Code** (`.vscode/mcp.json`): see [`config/vscode-mcp.json`](config/vscode-mcp.json).

Then ask your agent something like: *"Look at the Prokura demo store, get a quote for the field notebook, and request a mandate."* Open the grant URL it returns. **You** are the human who grants it, and only then will the gate answer.

### How the demo flow works

1. `store_catalog` / `store_quote`: the fake store. A quote is not a decision.
2. `prokura_request_mandate`: returns a grant URL on `approve.prokura.network` and a QR code. It **never** returns a mandate, and any scope, principal or amount you send is ignored. Authority comes from the human who opens the URL.
3. Until that grant is done, `prokura_check`, `prokura_pay`, `prokura_evidence` and `prokura_mandate` answer `grant_required` / `grant_pending` and the gate is not called: there is no allow, step-up or deny without a human-granted mandate.
4. After the grant: `prokura_check` asks the gate (nothing is paid). `prokura_pay` submits an intent, and only an allow is executed. `prokura_evidence` fetches the signed evidence records.

## Run the examples

```bash
# TypeScript (Node 20+)
cd examples/typescript && npm install
npm run demo          # catalog, quote, check without a mandate, request a mandate
npm run demo:wait     # same, then waits for you to open the grant URL and runs three checks

# Python (3.10+)
cd examples/python && pip install -r requirements.txt
python demo.py        # or: python demo.py --wait
```

Add `--no-mandate` to skip the grant request (they're rate-limited). The grant belongs to the MCP session, so use `--wait` if you want to grant it and see the gate's decision in the same run.

## Guard a local MCP server (`prokura-guard`)

No account. Wrap any stdio MCP server; `tools/call` is checked against a local mandate before the downstream tool runs. ALLOW forwards the call. DENY returns an MCP tool error and does not invoke the tool. Both decisions append a signed, hash-chained record to `nachweis.json`.

```bash
npx prokura-guard --cap 50 --currency EUR --payees stripe.com,mollie.com --tools create_refund,pay_invoice -- node your-mcp-server.js
```

From a clone: `cd guard && npm install && npm run build`, then `node dist/cli.js` with the same flags. A config file works too: `npx prokura-guard --config guard.json`. On first run the CLI writes `prokura-guard.keys.json` and prints the server `did:key`. Verify the log offline:

```bash
prokura-verify nachweis.json --server-key did:key:z6Mk...
```

Details: [`guard/README.md`](guard/README.md). Framework wrappers (independent examples, not partnerships): [`examples/openai-agents-sdk/`](examples/openai-agents-sdk/), [`examples/stripe-agent-toolkit/`](examples/stripe-agent-toolkit/), [`examples/vercel-ai-sdk/`](examples/vercel-ai-sdk/).

## Verify a Nachweis offline

Download a Nachweis after a run on [prokura.network](https://prokura.network) ("download nachweis (json)"), then:

```bash
# Python (only needs `cryptography`). Not on PyPI yet: install from this repository
pip install "git+https://github.com/prokura-network/prokura-verify#subdirectory=verifier/python"
# or, from a clone: cd verifier/python && pip install -e .
prokura-verify nachweis.json --server-key did:key:z6MksY9Gi8N1cbigCxWyR53eLdiTUUTaxq2A1c6mZe5Lea4L

# TypeScript. Not on npm yet: run it from a clone
git clone https://github.com/prokura-network/prokura-verify && cd prokura-verify/verifier/typescript && npm install
npm run verify -- nachweis.json --server-key did:key:z6MksY9Gi8N1cbigCxWyR53eLdiTUUTaxq2A1c6mZe5Lea4L
```

```text
01M8C9B5F57A16FPSDZP8G8M31  pay       allow    hash=OK link=OK mandateLink=OK signature=OK intentHash=OK agentSignature=OK agentIsCredentialSubject=OK
…
export proof: OK
VERIFIED
```

A session export is one mandate's records. The server interleaves other sessions on the global hash chain, so a record's `prevHash` can name a record that is not in the file. When that record's mandate link is intact, the verifier reports `link=GAP` and, if every hash, signature and mandate link passes, prints `VERIFIED (session chain; N global links not checkable in this export)`. The JSON report has `verdict` (`verified`, `verified_session` or `not_verified`) and `globalLinksNotCheckable`. Exit code `0` covers both verified forms. This proves the integrity of the records and the mandate chain in the file. It does not prove that no other records exist on the global chain. A `prevHash` that names a record in the file but does not match it, a broken mandate link, or any hash or signature failure is still `NOT VERIFIED`. An export whose records are a contiguous slice of the global chain still prints plain `VERIFIED`.

A revocation record may say who requested it and when the operator received it (`receivedAt`, separate from `createdAt`, on the operator clock). `createdAt` is when that record was written, on the same operator clock as `receivedAt` and `readAt`. It is not the issuer's clock and not the agent's `intent.createdAt`. An execution record may say which revocation sequence it had applied when it submitted the instruction to the rail, and when it read that (`statusAtSubmission`). Records without those fields verify as before. When a revocation's `receivedAt` is before that read, or the two instants are equal and the revocation's sequence is above the sequence the read recorded, the verifier prints `revocationRead=LAG` and, if the export is otherwise intact, `VERIFIED (N revocation read lags a revocation received earlier)`. The JSON field is `revocationReadsLagging`. `LAG` means those recorded values disagree. It does not fail the signature check, and it does not decide whether the payment could still have been stopped. When a revocation of the same mandate omits `receivedAt` or `revocationSeq`, the execution's result is `revocationRead=NOT_COMPARED` instead of `OK`. `NOT_COMPARED` does not fail the export. It is not the receipt resolver's `NOT_CHECKED`. A malformed field is `NOT VERIFIED`.

The same command verifies a signed daily root or hourly checkpoint: `curl -s https://api.prokura.network/v1/roots/2026-11-25 > root.json && prokura-verify root.json --server-key did:key:…`.

**Pin the server key.** A Nachweis names its own signing key, so verify against the key you got from us: `GET https://api.prokura.network/v1/public/keys` lists the current key (`evidence`) and every earlier one, and each signed daily root names it in `server`. Without `--server-key` the verifier warns that the key is self-asserted. After a key rotation, pass the ring comma-separated.

**A missing export proof is not verified.** If the top-level `proof` is missing or null, both verifiers set `exportProof` to `ABSENT`, append a warning, and set `ok` to false, including when every record check passed. `ok` is the verdict for the export: without that proof, `subject`, `credential` and the other top-level fields are not bound by a signature, so a caller that only reads `ok` does not accept the file. `ABSENT` is how a missing binding differs from `exportProof: "OK"` (the proof verified) and from `exportProof: "FAIL"` (a proof was present and did not verify). Those two results are unchanged. Record results are still reported. A bare list of records is not an export and has no `exportProof`. This remains an integrity and signature check only: the credential's own proof, revocation and the gate are not checked.

**Inclusion proofs.** A record's inclusion proof (`merkle-proof/v1` against the daily root, or `merkle-checkpoint-proof/v1` against the latest hourly checkpoint) verifies the same way: `prokura-verify proof.json --server-key did:key:… --record-hash <the record's hash>`.

The same command verifies a payment authorisation evidence file (`authorisation-evidence/v1`): `prokura-verify evidence.json --server-key did:key:…`. That file is one decision: the signed record, the approval when one was recorded, the mandate credential, the chain block, and a daily-root inclusion proof when a daily root has been published. `view` is a readable page derived from those fields. `verification` is a hint from the server that built the file; the verifier ignores it and recomputes the checks. A passing file shows that the record hash, the signatures and the chain block are intact, and that the record is in the daily root when one is included. A missing daily root is `dailyRoot=NOT_COMPARED` and does not fail the file. It does not show that money moved, that a person in the world approved the payment, or that the gate's rules were applied. The agent's reason, when the intent has one, is `reference.description` inside the signed intent. The mandate may set `requireReason`; absent means a reason is not required. The API rejects a missing reason before the gate when the mandate requires one, and the offline verifier does not apply that rule. The credential's own proof is not checked. Details are in [`docs/nachweis-format.md`](docs/nachweis-format.md) §2.1 and §9.

Every rule the verifiers apply is in [`docs/nachweis-format.md`](docs/nachweis-format.md).

## Tests

```bash
cd verifier/typescript && npm test      # 144 tests
cd verifier/python && pytest            # 144 tests
cd guard && npm test                    # prokura-guard unit and MCP proxy tests
```

Both suites run against three real demo exports (allow, step-up, deny), one real signed daily root, authorisation-evidence files (an intent with a reason and a daily root, an older intent with no reason and no daily root, an approval, and a broken mandate genesis link), and synthetic fixtures made with throwaway keys by `verifier/typescript/scripts/make-vectors.ts`: a chain from genesis (v1 and v2 records; that file has no export proof, so the export verdict is `ABSENT` while the records verify), Merkle roots and audit paths for trees of 0 to 9 leaves, signed inclusion proofs against a daily root and an hourly checkpoint, a key rotation, a key rotation whose records sit on `validFrom` and on the rotation instant (`fixtures/synthetic-rotation-boundary.json`), a recorded parent-revocation cascade (an unexpired child allowed, then denied with `MANDATE_REVOKED` after its parent is revoked), a revocation that arrives after `allow` and before execution (`revocationRead=LAG`, `fixtures/synthetic-revocation-gap.json`), the same ordering when `receivedAt` and `readAt` are the same instant and `revocationSeq` is higher (`fixtures/synthetic-revocation-equal-seq.json`), a same-mandate revocation that omits `receivedAt` and `revocationSeq` (`revocationRead=NOT_COMPARED`, `fixtures/synthetic-revocation-not-compared.json`), and shared RFC 8785 vectors. `fixtures/ed25519-strict-vectors.json` is a fixed corpus (not generated by that script) for the signature acceptance rules in [`docs/nachweis-format.md`](docs/nachweis-format.md) §3.5: a valid signature, a non-canonical S, the identity-key zero-signature case, and the eight small-order points on edwards25519. `fixtures/server-key-window-vectors.json` is a fixed corpus for the §4 lookup `validFrom ≤ createdAt < validUntil`, including the instant `createdAt` equals `validFrom` or `validUntil`. Tampering cases cover amount, decision, re-hashing without signing, a removed record, a wrong or unpinned key, an edited export or root, edited proofs, a moved rotation window, and a non-canonical S on a real record. `fixtures/profiles/proof-absent.json` deletes the top-level proof of the allow export; both engines must report `exportProof: "ABSENT"`, the warning, and `ok: false`, while the record checks still pass. `fixtures/interop/` holds throwaway-key vectors for public discussions (AP2 #393 / TruceHQ ambiguous description, AP2 #393 review_binding / German-terms drift, OpenSSF #66 signed-refusal replay including a same-amount / different-payee negative, OpenSSF #61 revocation timestamp tie, ACP #343 approved-state binding, x402 #4116 signed delivery receipt), generated by `verifier/typescript/scripts/make-interop-vectors.ts`. Both suites check every positive and negative file against the real verifier and CLI, and pin the committed `verify-*.json` reports.

## License, contributing, security

Apache-2.0 ([LICENSE](LICENSE)). See [CONTRIBUTING.md](CONTRIBUTING.md). Report vulnerabilities to **hello@prokura.network** ([SECURITY.md](SECURITY.md)).
