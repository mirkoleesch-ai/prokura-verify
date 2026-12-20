# prokura-guard

Zero-signup local MCP spending guardrail. Wrap any stdio MCP server, enforce a deterministic mandate (no LLM in the decision), and write a hash-chained Nachweis that `prokura-verify` can check offline.

This package is not the hosted Prokura gate. Keys are generated on this machine. Nothing is uploaded.

## Quickstart

Zero-setup, once the package is on npm:

```bash
npx prokura-guard --cap 50 --currency EUR --payees stripe.com,mollie.com --tools create_refund,pay_invoice -- node your-mcp-server.js
```

Contributors, from a clone:

```bash
cd guard && npm install && npm run build
node dist/cli.js --cap 50 --currency EUR --payees stripe.com,mollie.com --tools create_refund,pay_invoice -- node your-mcp-server.js
```

During development: `npx tsx src/cli.ts --cap 50 --currency EUR --payees stripe.com --tools create_refund -- node your-mcp-server.js`

On first run the CLI writes `prokura-guard.keys.json` and prints the server `did:key`. Pin that key when you verify:

```bash
prokura-verify nachweis.json --server-key did:key:z6Mk...
```

## What it does

1. Speaks MCP JSON-RPC on stdio (newline-delimited, or Content-Length frames).
2. Forwards `initialize`, `tools/list` and other non-`tools/call` messages unchanged.
3. On `tools/call`, evaluates cap, optional period cap, currency, payee whitelist, tool whitelist and expiry against the tool arguments.
4. **ALLOW:** forwards the call and appends a signed `allow` record to `nachweis.json`.
5. **DENY:** does not invoke the downstream tool, returns an MCP tool error with `decision`, `reasons` and `evidenceId`, and appends a signed `deny` record.

A `tools/call` with neither amount nor payee is treated as a non-payment tool: expiry and the tool whitelist still apply.

## Config file

```json
{
  "cap": "50.00",
  "periodCap": "150.00",
  "currency": "EUR",
  "payees": ["stripe.com", "mollie.com"],
  "tools": ["create_refund", "pay_invoice"],
  "expiresAt": "2026-12-31T23:59:59.000Z",
  "nachweis": "nachweis.json",
  "keyFile": "prokura-guard.keys.json",
  "command": ["node", "your-mcp-server.js"]
}
```

```bash
npx prokura-guard --config guard.json
```

CLI flags override the file.

## Argument mapping

Amount: `amount`, `value`, `amount_cents`, or `amount.value`.  
Currency: `currency`, `currency_code`.  
Payee: `payee`, `destination`, `merchant`, `domain`, `to`, `recipient` as a domain, URL, email (domain part) or IBAN. A domain matches itself or a subdomain.

## Reason codes

Official codes used here: `OK`, `MANDATE_NOT_YET_VALID`, `MANDATE_EXPIRED`, `PAYEE_NOT_ALLOWED`, `CAP_PER_TX_EXCEEDED`, `CAP_PERIOD_EXCEEDED`.

Local codes for this wrapper (the offline verifiers check hashes and signatures, not the closed gate list): `TOOL_NOT_ALLOWED`, `CURRENCY_NOT_ALLOWED`, `AMOUNT_INVALID`.

## Tests

```bash
cd guard && npm install && npm test
```
