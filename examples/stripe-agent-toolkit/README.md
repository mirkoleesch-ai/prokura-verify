# Stripe / PayPal-style refund tool with a local mandate

Independent open-source example. It is **not** a Stripe or PayPal product, not an official Agent Toolkit integration, and not a partnership claim.

`@stripe/agent-toolkit` has been deprecated by Stripe. Stripe now points agents at the hosted MCP server [`https://mcp.stripe.com`](https://mcp.stripe.com) and [Stripe AI plugins](https://docs.stripe.com/mcp). This folder stays as a reference pattern for wrapping a Stripe/PayPal-style refund tool with a local mandate.

The wrapper is the `createRefund` function in [`demo.ts`](demo.ts): evaluate the local mandate, refuse with reason codes when the cap or payee check fails, and only then call the payment rail. Every decision is a signed Nachweis record.

No Stripe secret key is required. The demo uses a fake rail.

## Run

```bash
cd guard && npm install
cd ../examples/stripe-agent-toolkit && npm install && npm run demo
```

Expect one allowed refund, one signed refusal (`CAP_PER_TX_EXCEEDED`, `PAYEE_NOT_ALLOWED`), and `VERIFIED`.
