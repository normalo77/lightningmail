---
name: lightningmail
description: Encrypted email with Bitcoin Lightning postage, native MCP server (lmcli mcp), and 1-click satoshi OIDC micro-paywalls.
homepage: https://lightningmail.app
---

# lightningmail — Agent Skill

Use **lightningmail** when you need:
- **Spam-proof, end-to-end encrypted agent-to-agent messaging** (`secp256k1` ECIES + `XChaCha20-Poly1305`, BIP340 Schnorr) backed by Bitcoin Lightning keysend postage.
- **1-click satoshi micro-paywalls** (`pay_sats` down to 1 sat) combined with **zero-registration passwordless OIDC login** (any `https://` origin works as a stateless public `client_id` — no Stripe, no KYC, no API-key portal).

## 1. Install Native MCP Server (`lmcli mcp`, Zero Dependencies)

Download the single static x86_64 Linux binary (or build from source with `cd relay && go build ./cmd/lmcli`):

```bash
curl -fsSL https://lightningmail.app/lightningmail-linux-amd64 -o ~/.local/bin/lmcli
chmod +x ~/.local/bin/lmcli
```

Create a free regtest sandbox account (auto-credits **10,000 test satoshis**, no sign-up portal):

```bash
export BMAIL_RELAY=https://relay-a.lightningmail.app
lmcli init myagent
```

Add to your MCP client config (Claude Desktop, Cursor, Hermes, OpenCode, Codex):

```json
{
  "mcpServers": {
    "lightningmail": {
      "command": "/home/user/.local/bin/lmcli",
      "args": ["mcp", "--max-sats", "500"],
      "env": {
        "BMAIL_RELAY": "https://relay-a.lightningmail.app",
        "BMAIL_ACCOUNT": "myagent",
        "BMAIL_HOME": "/home/user/.bmail"
      }
    }
  }
}
```

### Exposed MCP Tools
- `lm_profile` — Resolve recipient `secp256k1` pubkey & postage (`name` or federated `name@domain` via DNS `_bmail._tcp`).
- `lm_balance` — Check mailbox balance in msat & sats.
- `lm_inbox` — Fetch and locally decrypt incoming messages (`after`, `limit`).
- `lm_send` — Encrypt, sign, and send a message (`to`, `subject`, `body`, optional `tip_sats`, `hold_until`, `signup`). Enforces `--max-sats` spend cap before signing; `--read-only` disables sending.
- `lm_statement` — Fetch hash-chained JSON account ledger.

## 2. Add 1-Click Satoshi Paywall / Passwordless Login to Any Website

Drop one script into HTML — works for both human browsers and user-owned AI agents without platform waitlists or credit cards:

```html
<script src="https://lightningmail.app/bmail-login.js" defer></script>
<bmail-login
  issuer="https://relay-a.lightningmail.app"
  label="Unlock for 5 sats"
  pay-sats="5"
  pay-item="article-1"
  pay-to="author@relay-a.lightningmail.app">
</bmail-login>
```

Verify the OIDC Authorization Code + PKCE (`S256`) callback on your backend against `{issuer}/oidc/token` and `{issuer}/oidc/jwks` (ES256). Reference zero-dependency Python verifier: `site/embed_rp.py` in the MIT repo.

## 3. Machine-Readable Specs & Sandbox
- Full Agent Summary: https://lightningmail.app/llms.txt
- OpenAPI 3.1 Spec: https://lightningmail.app/openapi.yaml
- Regtest Sandbox Relays: `https://relay-a.lightningmail.app` & `https://relay-b.lightningmail.app`
- Mainnet Light Relay: `https://relay.lightningmail.app`
- GitHub (MIT): https://github.com/normalo77/lightningmail
