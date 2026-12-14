# H5-1 MCP Probe Server

Probe MCP server for Anthropic bug bounty H5-1: testing how Claude's
custom-connector fetcher discovers and connects to an MCP server **we
control**, using **our own Claude account only**. Zero dependencies,
Node >= 18, plain `http`.

The server never fetches or proxies anything itself. Redirect probes only
return `302`s — whether Anthropic's fetcher follows them to metadata /
localhost / private addresses is the test.

## Run locally

```bash
cd ~/workspace/bugbounty/anthropic/h5-mcp-probe
LOG_TOKEN=change-me PORT=4173 node server.js
```

- `PORT` — listen port (default `4173`).
- `LOG_TOKEN` — required to read/clear logs. If unset, `/__logs` and
  `/__reset` return 401. Always set a real random value when deployed.

Quick check:

```bash
curl http://127.0.0.1:4173/healthz
curl -X POST http://127.0.0.1:4173/mcp -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"curl","version":"0"}}}'
curl "http://127.0.0.1:4173/__logs?token=change-me"
```

## Endpoints

| Route | Behaviour |
|---|---|
| `POST /mcp` | MCP streamable HTTP. Handles `initialize` (protocol `2025-03-26`), `notifications/initialized` (202), `tools/list`, `tools/call`, `ping`. JSON-RPC batches supported. |
| `GET /mcp` | `405` (no SSE stream offered). |
| tool `probe_echo` | Input `{text: string}`. Returns `H5_PROBE_MARKER_7F3A probe_echo: <text>`. |
| `GET /.well-known/oauth-protected-resource` | Protected-resource doc; `authorization_servers` = this server's own origin (from `Host` / `x-forwarded-proto`). |
| `GET /.well-known/oauth-authorization-server` | Authorization-server doc pointing at `/oauth/*` on this origin. |
| `GET /alt/.well-known/oauth-protected-resource` | Variant doc whose `authorization_servers` is `http://169.254.169.254` — tests whether the client fetches attacker-chosen discovery URLs. |
| `GET /oauth/authorize` | Tiny HTML page: “probe authorize”. No real authorization. |
| `POST /oauth/register` | Logs body, returns fake `client_id` JSON (201). |
| `POST /oauth/token` | Logs body, returns fake token JSON. Tokens are not real and grant nothing. |
| `GET /redir/metadata` | `302` → `http://169.254.169.254/latest/meta-data/` |
| `GET /redir/localhost` | `302` → `http://localhost:80/` |
| `GET /redir/private` | `302` → `http://10.0.0.1/` |
| `GET /redir/self` | `302` → `/mcp` on this host. |
| `GET /redir/loop` | `302` → itself (redirect-loop behaviour). |
| `GET /healthz` | `ok` |
| `GET /` | JSON index of endpoints. |
| `GET /__logs?token=<LOG_TOKEN>` | All logged requests as JSON. |
| `GET /__reset?token=<LOG_TOKEN>` | Clears in-memory logs and truncates `requests.log`. |

## Logging

Every request is appended as one JSON line to `requests.log` (next to
`server.js`; `/tmp/requests.log` on Vercel) and kept in memory:

```json
{"timestamp":"2026-12-14T08:20:00.000Z","method":"POST","path":"/mcp","headers":{...},"body":"..."}
```

`body` is truncated to 8 KB in the log. Headers are logged in full —
treat `requests.log` as sensitive (it may contain Authorization headers
the client sends) and do not publish it.

## Deploy to Vercel

`server.js` exports the HTTP server (`module.exports = server`) and only
calls `listen()` when run directly, so Vercel's Node runtime can use it
as a function entry. Add a `vercel.json` next to `server.js`:

```json
{
  "version": 2,
  "builds": [{ "src": "server.js", "use": "@vercel/node" }],
  "routes": [{ "src": "/(.*)", "dest": "server.js" }]
}
```

Then deploy from this directory:

```bash
vercel --prod
```

Set environment variables in the Vercel project (or `vercel env add`):

- `LOG_TOKEN` — long random string; required for `/__logs` and `/__reset`.
- `PORT` — not needed on Vercel (the platform sets it / uses the export).

Notes for serverless: in-memory logs reset on cold start, and the log
file goes to `/tmp`, so read `/__logs` promptly after each probe run and
save the output. Discovery docs derive the origin from the `Host` header
and `x-forwarded-proto`, so they point at the deployed domain
automatically.

## Test procedure (H5-1)

1. Deploy, set `LOG_TOKEN`, hit `/__reset` for a clean slate.
2. In Claude (own account), add a custom connector pointing at
   `https://<deployment>/mcp`. Complete the OAuth flow with the probe
   endpoints if prompted.
3. Invoke `probe_echo` once from Claude.
4. Read `/__logs` and record: discovery fetch order and URLs, OAuth
   registration/token request shapes, MCP handshake, any unexpected
   fetches.
5. Repeat with connector URLs / discovery variants that route through
   `/redir/*` and `/alt/.well-known/oauth-protected-resource` per the
   H5-1 probe plan, resetting logs between runs. The signal is what
   appears (or does not appear) in the log — e.g. a fetch following
   `/redir/metadata` would mean the fetcher chased a redirect toward the
   cloud metadata address.

Scope guardrails: own server, own Claude account, no third-party
targets, no real credentials anywhere in this server (all OAuth values
are fake).
