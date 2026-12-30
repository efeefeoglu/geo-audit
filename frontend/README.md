# Geo Audit frontend

The `geo-audit` Worker serves the static frontend. It sends `POST /api/audit`
and `POST /api/mcp` to the FastAPI container attached to the same Worker.
Both endpoints use the public hostname that serves the page.

## Local development

From the repository root, with Docker running:

```bash
npm ci
npx wrangler dev
```

Open <http://localhost:8787>. Wrangler builds the FastAPI container using
`backend/Dockerfile`.

## Cloudflare deployment

Use an account with [Cloudflare Containers][containers] enabled and Docker
running on the machine that deploys. From the repository root:

```bash
npm ci
npx wrangler deploy
```

The Worker builds and attaches the FastAPI image on port 8000. The existing
`GEO_AUDIT_MCP_API_KEY` Secrets Store binding is passed to FastAPI at container
startup. After rotating the key, restart the container so it receives the new
value. Keep the public hostname assigned to `geo-audit` under **Settings →
Domains & Routes**.

Verify that the Worker reaches FastAPI without starting an audit:

```bash
curl -i -H 'Content-Type: application/json' -d '{}' https://geoaudit.efeefeoglu.com/api/audit
```

Expect HTTP 422 with a JSON validation error about the missing URL. Send an
MCP `initialize` request with the configured bearer key and expect HTTP 200
with a JSON-RPC result. HTTP 401 indicates the request reached FastAPI but the
key was rejected. If either route returns 502 or 503, check the container
provisioning status and Worker logs.

[containers]: https://developers.cloudflare.com/containers/get-started/
