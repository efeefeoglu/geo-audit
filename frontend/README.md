# Geo Audit frontend

The `geo-audit` Worker serves the static frontend and proxies `POST /api/audit`
and `POST /api/mcp` to the FastAPI origin configured in `API_ORIGIN`. Clients
use the public frontend hostname for both endpoints.

## Local development

Start FastAPI on port 8000 using the [backend setup](../backend/README.md).
From the repository root, run:

```bash
npm ci
npx wrangler dev --var 'API_ORIGIN:http://localhost:8000'
```

Open <http://localhost:8787>.

## Deploy on Cloudflare Workers Free

1. Deploy FastAPI on a Docker host with HTTPS. Build the image using
   `backend/Dockerfile` with `backend/` as the build context and route incoming
   requests to port 8000. Set `GEO_AUDIT_MCP_API_KEY` on that host. Reuse the
   existing key to keep existing MCP clients authenticated.
2. In the Cloudflare dashboard under the `geo-audit` Worker's **Settings →
   Variables and Secrets**, set `API_ORIGIN` to the FastAPI HTTPS origin, such as
   `https://backend.example.net`. Use the backend's hostname and omit the path.
3. Redeploy the Worker using Workers Builds or run `npm ci` and
   `npx wrangler deploy` from the repository root. Keep the public hostname
   assigned to `geo-audit` under **Settings → Domains & Routes**.

Verify the public route without starting an audit:

```bash
curl -i -H 'Content-Type: application/json' -d '{}' https://geoaudit.efeefeoglu.com/api/audit
```

Expect HTTP 422 with a JSON validation error about the missing URL. Send an
MCP `initialize` request to the public hostname with the configured bearer key
and expect HTTP 200 with a JSON-RPC result. HTTP 401 indicates FastAPI rejected
the bearer key. If either route returns 502 or 503, check the Worker's
`API_ORIGIN` setting and send an empty audit request directly to that origin
to check the backend.
