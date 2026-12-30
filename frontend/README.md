# Geo Audit frontend

The frontend sends audit requests to `/api/audit` on the same hostname that
serves the page.

## Local development

Start FastAPI on port 8000 using the [backend setup](../backend/README.md).
From the repository root, run Wrangler with FastAPI as the local origin.

```bash
npx wrangler dev --local-upstream 127.0.0.1:8000 --upstream-protocol http
```

Open <http://localhost:8787>.

## Cloudflare deployment

1. Run FastAPI on a container host using the `backend/` build context and
   Dockerfile. Configure the application's proxied Cloudflare DNS record to
   reach the FastAPI service over HTTPS.
2. Deploy the Worker as a [Workers Route][workers-route] on that hostname.
   Run the command below from the repository root and substitute your hostname.

   ```bash
   npx wrangler deploy --route 'audit.example.com/*'
   ```

The Worker serves the static frontend and forwards `POST /api/audit` and
`POST /api/mcp` to FastAPI through the DNS origin for the same hostname.
Existing Pages deployments need to move to the Workers Route to use this
configuration.

Check routing with an empty audit request.

```bash
curl -i -H 'Content-Type: application/json' -d '{}' https://audit.example.com/api/audit
```

FastAPI should return HTTP 422 with a JSON error about the missing URL.

[workers-route]: https://developers.cloudflare.com/workers/configuration/routing/routes/
