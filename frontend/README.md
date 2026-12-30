# Geo Audit frontend

A dependency-free frontend for the Geo Audit API.

## Local development

Start the backend on port 8000, then serve this directory on port 3000:

```bash
cd frontend
python -m http.server 3000
```

Open <http://localhost:3000>. The API base URL is configured by the
`geo-audit-api-url` meta tag in `index.html`. It defaults to `/`, so requests
are sent to the same origin that serves the frontend. To use a backend on a
different origin during local development, change the tag to that backend's
URL (for example, `http://localhost:8000`).

## Cloudflare deployment

Keep the API meta tag set to `/`. Cloudflare forwards POST requests for
`/api/audit` and `/api/mcp` to a separate FastAPI service. Cloudflare does
not apply the rewrites in `vercel.json`.

1. Run the backend on a container host using `backend/` as the build context
   and its Dockerfile. Expose port 8000 through HTTPS. An existing FastAPI
   deployment also works.
2. Set the Cloudflare runtime variable `API_ORIGIN` to the backend's HTTPS
   origin, such as `https://api.example.com`. Omit paths and use a hostname
   distinct from the frontend. Configure preview and production separately.
3. Choose the appropriate deployment method.
   - **Pages** — Use the repository root, no build command and `frontend`
     as the output directory. Redeploy via Git so Pages includes the
     root-level `functions/` directory.
   - **Workers** — Use the correct project name in `cloudflare/wrangler.jsonc`.
     Run `npx wrangler deploy -c cloudflare/wrangler.jsonc` from the repo root.
     Set the origin with `npx wrangler secret put API_ORIGIN -c cloudflare/wrangler.jsonc`
     so it persists across deployments.

Check routing without starting an audit by sending an empty JSON object
to both origins, substituting each hostname below.

```bash
curl -i -H 'Content-Type: application/json' -d '{}' https://site.example.com/api/audit
```

Expect HTTP 422 with a JSON error about the missing URL. An HTML 404 on
the frontend indicates the proxy did not handle the request. A JSON 503
from the proxy indicates missing or invalid configuration.

## Vercel deployment

Deploy the repository root as the Vercel project root. The root-level
`vercel.json` maps `/` and the frontend's root-relative asset requests to the
static files in this directory, and maps `/api/*` to the FastAPI serverless
entry point in `api/index.py`. Without the frontend rewrites, Vercel looks for
an `index.html` at the repository root and the homepage returns 404.

The frontend calls `/api/audit` on the deployment's root domain rather than a
localhost address.
