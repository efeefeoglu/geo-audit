# Geo Audit API

## Local development

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
playwright install chromium
uvicorn app.main:app --reload
```

Send `POST /api/audit` with `{"url":"https://example.com"}`. Interactive API documentation is available at `/docs`.

Configuration uses environment variables prefixed with `GEO_AUDIT_`, including
`GEO_AUDIT_REQUEST_TIMEOUT_SECONDS`, `GEO_AUDIT_BROWSER_TIMEOUT_MS`, and
`GEO_AUDIT_MAX_RESPONSE_BYTES`.

The `javascript.rendering_available` response field indicates whether the
JavaScript rendering check ran. A value of `false` is a partial-audit warning,
not a failure of the entire request. In that case, rendered-only measurements
are `null`, and the other audit sections remain valid.

## Container

```bash
docker build -t geo-audit-api .
docker run --rm -p 8000:8000 geo-audit-api
```

## Saved reports over MCP

Set `GEO_AUDIT_MCP_API_KEY` to a long random secret on the server. Leave it unset to disable saving and MCP access. Keep the key out of frontend code.

On Vercel, set `GEO_AUDIT_REDIS_REST_URL` and `GEO_AUDIT_REDIS_REST_TOKEN` to an Upstash Redis HTTPS REST endpoint and write-capable token. Redeploy after setting these variables. Locally, omitting both uses `.geo-reports/` under the working directory (override with `GEO_AUDIT_REPORT_DIR`). Keep this directory private and outside the web root.

Connect a Streamable HTTP client to `/api/mcp` with `Authorization: Bearer <key>`. Call `get_report` with `{"domain":"example.com"}`. The MCP result contains the full audit JSON in `structuredContent`. Missing or invalid names return tool errors without starting a crawl.

Each successful public `/api/audit` request can replace the saved report for the requested hostname, including requests for different paths or audit depths. Subdomains are separate. Reports persist until replaced or deleted. Anyone with the key can retrieve any saved report, including URLs and query strings. Storage failures are logged and leave the interactive audit available.
