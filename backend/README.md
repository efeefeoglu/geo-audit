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

## On-demand audits over MCP

Set `GEO_AUDIT_MCP_API_KEY` to a long random secret on the server. Leave it unset to disable MCP access. Keep the key out of frontend code.

Connect a Streamable HTTP client to `/api/mcp` with `Authorization: Bearer <key>`. Call `get_report` with `{"domain":"example.com"}`. Every call runs a new standard audit of `https://example.com/` and returns the full audit JSON in `structuredContent`. Allow time for the audit to complete. No report storage is required.
