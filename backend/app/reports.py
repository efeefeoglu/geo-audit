import hmac
import re

import httpx
from mcp.server.fastmcp import FastMCP
from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from .auditor import run_audit
from .config import settings


def hostname(domain: str) -> str:
    name = domain.strip().removesuffix(".").lower()
    if len(name) > 253 or not re.fullmatch(
        r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", name
    ):
        raise ValueError("Expected a domain such as example.com")
    return name


async def get_report(
    domain: str,
    sample_pages: bool = False,
    max_sample_pages: int | None = None,
) -> dict[str, object]:
    """Run a fresh Geo Audit on the HTTPS root of a domain such as example.com.

    Set ``sample_pages=True`` to include bounded multi-page template sampling of
    inner routes discovered from sitemaps and ``llms.txt``.
    """
    name = hostname(domain)
    try:
        if sample_pages or max_sample_pages is not None:
            report = await run_audit(
                f"https://{name}/",
                sample_pages=sample_pages,
                max_sample_pages=max_sample_pages,
            )
        else:
            report = await run_audit(f"https://{name}/")
    except httpx.TimeoutException:
        raise RuntimeError("Audit timed out") from None
    except (httpx.HTTPError, RuntimeError, ValueError):
        raise RuntimeError("Unable to audit this domain") from None
    return report.model_dump(mode="json", by_alias=True)


class ReportEndpoint:
    async def __call__(self, scope, receive, send):
        request = Request(scope)
        key = settings.mcp_api_key
        if not key.strip():
            response = JSONResponse({"error": "MCP disabled"}, status_code=503)
        elif not hmac.compare_digest(
            request.headers.get("authorization", "").encode(), f"Bearer {key}".encode()
        ):
            response = JSONResponse({"error": "Unauthorized"}, 401, headers={"WWW-Authenticate": "Bearer"})
        elif request.method != "POST":
            response = Response(status_code=405, headers={"Allow": "POST"})
        else:
            # A serverless invocation may have no persistent ASGI lifespan.
            server = FastMCP("Geo Audit", stateless_http=True, json_response=True,
                             streamable_http_path="/api/mcp", host="0.0.0.0")
            server.tool()(get_report)
            transport = server.streamable_http_app()
            async with server.session_manager.run():
                await transport(scope, receive, send)
            return
        await response(scope, receive, send)
