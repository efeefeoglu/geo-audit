import asyncio
import hashlib
import hmac
import json
import os
import re
from pathlib import Path
from tempfile import NamedTemporaryFile

import httpx
from mcp.server.fastmcp import FastMCP
from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from .config import settings


def hostname(domain: str) -> str:
    name = domain.strip().removesuffix(".").lower()
    if len(name) > 253 or not re.fullmatch(
        r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", name
    ):
        raise ValueError("Expected a domain such as example.com")
    return name


def local_report(key: str, data: str | None) -> str | None:
    directory = Path(settings.report_dir)
    path = directory / (hashlib.sha256(key.encode()).hexdigest() + ".json")
    if data is None:
        try:
            return path.read_text(encoding="utf8")
        except FileNotFoundError:
            return None
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    with NamedTemporaryFile(dir=directory, mode="w", encoding="utf8", delete=False) as temp:
        temp.write(data)
    os.replace(temp.name, path)
    return None


async def report_store(domain: str, data: str | None = None) -> str | None:
    key = "geo:report:" + hostname(domain)
    url, token = settings.redis_rest_url, settings.redis_rest_token
    if not (url or token or os.getenv("VERCEL")):
        return await asyncio.to_thread(local_report, key, data)
    if not url.startswith("https://") or not token:
        raise RuntimeError("Configure Redis REST storage")
    command = ["GET", key] if data is None else ["SET", key, data]
    async with httpx.AsyncClient(timeout=5) as client:
        response = await client.post(url, headers={"Authorization": f"Bearer {token}"}, json=command)
        response.raise_for_status()
        return response.json()["result"]


async def get_report(domain: str) -> dict[str, object]:
    """Read the latest saved Geo Audit report for an exact hostname, e.g. example.com."""
    name = hostname(domain)
    try:
        data = await report_store(name)
    except (OSError, RuntimeError, httpx.HTTPError, ValueError, KeyError):
        raise RuntimeError("Report storage unavailable") from None
    if data is None:
        raise ValueError("No saved report for this domain")
    return json.loads(data)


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
