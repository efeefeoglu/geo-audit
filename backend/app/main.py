import logging
from urllib.parse import urlsplit

import httpx
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware

from .auditor import run_audit
from .config import settings
from .models import AuditRequest, AuditResponse
from .reports import ReportEndpoint, report_store

app = FastAPI(title="Geo Audit API", version="1.0.0")
app.add_route("/api/mcp", ReportEndpoint())
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000"],
    allow_methods=["POST"],
    allow_headers=["Content-Type"],
)


@app.post("/api/audit", response_model=AuditResponse, response_model_by_alias=True)
async def audit(payload: AuditRequest) -> AuditResponse:
    try:
        report = await run_audit(
            str(payload.url),
            include_deep_verification=payload.include_deep_verification,
            depth=payload.depth,
            llms_link_check_mode=payload.llms_link_check_mode,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except (httpx.TimeoutException, RuntimeError) as exc:
        raise HTTPException(status_code=504, detail=str(exc)) from exc
    except httpx.HTTPStatusError as exc:
        raise HTTPException(status_code=502, detail=f"Target returned HTTP {exc.response.status_code}") from exc
    except httpx.RequestError as exc:
        raise HTTPException(status_code=502, detail="Unable to fetch the target website") from exc

    if settings.mcp_api_key.strip():
        try:
            await report_store(urlsplit(str(payload.url)).hostname, report.model_dump_json(by_alias=True))
        except (OSError, RuntimeError, httpx.HTTPError, ValueError, KeyError):
            logging.getLogger(__name__).warning("Could not save audit report")
    return report
