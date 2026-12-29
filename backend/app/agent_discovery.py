"""Agent and API discovery manifest probing and schema validation.

Probes well-known machine-readable discovery endpoints:
- A2A Agent Card: ``/.well-known/agent-card.json`` (legacy fallback ``/.well-known/agent.json``)
- RFC 9727 API Catalog: ``/.well-known/api-catalog`` (``application/linkset+json``)
- RFC 9728 OAuth 2.0 Protected Resource Metadata: ``/.well-known/oauth-protected-resource``
- MCP Server Card: ``/.well-known/mcp/server-card.json``

Also extracts RFC 8288 HTTP ``Link`` API relations (``api-catalog``, ``service-desc``,
``service-doc``, ``status``) and optionally verifies advertised ``api-catalog`` and
``service-desc`` target URLs during deep audits within ``deep_audit_budget_seconds``.
"""

from __future__ import annotations

import asyncio
import json
import time
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from typing import Any, Literal
from urllib.parse import urljoin, urlsplit

import httpx

from .config import Settings, settings
from .http_links import parse_link_headers
from .models import (
    AgentCardReport,
    AgentDiscoveryReport,
    AgentLinkRelation,
    ApiCatalogReport,
    MCPServerCardReport,
    OAuthProtectedResourceReport,
    ValidationFinding,
)
from .security import validate_public_url

UrlValidator = Callable[[str], Awaitable[None]]

AGENT_CARD_PATH = ".well-known/agent-card.json"
LEGACY_AGENT_CARD_PATH = ".well-known/agent.json"
API_CATALOG_PATH = ".well-known/api-catalog"
OAUTH_PROTECTED_RESOURCE_PATH = ".well-known/oauth-protected-resource"
MCP_SERVER_CARD_PATH = ".well-known/mcp/server-card.json"

API_LINK_RELATIONS = ("api-catalog", "service-desc", "service-doc", "status")
API_CATALOG_RELATIONS = ("service-desc", "service-doc", "status")
DEEP_VERIFIABLE_RELATIONS = frozenset({"api-catalog", "service-desc"})
ABSENT_STATUS_CODES = frozenset({404, 410})
ACCESS_DENIED_STATUS_CODES = frozenset({401, 403})


@dataclass
class _ManifestFetchResult:
    requested_url: str
    final_url: str | None = None
    status_code: int | None = None
    content_type: str | None = None
    text: str = ""
    byte_length: int | None = None
    truncated: bool = False
    ssrf_blocked: bool = False
    redirect_error: str | None = None
    error: str | None = None


def _normalize_media_type(content_type: str | None) -> str | None:
    if not content_type:
        return None
    media_type = content_type.split(";", 1)[0].strip().lower()
    return media_type or None


def _is_valid_http_url(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    cleaned = value.strip()
    if not cleaned:
        return False
    try:
        parsed = urlsplit(cleaned)
    except ValueError:
        return False
    return parsed.scheme.lower() in {"http", "https"} and bool(parsed.netloc)


def _resolve_href(href: Any, base_url: str) -> str | None:
    if not isinstance(href, str):
        return None
    cleaned = href.strip()
    if not cleaned or any(ch.isspace() or ord(ch) < 32 for ch in cleaned):
        return None
    try:
        resolved = urljoin(base_url, cleaned)
        parsed = urlsplit(resolved)
    except ValueError:
        return None
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.netloc:
        return None
    return resolved


def _parse_json_object(text: str) -> tuple[dict[str, Any] | None, str | None]:
    stripped = text.lstrip("\ufeff").strip()
    if not stripped:
        return None, "Manifest body is empty."
    try:
        parsed = json.loads(stripped)
    except (json.JSONDecodeError, TypeError, ValueError) as exc:
        return None, f"Invalid JSON syntax: {exc}"
    if not isinstance(parsed, dict):
        return None, "Manifest JSON root must be a JSON object."
    return parsed, None


async def _fetch_bounded_manifest(
    client: httpx.AsyncClient,
    url: str,
    *,
    validate_url: UrlValidator,
    max_bytes: int,
    max_redirects: int,
    accept: str | None = None,
    read_body: bool = True,
) -> _ManifestFetchResult:
    """Fetch a manifest or link target using streaming reads and per-hop SSRF validation."""
    try:
        await validate_url(url)
    except ValueError as exc:
        return _ManifestFetchResult(
            requested_url=url,
            ssrf_blocked=True,
            error=str(exc),
        )

    headers = {"Accept": accept} if accept else None
    current_url = url
    visited: set[str] = {current_url}
    redirects = 0

    try:
        while True:
            request_kwargs: dict[str, Any] = {"follow_redirects": False}
            if headers:
                request_kwargs["headers"] = headers

            async with client.stream("GET", current_url, **request_kwargs) as response:
                if response.is_redirect:
                    location = response.headers.get("location")
                    if not location:
                        return _ManifestFetchResult(
                            requested_url=url,
                            final_url=str(response.url),
                            status_code=int(response.status_code),
                            content_type=_normalize_media_type(response.headers.get("content-type")),
                            redirect_error="Redirect response missing Location header.",
                        )
                    redirects += 1
                    if redirects > max_redirects:
                        return _ManifestFetchResult(
                            requested_url=url,
                            final_url=str(response.url),
                            status_code=int(response.status_code),
                            redirect_error=f"Exceeded maximum redirects ({max_redirects}).",
                        )
                    next_url = urljoin(str(response.url), location)
                    if next_url in visited:
                        return _ManifestFetchResult(
                            requested_url=url,
                            final_url=next_url,
                            status_code=int(response.status_code),
                            redirect_error="Redirect loop detected.",
                        )
                    try:
                        await validate_url(next_url)
                    except ValueError as exc:
                        return _ManifestFetchResult(
                            requested_url=url,
                            final_url=next_url,
                            ssrf_blocked=True,
                            error=str(exc),
                        )
                    visited.add(next_url)
                    current_url = next_url
                    continue

                status_code = int(response.status_code)
                final_url = str(response.url)
                content_type = _normalize_media_type(response.headers.get("content-type"))

                if not read_body or not (200 <= status_code < 300):
                    return _ManifestFetchResult(
                        requested_url=url,
                        final_url=final_url,
                        status_code=status_code,
                        content_type=content_type,
                    )

                buf = bytearray()
                truncated = False
                async for chunk in response.aiter_bytes():
                    if not chunk:
                        continue
                    remaining = max_bytes - len(buf)
                    if len(chunk) > remaining:
                        if remaining > 0:
                            buf.extend(chunk[:remaining])
                        truncated = True
                        break
                    buf.extend(chunk)

                byte_length = len(buf)
                if truncated:
                    content_length_hdr = response.headers.get("content-length")
                    if content_length_hdr and content_length_hdr.isdigit():
                        declared_len = int(content_length_hdr)
                        if declared_len > byte_length:
                            byte_length = declared_len
                    else:
                        byte_length = max_bytes + 1

                text = "" if truncated else bytes(buf).decode(response.encoding or "utf-8", errors="replace")
                return _ManifestFetchResult(
                    requested_url=url,
                    final_url=final_url,
                    status_code=status_code,
                    content_type=content_type,
                    text=text,
                    byte_length=byte_length,
                    truncated=truncated,
                )
    except (httpx.TimeoutException, asyncio.TimeoutError):
        return _ManifestFetchResult(
            requested_url=url,
            final_url=current_url if current_url != url else None,
            error="Request timed out.",
        )
    except httpx.HTTPError as exc:
        return _ManifestFetchResult(
            requested_url=url,
            final_url=current_url if current_url != url else None,
            error=str(exc) or "HTTP request failed.",
        )


def _handle_non_2xx_fetch(
    fetch: _ManifestFetchResult,
    *,
    code_prefix: str,
    label: str,
    canonical_url: str,
) -> tuple[bool, list[ValidationFinding], str | None]:
    """Build (passed, findings, error) for a non-2xx or failed manifest fetch."""
    target = fetch.final_url or canonical_url
    if fetch.ssrf_blocked:
        msg = f"{label} probe blocked by SSRF policy: {fetch.error}"
        return (
            False,
            [ValidationFinding(code=f"{code_prefix}_ssrf_blocked", severity="error", message=msg, target=target)],
            fetch.error,
        )
    if fetch.redirect_error:
        msg = f"{label} probe failed during redirects: {fetch.redirect_error}"
        return (
            False,
            [ValidationFinding(code=f"{code_prefix}_redirect_error", severity="error", message=msg, target=target)],
            fetch.redirect_error,
        )
    if fetch.error:
        msg = f"{label} probe failed: {fetch.error}"
        return (
            False,
            [ValidationFinding(code=f"{code_prefix}_unreachable", severity="error", message=msg, target=target)],
            fetch.error,
        )
    if fetch.status_code in ABSENT_STATUS_CODES:
        msg = f"{label} not found at {canonical_url} (HTTP {fetch.status_code})."
        return (
            True,
            [ValidationFinding(code=f"{code_prefix}_missing", severity="info", message=msg, target=canonical_url)],
            None,
        )
    if fetch.status_code in ACCESS_DENIED_STATUS_CODES:
        msg = f"{label} at {target} returned HTTP {fetch.status_code} (access restricted)."
        return (
            True,
            [ValidationFinding(code=f"{code_prefix}_access_denied", severity="warning", message=msg, target=target)],
            f"HTTP {fetch.status_code}",
        )
    msg = f"{label} at {target} returned unexpected HTTP {fetch.status_code}."
    return (
        False,
        [ValidationFinding(code=f"{code_prefix}_http_error", severity="error", message=msg, target=target)],
        f"HTTP {fetch.status_code}",
    )


def validate_agent_card(
    fetch: _ManifestFetchResult,
    *,
    canonical_url: str,
    legacy_fallback_used: bool = False,
) -> AgentCardReport:
    """Validate an A2A Agent Card manifest."""
    if (
        fetch.ssrf_blocked
        or fetch.redirect_error
        or fetch.error
        or fetch.status_code is None
        or not (200 <= fetch.status_code < 300)
    ):
        passed, findings, error = _handle_non_2xx_fetch(
            fetch,
            code_prefix="agent_card",
            label="A2A Agent Card",
            canonical_url=canonical_url,
        )
        return AgentCardReport(
            url=canonical_url,
            final_url=fetch.final_url,
            found=False,
            status_code=fetch.status_code,
            content_type=fetch.content_type,
            legacy_fallback_used=legacy_fallback_used,
            passed=passed,
            findings=findings,
            error=error,
        )

    target = fetch.final_url or fetch.requested_url
    findings: list[ValidationFinding] = []
    if legacy_fallback_used:
        findings.append(
            ValidationFinding(
                code="agent_card_legacy_path",
                severity="info",
                message=(
                    "A2A Agent Card was served from legacy path /.well-known/agent.json; "
                    "consider publishing at /.well-known/agent-card.json."
                ),
                target=target,
            )
        )

    valid_media_type = fetch.content_type == "application/json"
    if not valid_media_type:
        findings.append(
            ValidationFinding(
                code="agent_card_invalid_media_type",
                severity="error",
                message=(
                    f"A2A Agent Card returned Content-Type '{fetch.content_type or 'unknown'}' "
                    "instead of 'application/json'."
                ),
                target=target,
            )
        )

    if fetch.truncated:
        msg = "A2A Agent Card exceeded max_agent_manifest_bytes and was truncated."
        findings.append(
            ValidationFinding(
                code="agent_card_truncated",
                severity="error",
                message=msg,
                target=target,
            )
        )
        return AgentCardReport(
            url=fetch.requested_url,
            final_url=fetch.final_url,
            found=True,
            status_code=fetch.status_code,
            content_type=fetch.content_type,
            valid_media_type=valid_media_type,
            valid_json=False,
            valid_schema=False,
            byte_length=fetch.byte_length,
            truncated=True,
            legacy_fallback_used=legacy_fallback_used,
            passed=False,
            findings=findings,
            error=msg,
        )

    data, json_error = _parse_json_object(fetch.text)
    if data is None:
        findings.append(
            ValidationFinding(
                code="agent_card_invalid_json",
                severity="error",
                message=f"A2A Agent Card is not valid JSON: {json_error}",
                target=target,
            )
        )
        return AgentCardReport(
            url=fetch.requested_url,
            final_url=fetch.final_url,
            found=True,
            status_code=fetch.status_code,
            content_type=fetch.content_type,
            valid_media_type=valid_media_type,
            valid_json=False,
            valid_schema=False,
            byte_length=fetch.byte_length,
            truncated=False,
            legacy_fallback_used=legacy_fallback_used,
            passed=False,
            findings=findings,
            error=json_error,
        )

    schema_errors: list[str] = []

    raw_name = data.get("name")
    name = raw_name.strip() if isinstance(raw_name, str) and raw_name.strip() else None
    if not name:
        schema_errors.append("Missing required non-empty string field 'name'.")

    raw_url = data.get("url")
    agent_url = raw_url.strip() if _is_valid_http_url(raw_url) else None
    if not agent_url:
        schema_errors.append("Missing or invalid required HTTP(S) URL field 'url'.")

    raw_version = data.get("version")
    version = raw_version.strip() if isinstance(raw_version, str) and raw_version.strip() else None

    capabilities: list[str] = []
    has_capabilities = False
    raw_capabilities = data.get("capabilities")
    if isinstance(raw_capabilities, dict):
        if raw_capabilities:
            has_capabilities = True
            for key, val in raw_capabilities.items():
                if isinstance(key, str) and key.strip():
                    if val is True or (not isinstance(val, bool) and val):
                        capabilities.append(key.strip())
    elif isinstance(raw_capabilities, list):
        valid_caps = [item.strip() for item in raw_capabilities if isinstance(item, str) and item.strip()]
        if valid_caps:
            has_capabilities = True
            capabilities.extend(valid_caps)
    elif raw_capabilities is not None:
        schema_errors.append("Field 'capabilities' must be an object or array when present.")

    skills: list[str] = []
    has_skills = False
    raw_skills = data.get("skills")
    if isinstance(raw_skills, list):
        for item in raw_skills:
            if isinstance(item, dict):
                label = item.get("name") or item.get("id")
                if isinstance(label, str) and label.strip():
                    skills.append(label.strip())
                    has_skills = True
            elif isinstance(item, str) and item.strip():
                skills.append(item.strip())
                has_skills = True
    elif raw_skills is not None:
        schema_errors.append("Field 'skills' must be an array when present.")

    if not has_capabilities and not has_skills:
        schema_errors.append("Agent Card must declare at least one of 'capabilities' or 'skills'.")

    for err in schema_errors:
        findings.append(
            ValidationFinding(
                code="agent_card_invalid_schema",
                severity="error",
                message=f"A2A Agent Card schema error: {err}",
                target=target,
            )
        )

    valid_schema = not schema_errors
    passed = valid_media_type and valid_schema
    return AgentCardReport(
        url=fetch.requested_url,
        final_url=fetch.final_url,
        found=True,
        status_code=fetch.status_code,
        content_type=fetch.content_type,
        valid_media_type=valid_media_type,
        valid_json=True,
        valid_schema=valid_schema,
        byte_length=fetch.byte_length,
        truncated=False,
        legacy_fallback_used=legacy_fallback_used,
        name=name,
        agent_url=agent_url,
        version=version,
        capabilities=capabilities,
        skills=skills,
        passed=passed,
        findings=findings,
        error=schema_errors[0] if schema_errors else None,
    )


def validate_api_catalog(
    fetch: _ManifestFetchResult,
    *,
    canonical_url: str,
) -> ApiCatalogReport:
    """Validate an RFC 9727 API Catalog manifest (application/linkset+json)."""
    if (
        fetch.ssrf_blocked
        or fetch.redirect_error
        or fetch.error
        or fetch.status_code is None
        or not (200 <= fetch.status_code < 300)
    ):
        passed, findings, error = _handle_non_2xx_fetch(
            fetch,
            code_prefix="api_catalog",
            label="RFC 9727 API Catalog",
            canonical_url=canonical_url,
        )
        return ApiCatalogReport(
            url=canonical_url,
            final_url=fetch.final_url,
            found=False,
            status_code=fetch.status_code,
            content_type=fetch.content_type,
            passed=passed,
            findings=findings,
            error=error,
        )

    target = fetch.final_url or fetch.requested_url
    findings: list[ValidationFinding] = []

    valid_media_type = fetch.content_type == "application/linkset+json"
    if not valid_media_type:
        findings.append(
            ValidationFinding(
                code="api_catalog_invalid_media_type",
                severity="error",
                message=(
                    f"RFC 9727 API Catalog returned Content-Type '{fetch.content_type or 'unknown'}' "
                    "instead of 'application/linkset+json'."
                ),
                target=target,
            )
        )

    if fetch.truncated:
        msg = "RFC 9727 API Catalog exceeded max_agent_manifest_bytes and was truncated."
        findings.append(
            ValidationFinding(
                code="api_catalog_truncated",
                severity="error",
                message=msg,
                target=target,
            )
        )
        return ApiCatalogReport(
            url=canonical_url,
            final_url=fetch.final_url,
            found=True,
            status_code=fetch.status_code,
            content_type=fetch.content_type,
            valid_media_type=valid_media_type,
            valid_json=False,
            valid_schema=False,
            byte_length=fetch.byte_length,
            truncated=True,
            passed=False,
            findings=findings,
            error=msg,
        )

    data, json_error = _parse_json_object(fetch.text)
    if data is None:
        findings.append(
            ValidationFinding(
                code="api_catalog_invalid_json",
                severity="error",
                message=f"RFC 9727 API Catalog is not valid JSON: {json_error}",
                target=target,
            )
        )
        return ApiCatalogReport(
            url=canonical_url,
            final_url=fetch.final_url,
            found=True,
            status_code=fetch.status_code,
            content_type=fetch.content_type,
            valid_media_type=valid_media_type,
            valid_json=False,
            valid_schema=False,
            byte_length=fetch.byte_length,
            truncated=False,
            passed=False,
            findings=findings,
            error=json_error,
        )

    schema_errors: list[str] = []
    anchors: list[str] = []
    relations: list[AgentLinkRelation] = []
    seen_relations: set[tuple[str, str]] = set()

    linkset = data.get("linkset")
    if not isinstance(linkset, list) or not linkset:
        schema_errors.append("RFC 9727 API Catalog must contain a non-empty 'linkset' array.")
        linkset_count = 0
    else:
        linkset_count = len(linkset)
        for idx, item in enumerate(linkset):
            if not isinstance(item, dict):
                schema_errors.append(f"linkset[{idx}] must be a JSON object.")
                continue
            raw_anchor = item.get("anchor")
            if not isinstance(raw_anchor, str) or not raw_anchor.strip():
                schema_errors.append(f"linkset[{idx}] is missing a non-empty 'anchor' URI.")
                anchor_base = target
            else:
                anchor = raw_anchor.strip()
                anchors.append(anchor)
                anchor_base = _resolve_href(anchor, target) or target

            for rel in API_LINK_RELATIONS:
                if rel not in item:
                    continue
                entries = item[rel]
                if not isinstance(entries, list) or not entries:
                    schema_errors.append(f"linkset[{idx}]['{rel}'] must be a non-empty array of link objects.")
                    continue
                for entry in entries:
                    if not isinstance(entry, dict):
                        schema_errors.append(f"linkset[{idx}]['{rel}'] entries must be JSON objects.")
                        continue
                    resolved = _resolve_href(entry.get("href"), anchor_base)
                    if not resolved:
                        schema_errors.append(f"linkset[{idx}]['{rel}'] entry has missing or invalid 'href'.")
                        continue
                    key = (rel, resolved)
                    if key in seen_relations:
                        continue
                    seen_relations.add(key)
                    raw_type = entry.get("type")
                    raw_title = entry.get("title")
                    relations.append(
                        AgentLinkRelation(
                            rel=rel,
                            url=resolved,
                            type=raw_type.strip() if isinstance(raw_type, str) and raw_type.strip() else None,
                            title=raw_title.strip() if isinstance(raw_title, str) and raw_title.strip() else None,
                            source="api_catalog",
                        )
                    )

        if not any(r.rel in API_CATALOG_RELATIONS for r in relations):
            schema_errors.append(
                "API Catalog linkset does not declare any API relations ('service-desc', 'service-doc', or 'status')."
            )

    for err in schema_errors:
        findings.append(
            ValidationFinding(
                code="api_catalog_invalid_schema",
                severity="error",
                message=f"RFC 9727 API Catalog schema error: {err}",
                target=target,
            )
        )

    valid_schema = not schema_errors
    passed = valid_media_type and valid_schema
    return ApiCatalogReport(
        url=canonical_url,
        final_url=fetch.final_url,
        found=True,
        status_code=fetch.status_code,
        content_type=fetch.content_type,
        valid_media_type=valid_media_type,
        valid_json=True,
        valid_schema=valid_schema,
        byte_length=fetch.byte_length,
        truncated=False,
        linkset_count=linkset_count,
        anchors=anchors,
        relations=relations,
        passed=passed,
        findings=findings,
        error=schema_errors[0] if schema_errors else None,
    )


def validate_oauth_protected_resource(
    fetch: _ManifestFetchResult,
    *,
    canonical_url: str,
) -> OAuthProtectedResourceReport:
    """Validate an RFC 9728 OAuth 2.0 Protected Resource Metadata document."""
    if (
        fetch.ssrf_blocked
        or fetch.redirect_error
        or fetch.error
        or fetch.status_code is None
        or not (200 <= fetch.status_code < 300)
    ):
        passed, findings, error = _handle_non_2xx_fetch(
            fetch,
            code_prefix="oauth_protected_resource",
            label="RFC 9728 OAuth Protected Resource Metadata",
            canonical_url=canonical_url,
        )
        return OAuthProtectedResourceReport(
            url=canonical_url,
            final_url=fetch.final_url,
            found=False,
            status_code=fetch.status_code,
            content_type=fetch.content_type,
            passed=passed,
            findings=findings,
            error=error,
        )

    target = fetch.final_url or fetch.requested_url
    findings: list[ValidationFinding] = []

    valid_media_type = fetch.content_type == "application/json"
    if not valid_media_type:
        findings.append(
            ValidationFinding(
                code="oauth_protected_resource_invalid_media_type",
                severity="error",
                message=(
                    f"RFC 9728 OAuth Protected Resource Metadata returned Content-Type "
                    f"'{fetch.content_type or 'unknown'}' instead of 'application/json'."
                ),
                target=target,
            )
        )

    if fetch.truncated:
        msg = "RFC 9728 OAuth Protected Resource Metadata exceeded max_agent_manifest_bytes and was truncated."
        findings.append(
            ValidationFinding(
                code="oauth_protected_resource_truncated",
                severity="error",
                message=msg,
                target=target,
            )
        )
        return OAuthProtectedResourceReport(
            url=canonical_url,
            final_url=fetch.final_url,
            found=True,
            status_code=fetch.status_code,
            content_type=fetch.content_type,
            valid_media_type=valid_media_type,
            valid_json=False,
            valid_schema=False,
            byte_length=fetch.byte_length,
            truncated=True,
            passed=False,
            findings=findings,
            error=msg,
        )

    data, json_error = _parse_json_object(fetch.text)
    if data is None:
        findings.append(
            ValidationFinding(
                code="oauth_protected_resource_invalid_json",
                severity="error",
                message=f"RFC 9728 OAuth Protected Resource Metadata is not valid JSON: {json_error}",
                target=target,
            )
        )
        return OAuthProtectedResourceReport(
            url=canonical_url,
            final_url=fetch.final_url,
            found=True,
            status_code=fetch.status_code,
            content_type=fetch.content_type,
            valid_media_type=valid_media_type,
            valid_json=False,
            valid_schema=False,
            byte_length=fetch.byte_length,
            truncated=False,
            passed=False,
            findings=findings,
            error=json_error,
        )

    schema_errors: list[str] = []

    raw_resource = data.get("resource")
    resource = raw_resource.strip() if _is_valid_http_url(raw_resource) else None
    if not resource:
        schema_errors.append("Missing or invalid required HTTP(S) URI field 'resource'.")

    raw_auth_servers = data.get("authorization_servers")
    authorization_servers: list[str] = []
    if not isinstance(raw_auth_servers, list) or not raw_auth_servers:
        schema_errors.append("Missing or empty required array field 'authorization_servers'.")
    else:
        for idx, server in enumerate(raw_auth_servers):
            if _is_valid_http_url(server):
                authorization_servers.append(server.strip())
            else:
                schema_errors.append(f"authorization_servers[{idx}] is not a valid HTTP(S) URL.")

    raw_scopes = data.get("scopes_supported")
    scopes_supported = (
        [s.strip() for s in raw_scopes if isinstance(s, str) and s.strip()]
        if isinstance(raw_scopes, list)
        else []
    )
    raw_bearer = data.get("bearer_methods_supported")
    bearer_methods_supported = (
        [b.strip() for b in raw_bearer if isinstance(b, str) and b.strip()]
        if isinstance(raw_bearer, list)
        else []
    )

    for err in schema_errors:
        findings.append(
            ValidationFinding(
                code="oauth_protected_resource_invalid_schema",
                severity="error",
                message=f"RFC 9728 OAuth Protected Resource schema error: {err}",
                target=target,
            )
        )

    valid_schema = not schema_errors
    passed = valid_media_type and valid_schema
    return OAuthProtectedResourceReport(
        url=canonical_url,
        final_url=fetch.final_url,
        found=True,
        status_code=fetch.status_code,
        content_type=fetch.content_type,
        valid_media_type=valid_media_type,
        valid_json=True,
        valid_schema=valid_schema,
        byte_length=fetch.byte_length,
        truncated=False,
        resource=resource,
        authorization_servers=authorization_servers,
        scopes_supported=scopes_supported,
        bearer_methods_supported=bearer_methods_supported,
        passed=passed,
        findings=findings,
        error=schema_errors[0] if schema_errors else None,
    )


def validate_mcp_server_card(
    fetch: _ManifestFetchResult,
    *,
    canonical_url: str,
) -> MCPServerCardReport:
    """Validate an MCP Server Card manifest (/.well-known/mcp/server-card.json)."""
    if (
        fetch.ssrf_blocked
        or fetch.redirect_error
        or fetch.error
        or fetch.status_code is None
        or not (200 <= fetch.status_code < 300)
    ):
        passed, findings, error = _handle_non_2xx_fetch(
            fetch,
            code_prefix="mcp_server_card",
            label="MCP Server Card",
            canonical_url=canonical_url,
        )
        return MCPServerCardReport(
            url=canonical_url,
            final_url=fetch.final_url,
            found=False,
            status_code=fetch.status_code,
            content_type=fetch.content_type,
            passed=passed,
            findings=findings,
            error=error,
        )

    target = fetch.final_url or fetch.requested_url
    findings: list[ValidationFinding] = []

    valid_media_type = fetch.content_type == "application/json"
    if not valid_media_type:
        findings.append(
            ValidationFinding(
                code="mcp_server_card_invalid_media_type",
                severity="error",
                message=(
                    f"MCP Server Card returned Content-Type '{fetch.content_type or 'unknown'}' "
                    "instead of 'application/json'."
                ),
                target=target,
            )
        )

    if fetch.truncated:
        msg = "MCP Server Card exceeded max_agent_manifest_bytes and was truncated."
        findings.append(
            ValidationFinding(
                code="mcp_server_card_truncated",
                severity="error",
                message=msg,
                target=target,
            )
        )
        return MCPServerCardReport(
            url=canonical_url,
            final_url=fetch.final_url,
            found=True,
            status_code=fetch.status_code,
            content_type=fetch.content_type,
            valid_media_type=valid_media_type,
            valid_json=False,
            valid_schema=False,
            byte_length=fetch.byte_length,
            truncated=True,
            passed=False,
            findings=findings,
            error=msg,
        )

    data, json_error = _parse_json_object(fetch.text)
    if data is None:
        findings.append(
            ValidationFinding(
                code="mcp_server_card_invalid_json",
                severity="error",
                message=f"MCP Server Card is not valid JSON: {json_error}",
                target=target,
            )
        )
        return MCPServerCardReport(
            url=canonical_url,
            final_url=fetch.final_url,
            found=True,
            status_code=fetch.status_code,
            content_type=fetch.content_type,
            valid_media_type=valid_media_type,
            valid_json=False,
            valid_schema=False,
            byte_length=fetch.byte_length,
            truncated=False,
            passed=False,
            findings=findings,
            error=json_error,
        )

    schema_errors: list[str] = []
    server_info = data.get("serverInfo") if isinstance(data.get("serverInfo"), dict) else {}

    raw_name = data.get("name") or server_info.get("name")
    name = raw_name.strip() if isinstance(raw_name, str) and raw_name.strip() else None
    if not name:
        schema_errors.append("Missing required non-empty server 'name' (or 'serverInfo.name').")

    raw_version = data.get("version") or server_info.get("version") or data.get("protocolVersion")
    version = raw_version.strip() if isinstance(raw_version, str) and raw_version.strip() else None

    transport: str | None = None
    raw_transport = data.get("transport")
    if isinstance(raw_transport, str) and raw_transport.strip():
        transport = raw_transport.strip()
    elif isinstance(raw_transport, dict):
        t_type = raw_transport.get("type")
        if isinstance(t_type, str) and t_type.strip():
            transport = t_type.strip()
    elif isinstance(data.get("transports"), list) and data["transports"]:
        first = data["transports"][0]
        if isinstance(first, str) and first.strip():
            transport = first.strip()
        elif isinstance(first, dict) and isinstance(first.get("type"), str) and first["type"].strip():
            transport = first["type"].strip()

    raw_endpoint = data.get("endpoint") or data.get("url")
    if raw_endpoint is None and isinstance(raw_transport, dict):
        raw_endpoint = raw_transport.get("endpoint") or raw_transport.get("url")
    endpoint = raw_endpoint.strip() if isinstance(raw_endpoint, str) and raw_endpoint.strip() else None

    capabilities: list[str] = []
    raw_capabilities = data.get("capabilities")
    if isinstance(raw_capabilities, dict):
        for key, val in raw_capabilities.items():
            if isinstance(key, str) and key.strip() and val is not False and val is not None:
                capabilities.append(key.strip())
    elif isinstance(raw_capabilities, list):
        capabilities = [c.strip() for c in raw_capabilities if isinstance(c, str) and c.strip()]

    has_metadata = bool(version or transport or endpoint or capabilities)
    if not has_metadata:
        schema_errors.append(
            "MCP Server Card must declare at least one metadata field "
            "('version', 'protocolVersion', 'transport', 'endpoint', or 'capabilities')."
        )

    for err in schema_errors:
        findings.append(
            ValidationFinding(
                code="mcp_server_card_invalid_schema",
                severity="error",
                message=f"MCP Server Card schema error: {err}",
                target=target,
            )
        )

    valid_schema = not schema_errors
    passed = valid_media_type and valid_schema
    return MCPServerCardReport(
        url=canonical_url,
        final_url=fetch.final_url,
        found=True,
        status_code=fetch.status_code,
        content_type=fetch.content_type,
        valid_media_type=valid_media_type,
        valid_json=True,
        valid_schema=valid_schema,
        byte_length=fetch.byte_length,
        truncated=False,
        name=name,
        version=version,
        transport=transport,
        endpoint=endpoint,
        capabilities=capabilities,
        passed=passed,
        findings=findings,
        error=schema_errors[0] if schema_errors else None,
    )


def extract_api_link_relations(
    response_headers: httpx.Headers | Mapping[str, str] | None,
    base_url: str,
) -> list[AgentLinkRelation]:
    """Extract RFC 8288 HTTP Link headers for API discovery relations."""
    parsed_links = parse_link_headers(response_headers, base_url=base_url)
    relations: list[AgentLinkRelation] = []
    seen: set[tuple[str, str]] = set()
    for link in parsed_links:
        for rel in API_LINK_RELATIONS:
            if rel in link.rel:
                key = (rel, link.url)
                if key in seen:
                    continue
                seen.add(key)
                relations.append(
                    AgentLinkRelation(
                        rel=rel,
                        url=link.url,
                        type=link.type,
                        title=link.title,
                        source="http_link_header",
                    )
                )
    return relations


async def check_agent_discovery(
    client: httpx.AsyncClient,
    root: str,
    final_url: str,
    *,
    response_headers: httpx.Headers | Mapping[str, str] | None = None,
    depth: Literal["standard", "deep"] = "standard",
    probe_deadline: float | None = None,
    deep_deadline: float | None = None,
    validate_url: UrlValidator | None = None,
    config: Settings | None = None,
) -> AgentDiscoveryReport:
    """Probe well-known agent/API discovery manifests and parse HTTP Link API relations."""
    cfg = config if config is not None else settings
    validator = validate_url if validate_url is not None else validate_public_url
    semaphore = asyncio.Semaphore(max(1, cfg.agent_discovery_concurrency))

    def _effective_timeout(deadline: float | None) -> float | None:
        base = cfg.agent_discovery_timeout_seconds
        if deadline is None:
            return base
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return 0.0
        return min(base, remaining)

    async def _bounded_fetch(
        target_url: str,
        *,
        accept: str | None = None,
        read_body: bool = True,
        deadline: float | None = probe_deadline,
    ) -> _ManifestFetchResult:
        timeout = _effective_timeout(deadline)
        if timeout is not None and timeout <= 0:
            return _ManifestFetchResult(
                requested_url=target_url,
                error="Audit time budget expired before probing endpoint.",
            )
        async with semaphore:
            coro = _fetch_bounded_manifest(
                client,
                target_url,
                validate_url=validator,
                max_bytes=cfg.max_agent_manifest_bytes,
                max_redirects=cfg.agent_discovery_max_redirect_hops,
                accept=accept,
                read_body=read_body,
            )
            try:
                return await asyncio.wait_for(coro, timeout=timeout) if timeout is not None else await coro
            except asyncio.TimeoutError:
                return _ManifestFetchResult(
                    requested_url=target_url,
                    error="Request timed out.",
                )

    agent_card_url = urljoin(root, AGENT_CARD_PATH)
    legacy_agent_card_url = urljoin(root, LEGACY_AGENT_CARD_PATH)
    api_catalog_url = urljoin(root, API_CATALOG_PATH)
    oauth_url = urljoin(root, OAUTH_PROTECTED_RESOURCE_PATH)
    mcp_url = urljoin(root, MCP_SERVER_CARD_PATH)

    async def _probe_agent_card() -> AgentCardReport:
        primary_fetch = await _bounded_fetch(agent_card_url, accept="application/json")
        if (
            not primary_fetch.ssrf_blocked
            and not primary_fetch.redirect_error
            and not primary_fetch.error
            and primary_fetch.status_code in ABSENT_STATUS_CODES
        ):
            fallback_fetch = await _bounded_fetch(legacy_agent_card_url, accept="application/json")
            if (
                not fallback_fetch.ssrf_blocked
                and not fallback_fetch.redirect_error
                and not fallback_fetch.error
                and fallback_fetch.status_code is not None
                and fallback_fetch.status_code not in ABSENT_STATUS_CODES
            ):
                return validate_agent_card(
                    fallback_fetch,
                    canonical_url=legacy_agent_card_url,
                    legacy_fallback_used=True,
                )
            if fallback_fetch.ssrf_blocked or fallback_fetch.redirect_error or fallback_fetch.error:
                return validate_agent_card(
                    fallback_fetch,
                    canonical_url=legacy_agent_card_url,
                    legacy_fallback_used=True,
                )
        return validate_agent_card(
            primary_fetch,
            canonical_url=agent_card_url,
            legacy_fallback_used=False,
        )

    async def _probe_api_catalog() -> ApiCatalogReport:
        fetch = await _bounded_fetch(
            api_catalog_url,
            accept="application/linkset+json, application/json;q=0.5",
        )
        return validate_api_catalog(fetch, canonical_url=api_catalog_url)

    async def _probe_oauth_protected_resource() -> OAuthProtectedResourceReport:
        fetch = await _bounded_fetch(oauth_url, accept="application/json")
        return validate_oauth_protected_resource(fetch, canonical_url=oauth_url)

    async def _probe_mcp_server_card() -> MCPServerCardReport:
        fetch = await _bounded_fetch(mcp_url, accept="application/json")
        return validate_mcp_server_card(fetch, canonical_url=mcp_url)

    agent_card, api_catalog, oauth_protected_resource, mcp_server_card = await asyncio.gather(
        _probe_agent_card(),
        _probe_api_catalog(),
        _probe_oauth_protected_resource(),
        _probe_mcp_server_card(),
    )

    link_relations = extract_api_link_relations(response_headers, final_url)
    extra_findings: list[ValidationFinding] = []
    deep_link_verification_performed = False

    if depth == "deep":
        candidate_urls: list[str] = []
        seen_urls: set[str] = set()
        for rel_item in (*link_relations, *api_catalog.relations):
            if rel_item.rel in DEEP_VERIFIABLE_RELATIONS and rel_item.url not in seen_urls:
                seen_urls.add(rel_item.url)
                candidate_urls.append(rel_item.url)
                if len(candidate_urls) >= cfg.deep_max_agent_link_checks:
                    break

        if candidate_urls:
            deep_link_verification_performed = True
            verification_by_url: dict[str, _ManifestFetchResult] = {}
            budget_exceeded = False

            for candidate_url in candidate_urls:
                if deep_deadline is not None and (deep_deadline - time.monotonic()) <= 0:
                    budget_exceeded = True
                    break
                result = await _bounded_fetch(
                    candidate_url,
                    read_body=False,
                    deadline=deep_deadline,
                )
                if result.error == "Audit time budget expired before probing endpoint.":
                    budget_exceeded = True
                    break
                verification_by_url[candidate_url] = result

            if budget_exceeded:
                extra_findings.append(
                    ValidationFinding(
                        code="agent_discovery_budget_exceeded",
                        severity="warning",
                        message="Deep agent link verification stopped early because the wall-clock time budget expired.",
                        target=final_url,
                    )
                )

            def _apply_verification(items: list[AgentLinkRelation]) -> list[AgentLinkRelation]:
                updated: list[AgentLinkRelation] = []
                for item in items:
                    res = verification_by_url.get(item.url)
                    if res is None:
                        updated.append(item)
                        continue
                    reachable = (
                        not res.ssrf_blocked
                        and not res.redirect_error
                        and not res.error
                        and res.status_code is not None
                        and 200 <= res.status_code < 400
                    )
                    err = res.error or res.redirect_error
                    if not err and res.status_code is not None and res.status_code >= 400:
                        err = f"HTTP {res.status_code}"
                    updated.append(
                        item.model_copy(
                            update={
                                "reachable": reachable,
                                "status_code": res.status_code,
                                "content_type": res.content_type,
                                "error": err,
                            }
                        )
                    )
                return updated

            link_relations = _apply_verification(link_relations)
            api_catalog = api_catalog.model_copy(
                update={"relations": _apply_verification(api_catalog.relations)}
            )

            for verified_url, res in verification_by_url.items():
                if res.ssrf_blocked:
                    extra_findings.append(
                        ValidationFinding(
                            code="agent_link_ssrf_blocked",
                            severity="error",
                            message=f"Advertised API link '{verified_url}' blocked by SSRF policy: {res.error}",
                            target=verified_url,
                        )
                    )
                elif res.redirect_error or res.error or res.status_code is None or res.status_code >= 400:
                    detail = res.redirect_error or res.error or (
                        f"HTTP {res.status_code}" if res.status_code is not None else "unreachable"
                    )
                    extra_findings.append(
                        ValidationFinding(
                            code="agent_link_unreachable",
                            severity="warning",
                            message=f"Advertised API link '{verified_url}' is unreachable: {detail}",
                            target=verified_url,
                        )
                    )

    all_findings: list[ValidationFinding] = [
        *agent_card.findings,
        *api_catalog.findings,
        *oauth_protected_resource.findings,
        *mcp_server_card.findings,
        *extra_findings,
    ]
    issues = [f.message for f in all_findings if f.severity in {"error", "warning"}]
    passed = (
        agent_card.passed
        and api_catalog.passed
        and oauth_protected_resource.passed
        and mcp_server_card.passed
        and not any(f.severity == "error" for f in all_findings)
    )

    return AgentDiscoveryReport(
        agent_card=agent_card,
        api_catalog=api_catalog,
        oauth_protected_resource=oauth_protected_resource,
        mcp_server_card=mcp_server_card,
        link_relations=link_relations,
        deep_link_verification_performed=deep_link_verification_performed,
        passed=passed,
        issues=issues,
        findings=all_findings,
    )
