import asyncio
import json
import time

import httpx
from fastapi.testclient import TestClient
from playwright.async_api import Error as PlaywrightError

from app import auditor
from app.agent_discovery import check_agent_discovery, extract_api_link_relations
from app.auditor import run_audit
from app.config import Settings
from app.main import app


async def _allow_all(url: str) -> None:
    return None


def _run_check(
    handler,
    *,
    root: str = "https://api.example.com/",
    final_url: str = "https://api.example.com/docs",
    response_headers=None,
    html: str | None = None,
    depth: str = "standard",
    probe_deadline: float | None = None,
    deep_deadline: float | None = None,
    validate_url=_allow_all,
    config: Settings | None = None,
):
    async def _run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            return await check_agent_discovery(
                client,
                root,
                final_url,
                response_headers=response_headers,
                html=html,
                depth=depth,  # type: ignore[arg-type]
                probe_deadline=probe_deadline,
                deep_deadline=deep_deadline,
                validate_url=validate_url,
                config=config,
            )

    return asyncio.run(_run())


def test_all_valid_manifests_and_http_link_headers():
    requested: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        requested.append(url)
        if url == "https://api.example.com/.well-known/agent-card.json":
            return httpx.Response(
                200,
                json={
                    "name": "Example Support Agent",
                    "url": "https://api.example.com/a2a",
                    "version": "1.2.0",
                    "capabilities": {"streaming": True, "pushNotifications": False},
                    "skills": [{"id": "search", "name": "Knowledge Search"}],
                },
                headers={"Content-Type": "application/json; charset=utf-8"},
            )
        if url == "https://api.example.com/.well-known/api-catalog":
            return httpx.Response(
                200,
                text=json.dumps(
                    {
                        "linkset": [
                            {
                                "anchor": "https://api.example.com/v1",
                                "service-desc": [
                                    {
                                        "href": "https://api.example.com/openapi.json",
                                        "type": "application/openapi+json",
                                        "title": "OpenAPI Spec",
                                    }
                                ],
                                "service-doc": [
                                    {"href": "https://api.example.com/docs", "type": "text/html"}
                                ],
                                "status": [
                                    {"href": "https://status.example.com/api", "type": "application/json"}
                                ],
                            }
                        ]
                    }
                ),
                headers={"Content-Type": "application/linkset+json"},
            )
        if url == "https://api.example.com/.well-known/oauth-protected-resource":
            return httpx.Response(
                200,
                json={
                    "resource": "https://api.example.com/v1",
                    "authorization_servers": ["https://auth.example.com"],
                    "scopes_supported": ["read", "write"],
                    "bearer_methods_supported": ["header"],
                },
                headers={"Content-Type": "application/json"},
            )
        if url == "https://api.example.com/.well-known/mcp/server-card.json":
            return httpx.Response(
                200,
                json={
                    "serverInfo": {"name": "Example MCP Server", "version": "0.9.0"},
                    "transport": {"type": "streamable-http", "endpoint": "https://api.example.com/mcp"},
                    "capabilities": {"tools": {}, "resources": {}},
                },
                headers={"Content-Type": "application/json"},
            )
        return httpx.Response(404, text="Not Found")

    page_headers = httpx.Headers(
        [
            ("Link", '</.well-known/api-catalog>; rel="api-catalog"; type="application/linkset+json"'),
            ("Link", '</openapi.json>; rel="service-desc"; type="application/openapi+json"'),
            ("Link", '</docs>; rel="service-doc"; type="text/html"'),
            ("Link", '<https://status.example.com/>; rel="status"'),
        ]
    )

    report = _run_check(handler, response_headers=page_headers)

    assert report.passed is True
    assert report.issues == []
    assert not any(f.severity in {"error", "warning"} for f in report.findings)
    assert "https://api.example.com/.well-known/agent.json" not in requested

    assert report.agent_card.found is True
    assert report.agent_card.passed is True
    assert report.agent_card.valid_media_type is True
    assert report.agent_card.valid_json is True
    assert report.agent_card.valid_schema is True
    assert report.agent_card.legacy_fallback_used is False
    assert report.agent_card.name == "Example Support Agent"
    assert report.agent_card.agent_url == "https://api.example.com/a2a"
    assert report.agent_card.version == "1.2.0"
    assert report.agent_card.capabilities == ["streaming"]
    assert report.agent_card.skills == ["Knowledge Search"]

    assert report.api_catalog.found is True
    assert report.api_catalog.passed is True
    assert report.api_catalog.valid_media_type is True
    assert report.api_catalog.valid_schema is True
    assert report.api_catalog.linkset_count == 1
    assert report.api_catalog.anchors == ["https://api.example.com/v1"]
    assert {(r.rel, r.url) for r in report.api_catalog.relations} == {
        ("service-desc", "https://api.example.com/openapi.json"),
        ("service-doc", "https://api.example.com/docs"),
        ("status", "https://status.example.com/api"),
    }

    assert report.oauth_protected_resource.found is True
    assert report.oauth_protected_resource.passed is True
    assert report.oauth_protected_resource.resource == "https://api.example.com/v1"
    assert report.oauth_protected_resource.authorization_servers == ["https://auth.example.com"]
    assert report.oauth_protected_resource.scopes_supported == ["read", "write"]
    assert report.oauth_protected_resource.bearer_methods_supported == ["header"]

    assert report.mcp_server_card.found is True
    assert report.mcp_server_card.passed is True
    assert report.mcp_server_card.name == "Example MCP Server"
    assert report.mcp_server_card.version == "0.9.0"
    assert report.mcp_server_card.transport == "streamable-http"
    assert report.mcp_server_card.endpoint == "https://api.example.com/mcp"
    assert set(report.mcp_server_card.capabilities) == {"tools", "resources"}

    assert [(r.rel, r.url) for r in report.link_relations] == [
        ("api-catalog", "https://api.example.com/.well-known/api-catalog"),
        ("service-desc", "https://api.example.com/openapi.json"),
        ("service-doc", "https://api.example.com/docs"),
        ("status", "https://status.example.com/"),
    ]
    assert report.deep_link_verification_performed is False
    # Standard mode must not fetch linked target URLs
    assert "https://api.example.com/openapi.json" not in requested


def test_passive_site_404_on_all_endpoints_passes_with_info_only():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(404, text="Not Found")

    report = _run_check(handler)

    assert report.passed is True
    assert report.issues == []
    assert report.agent_card.found is False
    assert report.agent_card.passed is True
    assert report.api_catalog.found is False
    assert report.api_catalog.passed is True
    assert report.oauth_protected_resource.found is False
    assert report.oauth_protected_resource.passed is True
    assert report.mcp_server_card.found is False
    assert report.mcp_server_card.passed is True
    assert len(report.findings) == 4
    assert all(f.severity == "info" for f in report.findings)
    assert {f.code for f in report.findings} == {
        "agent_card_missing",
        "api_catalog_missing",
        "oauth_protected_resource_missing",
        "mcp_server_card_missing",
    }


def test_agent_card_legacy_fallback_to_agent_json():
    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url == "https://api.example.com/.well-known/agent-card.json":
            return httpx.Response(404, text="Not Found")
        if url == "https://api.example.com/.well-known/agent.json":
            return httpx.Response(
                200,
                json={
                    "name": "Legacy Agent",
                    "url": "https://api.example.com/agent",
                    "skills": ["summarize"],
                },
                headers={"Content-Type": "application/json"},
            )
        return httpx.Response(404, text="Not Found")

    report = _run_check(handler)

    assert report.passed is True
    assert report.agent_card.found is True
    assert report.agent_card.passed is True
    assert report.agent_card.legacy_fallback_used is True
    assert report.agent_card.url == "https://api.example.com/.well-known/agent.json"
    assert report.agent_card.name == "Legacy Agent"
    assert report.agent_card.skills == ["summarize"]
    assert any(
        f.code == "agent_card_legacy_path" and f.severity == "info"
        for f in report.agent_card.findings
    )


def test_malformed_json_and_wrong_media_types_fail_with_clear_findings():
    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url == "https://api.example.com/.well-known/agent-card.json":
            return httpx.Response(
                200,
                text="{not valid json",
                headers={"Content-Type": "text/html"},
            )
        if url == "https://api.example.com/.well-known/api-catalog":
            return httpx.Response(
                200,
                json={
                    "linkset": [
                        {
                            "anchor": "https://api.example.com/",
                            "service-desc": [{"href": "https://api.example.com/openapi.json"}],
                        }
                    ]
                },
                headers={"Content-Type": "application/json"},
            )
        if url == "https://api.example.com/.well-known/oauth-protected-resource":
            return httpx.Response(
                200,
                text="[]",
                headers={"Content-Type": "text/plain"},
            )
        if url == "https://api.example.com/.well-known/mcp/server-card.json":
            return httpx.Response(
                200,
                text="",
                headers={"Content-Type": "application/json"},
            )
        return httpx.Response(404)

    report = _run_check(handler)

    assert report.passed is False

    assert report.agent_card.found is True
    assert report.agent_card.valid_media_type is False
    assert report.agent_card.valid_json is False
    assert report.agent_card.passed is False
    assert {f.code for f in report.agent_card.findings} == {
        "agent_card_invalid_media_type",
        "agent_card_invalid_json",
    }

    assert report.api_catalog.found is True
    assert report.api_catalog.valid_media_type is False
    assert report.api_catalog.valid_json is True
    assert report.api_catalog.valid_schema is True
    assert report.api_catalog.passed is False
    assert [f.code for f in report.api_catalog.findings] == ["api_catalog_invalid_media_type"]

    assert report.oauth_protected_resource.valid_media_type is False
    assert report.oauth_protected_resource.valid_json is False
    assert report.oauth_protected_resource.passed is False
    assert {f.code for f in report.oauth_protected_resource.findings} == {
        "oauth_protected_resource_invalid_media_type",
        "oauth_protected_resource_invalid_json",
    }

    assert report.mcp_server_card.valid_media_type is True
    assert report.mcp_server_card.valid_json is False
    assert report.mcp_server_card.passed is False
    assert [f.code for f in report.mcp_server_card.findings] == ["mcp_server_card_invalid_json"]


def test_missing_required_schema_fields_fail_validation():
    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url == "https://api.example.com/.well-known/agent-card.json":
            return httpx.Response(
                200,
                json={"name": "Incomplete Agent"},
                headers={"Content-Type": "application/json"},
            )
        if url == "https://api.example.com/.well-known/api-catalog":
            return httpx.Response(
                200,
                text=json.dumps({"linkset": [{"anchor": "https://api.example.com/"}]}),
                headers={"Content-Type": "application/linkset+json"},
            )
        if url == "https://api.example.com/.well-known/oauth-protected-resource":
            return httpx.Response(
                200,
                json={"resource": "not-a-url", "authorization_servers": []},
                headers={"Content-Type": "application/json"},
            )
        if url == "https://api.example.com/.well-known/mcp/server-card.json":
            return httpx.Response(
                200,
                json={"name": "Bare MCP"},
                headers={"Content-Type": "application/json"},
            )
        return httpx.Response(404)

    report = _run_check(handler)

    assert report.passed is False
    assert report.agent_card.valid_json is True
    assert report.agent_card.valid_schema is False
    assert report.agent_card.passed is False
    assert any(f.code == "agent_card_invalid_schema" for f in report.agent_card.findings)

    assert report.api_catalog.valid_schema is False
    assert report.api_catalog.passed is False
    assert any(f.code == "api_catalog_invalid_schema" for f in report.api_catalog.findings)

    assert report.oauth_protected_resource.valid_schema is False
    assert report.oauth_protected_resource.passed is False
    assert any(
        f.code == "oauth_protected_resource_invalid_schema"
        for f in report.oauth_protected_resource.findings
    )

    assert report.mcp_server_card.valid_schema is False
    assert report.mcp_server_card.passed is False
    assert any(f.code == "mcp_server_card_invalid_schema" for f in report.mcp_server_card.findings)


def test_redirect_validation_ssrf_rejection_and_redirect_limits():
    validated_urls: list[str] = []

    async def validate_no_private(url: str) -> None:
        validated_urls.append(url)
        if "127.0.0.1" in url or "internal.local" in url:
            raise ValueError("Private, loopback, or reserved network addresses are not allowed")

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url == "https://api.example.com/.well-known/agent-card.json":
            return httpx.Response(
                302,
                headers={"Location": "https://cdn.example.com/agent-card.json"},
            )
        if url == "https://cdn.example.com/agent-card.json":
            return httpx.Response(
                200,
                json={
                    "name": "Redirected Agent",
                    "url": "https://api.example.com/a2a",
                    "skills": ["search"],
                },
                headers={"Content-Type": "application/json"},
            )
        if url == "https://api.example.com/.well-known/api-catalog":
            return httpx.Response(
                302,
                headers={"Location": "http://127.0.0.1/secret-catalog"},
            )
        if url == "https://api.example.com/.well-known/oauth-protected-resource":
            return httpx.Response(
                302,
                headers={"Location": "https://api.example.com/.well-known/oauth-protected-resource"},
            )
        if url == "https://api.example.com/.well-known/mcp/server-card.json":
            return httpx.Response(404)
        return httpx.Response(404)

    report = _run_check(handler, validate_url=validate_no_private)

    assert "https://cdn.example.com/agent-card.json" in validated_urls
    assert "http://127.0.0.1/secret-catalog" in validated_urls

    assert report.agent_card.found is True
    assert report.agent_card.passed is True
    assert report.agent_card.final_url == "https://cdn.example.com/agent-card.json"

    assert report.api_catalog.found is False
    assert report.api_catalog.passed is False
    assert any(f.code == "api_catalog_ssrf_blocked" and f.severity == "error" for f in report.api_catalog.findings)

    assert report.oauth_protected_resource.found is False
    assert report.oauth_protected_resource.passed is False
    assert any(
        f.code == "oauth_protected_resource_redirect_error" and f.severity == "error"
        for f in report.oauth_protected_resource.findings
    )
    assert report.passed is False


def test_truncated_oversized_manifest_is_rejected_without_unbounded_read():
    cfg = Settings(max_agent_manifest_bytes=64)
    oversized_body = json.dumps(
        {
            "name": "Big Agent",
            "url": "https://api.example.com/a2a",
            "skills": ["skill-" + ("x" * 200)],
        }
    )

    def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url) == "https://api.example.com/.well-known/agent-card.json":
            return httpx.Response(
                200,
                text=oversized_body,
                headers={"Content-Type": "application/json"},
            )
        return httpx.Response(404)

    report = _run_check(handler, config=cfg)

    assert report.passed is False
    assert report.agent_card.found is True
    assert report.agent_card.truncated is True
    assert report.agent_card.passed is False
    assert report.agent_card.valid_json is False
    assert any(
        f.code == "agent_card_truncated" and f.severity == "error"
        for f in report.agent_card.findings
    )


def test_deep_mode_verifies_advertised_api_links_and_respects_budget():
    requested: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        requested.append(url)
        if url == "https://api.example.com/.well-known/api-catalog":
            return httpx.Response(
                200,
                text=json.dumps(
                    {
                        "linkset": [
                            {
                                "anchor": "https://api.example.com/",
                                "service-desc": [{"href": "https://api.example.com/openapi.json"}],
                                "service-doc": [{"href": "https://api.example.com/docs"}],
                            }
                        ]
                    }
                ),
                headers={"Content-Type": "application/linkset+json"},
            )
        if url == "https://api.example.com/openapi.json":
            return httpx.Response(200, json={"openapi": "3.1.0"}, headers={"Content-Type": "application/json"})
        if url == "https://api.example.com/broken-catalog":
            return httpx.Response(503, text="Service Unavailable")
        return httpx.Response(404)

    page_headers = httpx.Headers(
        [
            ("Link", '</broken-catalog>; rel="api-catalog"'),
            ("Link", '</docs>; rel="service-doc"'),
        ]
    )

    deep_report = _run_check(
        handler,
        response_headers=page_headers,
        depth="deep",
        deep_deadline=time.monotonic() + 5.0,
    )

    assert deep_report.deep_link_verification_performed is True
    assert "https://api.example.com/openapi.json" in requested
    assert "https://api.example.com/broken-catalog" in requested
    # service-doc is not in deep verifiable set (only api-catalog and service-desc)
    assert "https://api.example.com/docs" not in requested

    catalog_desc = next(r for r in deep_report.api_catalog.relations if r.rel == "service-desc")
    assert catalog_desc.reachable is True
    assert catalog_desc.status_code == 200

    header_catalog = next(r for r in deep_report.link_relations if r.rel == "api-catalog")
    assert header_catalog.reachable is False
    assert header_catalog.status_code == 503
    assert any(
        f.code == "agent_link_unreachable" and f.severity == "warning"
        for f in deep_report.findings
    )

    # Expired deep budget stops cleanly with warning
    expired_report = _run_check(
        handler,
        response_headers=page_headers,
        depth="deep",
        deep_deadline=time.monotonic() - 1.0,
    )
    assert any(
        f.code == "agent_discovery_budget_exceeded" and f.severity == "warning"
        for f in expired_report.findings
    )


def test_extract_api_link_relations_deduplicates_and_resolves():
    headers = httpx.Headers(
        [
            ("Link", '</.well-known/api-catalog>; rel="api-catalog"; type="application/linkset+json"'),
            ("Link", '<https://api.example.com/.well-known/api-catalog>; rel="api-catalog"'),
            ("Link", '</spec.yaml>; rel="service-desc service-doc"; title="API Spec"'),
            ("Link", '</other>; rel="canonical"'),
        ]
    )
    relations = extract_api_link_relations(headers, "https://api.example.com/v1/index")
    assert [(r.rel, r.url, r.title) for r in relations] == [
        ("api-catalog", "https://api.example.com/.well-known/api-catalog", None),
        ("service-desc", "https://api.example.com/spec.yaml", "API Spec"),
        ("service-doc", "https://api.example.com/spec.yaml", "API Spec"),
    ]


def test_run_audit_and_api_endpoint_include_agent_discovery_for_html_and_json_targets(monkeypatch):
    page_html = """
    <html lang="en">
      <head><title>API Site</title></head>
      <body><main><h1>API Site</h1><p>Welcome to our agent-ready platform.</p></main></body>
    </html>
    """

    async def fail_render(url: str) -> str:
        raise PlaywrightError("Browser binary missing")

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url == "https://agent.example.com/":
            return httpx.Response(
                200,
                text=page_html,
                headers={
                    "Content-Type": "text/html",
                    "Link": '</.well-known/api-catalog>; rel="api-catalog"',
                },
            )
        if url == "https://agent.example.com/data.json":
            return httpx.Response(
                200,
                json={"ok": True},
                headers={"Content-Type": "application/json"},
            )
        if url == "https://agent.example.com/.well-known/agent-card.json":
            return httpx.Response(
                200,
                json={"name": "Broken Card"},
                headers={"Content-Type": "application/json"},
            )
        if url == "https://agent.example.com/sitemap.xml":
            return httpx.Response(
                200,
                text=(
                    '<?xml version="1.0" encoding="UTF-8"?>'
                    '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
                    "<url><loc>https://agent.example.com/</loc></url>"
                    "</urlset>"
                ),
            )
        return httpx.Response(404, text="Not Found")

    original_async_client = httpx.AsyncClient

    def mock_async_client(*args, **kwargs):
        kwargs["transport"] = httpx.MockTransport(handler)
        return original_async_client(*args, **kwargs)

    monkeypatch.setattr(auditor, "validate_public_url", _allow_all)
    monkeypatch.setattr(auditor, "render_html", fail_render)
    monkeypatch.setattr(auditor.httpx, "AsyncClient", mock_async_client)

    # HTML target via FastAPI /api/audit
    client = TestClient(app)
    resp = client.post("/api/audit", json={"url": "https://agent.example.com/"})
    assert resp.status_code == 200
    payload = resp.json()
    assert payload["discovery"]["passed"] is True
    assert payload["agent_discovery"]["passed"] is False
    assert payload["agent_discovery"]["agent_card"]["passed"] is False
    assert any(
        f["code"] == "agent_card_invalid_schema"
        for f in payload["agent_discovery"]["findings"]
    )
    assert payload["agent_discovery"]["link_relations"][0]["rel"] == "api-catalog"

    # Non-HTML (JSON) target via run_audit directly
    non_html_report = asyncio.run(run_audit("https://agent.example.com/data.json"))
    assert non_html_report.agent_discovery.passed is False
    assert non_html_report.agent_discovery.agent_card.found is True
    assert non_html_report.agent_discovery.agent_card.valid_schema is False


def test_html_link_extraction_and_describedby_relation(monkeypatch):
    page_html = """
    <html lang="en">
      <head>
        <link rel="service-desc" href="/openapi.yaml" type="application/yaml" title="OpenAPI" />
        <link rel="describedby" href="/schema.json" type="application/json" />
        <link rel="api-catalog" href="/.well-known/api-catalog" />
        <link rel="status" href="https://status.example.com/health" />
        <link rel="canonical" href="https://api.example.com/docs" />
      </head>
      <body><main><h1>Docs</h1></main></body>
    </html>
    """
    headers = httpx.Headers(
        [("Link", '</.well-known/api-catalog>; rel="api-catalog"; type="application/linkset+json"')]
    )

    relations = extract_api_link_relations(headers, "https://api.example.com/docs", html=page_html)
    assert [(r.rel, r.url, r.source) for r in relations] == [
        ("api-catalog", "https://api.example.com/.well-known/api-catalog", "http_link_header"),
        ("service-desc", "https://api.example.com/openapi.yaml", "html_link"),
        ("describedby", "https://api.example.com/schema.json", "html_link"),
        ("status", "https://status.example.com/health", "html_link"),
    ]

    async def fail_render(url: str) -> str:
        raise PlaywrightError("Browser binary missing")

    def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url) == "https://api.example.com/docs":
            return httpx.Response(200, text=page_html, headers={"Content-Type": "text/html"})
        return httpx.Response(404, text="Not Found")

    original_async_client = httpx.AsyncClient

    def mock_async_client(*args, **kwargs):
        kwargs["transport"] = httpx.MockTransport(handler)
        return original_async_client(*args, **kwargs)

    monkeypatch.setattr(auditor, "validate_public_url", _allow_all)
    monkeypatch.setattr(auditor, "render_html", fail_render)
    monkeypatch.setattr(auditor.httpx, "AsyncClient", mock_async_client)

    report = asyncio.run(run_audit("https://api.example.com/docs"))
    html_rels = [r for r in report.agent_discovery.link_relations if r.source == "html_link"]
    assert {(r.rel, r.url) for r in html_rels} == {
        ("service-desc", "https://api.example.com/openapi.yaml"),
        ("describedby", "https://api.example.com/schema.json"),
        ("api-catalog", "https://api.example.com/.well-known/api-catalog"),
        ("status", "https://status.example.com/health"),
    }


def test_mcp_server_card_rejects_non_http_endpoint():
    def bad_top_level_handler(request: httpx.Request) -> httpx.Response:
        if str(request.url) == "https://api.example.com/.well-known/mcp/server-card.json":
            return httpx.Response(
                200,
                json={
                    "name": "Bad MCP",
                    "version": "1.0.0",
                    "endpoint": "ftp://api.example.com/mcp",
                },
                headers={"Content-Type": "application/json"},
            )
        return httpx.Response(404)

    report = _run_check(bad_top_level_handler)
    assert report.passed is False
    assert report.mcp_server_card.found is True
    assert report.mcp_server_card.valid_schema is False
    assert report.mcp_server_card.endpoint is None
    assert any(f.code == "mcp_server_card_invalid_schema" for f in report.mcp_server_card.findings)

    def bad_nested_handler(request: httpx.Request) -> httpx.Response:
        if str(request.url) == "https://api.example.com/.well-known/mcp/server-card.json":
            return httpx.Response(
                200,
                json={
                    "name": "Nested Bad MCP",
                    "transport": {"type": "streamable-http", "endpoint": "not-a-url"},
                },
                headers={"Content-Type": "application/json"},
            )
        return httpx.Response(404)

    nested_report = _run_check(bad_nested_handler)
    assert nested_report.mcp_server_card.valid_schema is False
    assert nested_report.mcp_server_card.passed is False

    def stdio_no_endpoint_handler(request: httpx.Request) -> httpx.Response:
        if str(request.url) == "https://api.example.com/.well-known/mcp/server-card.json":
            return httpx.Response(
                200,
                json={
                    "name": "Stdio MCP",
                    "version": "1.0.0",
                    "transport": "stdio",
                },
                headers={"Content-Type": "application/json"},
            )
        return httpx.Response(404)

    stdio_report = _run_check(stdio_no_endpoint_handler)
    assert stdio_report.mcp_server_card.valid_schema is True
    assert stdio_report.mcp_server_card.passed is True


def test_oauth_protected_resource_origin_alignment_and_discovery_sources():
    # 1. Mismatched resource origin fails with explicit finding
    def mismatch_handler(request: httpx.Request) -> httpx.Response:
        if str(request.url) == "https://api.example.com/.well-known/oauth-protected-resource":
            return httpx.Response(
                200,
                json={
                    "resource": "https://other.example.com/v1",
                    "authorization_servers": ["https://auth.example.com"],
                },
                headers={"Content-Type": "application/json"},
            )
        return httpx.Response(404)

    mismatch_report = _run_check(mismatch_handler, final_url="https://api.example.com/")
    assert mismatch_report.passed is False
    assert mismatch_report.oauth_protected_resource.found is True
    assert mismatch_report.oauth_protected_resource.resource_origin_aligned is False
    assert mismatch_report.oauth_protected_resource.passed is False
    assert any(
        f.code == "oauth_protected_resource_origin_mismatch" and f.severity == "error"
        for f in mismatch_report.oauth_protected_resource.findings
    )

    # 2. WWW-Authenticate resource_metadata discovery
    def www_auth_handler(request: httpx.Request) -> httpx.Response:
        if str(request.url) == "https://api.example.com/custom/oauth-resource.json":
            return httpx.Response(
                200,
                json={
                    "resource": "https://api.example.com/v1",
                    "authorization_servers": ["https://auth.example.com"],
                },
                headers={"Content-Type": "application/json"},
            )
        return httpx.Response(404)

    www_headers = httpx.Headers(
        [
            (
                "WWW-Authenticate",
                'Bearer realm="api", resource_metadata="https://api.example.com/custom/oauth-resource.json"',
            )
        ]
    )
    www_report = _run_check(www_auth_handler, response_headers=www_headers)
    assert www_report.passed is True
    assert www_report.oauth_protected_resource.found is True
    assert www_report.oauth_protected_resource.discovery_source == "www_authenticate"
    assert www_report.oauth_protected_resource.resource_origin_aligned is True
    assert www_report.oauth_protected_resource.url == "https://api.example.com/custom/oauth-resource.json"

    # 3. Path-suffixed RFC 9728 well-known discovery
    def path_suffix_handler(request: httpx.Request) -> httpx.Response:
        if str(request.url) == "https://api.example.com/.well-known/oauth-protected-resource/v1/items":
            return httpx.Response(
                200,
                json={
                    "resource": "https://api.example.com/v1/items",
                    "authorization_servers": ["https://auth.example.com"],
                },
                headers={"Content-Type": "application/json"},
            )
        return httpx.Response(404)

    path_report = _run_check(path_suffix_handler, final_url="https://api.example.com/v1/items")
    assert path_report.passed is True
    assert path_report.oauth_protected_resource.found is True
    assert path_report.oauth_protected_resource.discovery_source == "path_well_known"
    assert path_report.oauth_protected_resource.resource_origin_aligned is True
    assert path_report.oauth_protected_resource.url == "https://api.example.com/.well-known/oauth-protected-resource/v1/items"


def test_deep_spec_validation_flags_html_and_malformed_bodies_and_accepts_valid_specs():
    requested: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        requested.append(url)
        if url == "https://api.example.com/html-error":
            return httpx.Response(
                200,
                text="<!DOCTYPE html><html><body><h1>404 Not Found</h1></body></html>",
                headers={"Content-Type": "text/html"},
            )
        if url == "https://api.example.com/bad-json":
            return httpx.Response(
                200,
                text="{broken json",
                headers={"Content-Type": "application/json"},
            )
        if url == "https://api.example.com/bad-yaml.yaml":
            return httpx.Response(
                200,
                text="openapi: [unclosed",
                headers={"Content-Type": "application/yaml"},
            )
        if url == "https://api.example.com/openapi.yaml":
            return httpx.Response(
                200,
                text="openapi: 3.0.3\ninfo:\n  title: Demo\n  version: 1.0.0\npaths: {}\n",
                headers={"Content-Type": "application/yaml"},
            )
        if url == "https://api.example.com/swagger.json":
            return httpx.Response(
                200,
                json={"swagger": "2.0", "info": {"title": "Legacy", "version": "1.0"}, "paths": {}},
                headers={"Content-Type": "application/json"},
            )
        return httpx.Response(404)

    page_html = """
    <html><head>
      <link rel="service-desc" href="/html-error" />
      <link rel="describedby" href="/bad-json" />
      <link rel="service-desc" href="/bad-yaml.yaml" />
      <link rel="service-desc" href="/openapi.yaml" />
      <link rel="describedby" href="/swagger.json" />
    </head></html>
    """

    # Standard mode must NOT fetch any advertised spec targets
    standard_report = _run_check(handler, html=page_html, depth="standard")
    assert "https://api.example.com/html-error" not in requested
    assert "https://api.example.com/openapi.yaml" not in requested
    assert standard_report.deep_link_verification_performed is False

    # Deep mode fetches and validates bodies
    deep_report = _run_check(
        handler,
        html=page_html,
        depth="deep",
        deep_deadline=time.monotonic() + 5.0,
    )
    assert deep_report.deep_link_verification_performed is True
    assert deep_report.passed is False

    by_url = {r.url: r for r in deep_report.link_relations}
    assert by_url["https://api.example.com/html-error"].reachable is True
    assert by_url["https://api.example.com/html-error"].valid_media_type is False
    assert by_url["https://api.example.com/html-error"].valid_spec is False

    assert by_url["https://api.example.com/bad-json"].reachable is True
    assert by_url["https://api.example.com/bad-json"].valid_spec is False

    assert by_url["https://api.example.com/bad-yaml.yaml"].reachable is True
    assert by_url["https://api.example.com/bad-yaml.yaml"].valid_spec is False

    assert by_url["https://api.example.com/openapi.yaml"].reachable is True
    assert by_url["https://api.example.com/openapi.yaml"].valid_media_type is True
    assert by_url["https://api.example.com/openapi.yaml"].valid_spec is True
    assert by_url["https://api.example.com/openapi.yaml"].spec_format == "openapi_3"

    assert by_url["https://api.example.com/swagger.json"].reachable is True
    assert by_url["https://api.example.com/swagger.json"].valid_media_type is True
    assert by_url["https://api.example.com/swagger.json"].valid_spec is True
    assert by_url["https://api.example.com/swagger.json"].spec_format == "swagger_2"

    assert any(
        f.code == "agent_link_invalid_spec" and f.target == "https://api.example.com/html-error"
        for f in deep_report.findings
    )
    assert any(
        f.code == "agent_link_invalid_spec" and f.target == "https://api.example.com/bad-json"
        for f in deep_report.findings
    )
    assert any(
        f.code == "agent_link_invalid_spec" and f.target == "https://api.example.com/bad-yaml.yaml"
        for f in deep_report.findings
    )


def test_deep_oauth_authorization_server_metadata_checks():
    requested: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        requested.append(url)
        if url == "https://api.example.com/.well-known/oauth-protected-resource":
            return httpx.Response(
                200,
                json={
                    "resource": "https://api.example.com/v1",
                    "authorization_servers": [
                        "https://auth1.example.com",
                        "https://auth2.example.com/tenant1",
                    ],
                },
                headers={"Content-Type": "application/json"},
            )
        if url == "https://auth1.example.com/.well-known/oauth-authorization-server":
            return httpx.Response(
                200,
                json={"issuer": "https://auth1.example.com"},
                headers={"Content-Type": "application/json"},
            )
        if url == "https://auth2.example.com/.well-known/oauth-authorization-server/tenant1":
            return httpx.Response(404)
        if url == "https://auth2.example.com/tenant1/.well-known/openid-configuration":
            return httpx.Response(
                200,
                json={"issuer": "https://auth2.example.com/tenant1"},
                headers={"Content-Type": "application/json"},
            )
        return httpx.Response(404)

    # Standard mode must NOT probe authorization server metadata
    std_report = _run_check(handler, final_url="https://api.example.com/", depth="standard")
    assert std_report.passed is True
    assert std_report.oauth_protected_resource.authorization_server_checks == []
    assert "https://auth1.example.com/.well-known/oauth-authorization-server" not in requested

    # Deep mode verifies RFC 8414 and OIDC fallback
    deep_report = _run_check(
        handler,
        final_url="https://api.example.com/",
        depth="deep",
        deep_deadline=time.monotonic() + 5.0,
    )
    assert deep_report.passed is True
    assert deep_report.oauth_protected_resource.passed is True
    checks = deep_report.oauth_protected_resource.authorization_server_checks
    assert len(checks) == 2
    assert checks[0].metadata_type == "oauth_authorization_server"
    assert checks[0].issuer_matches is True
    assert checks[0].passed is True
    assert checks[1].metadata_type == "openid_configuration"
    assert checks[1].issuer_matches is True
    assert checks[1].passed is True

    # Issuer mismatch and unreachable auth server produce explicit findings
    def broken_auth_handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url == "https://api.example.com/.well-known/oauth-protected-resource":
            return httpx.Response(
                200,
                json={
                    "resource": "https://api.example.com/v1",
                    "authorization_servers": [
                        "https://mismatch.example.com",
                        "https://down.example.com",
                    ],
                },
                headers={"Content-Type": "application/json"},
            )
        if url == "https://mismatch.example.com/.well-known/oauth-authorization-server":
            return httpx.Response(
                200,
                json={"issuer": "https://wrong.example.com"},
                headers={"Content-Type": "application/json"},
            )
        if url == "https://down.example.com/.well-known/oauth-authorization-server":
            return httpx.Response(503, text="Service Unavailable")
        return httpx.Response(404)

    broken_report = _run_check(
        broken_auth_handler,
        final_url="https://api.example.com/",
        depth="deep",
        deep_deadline=time.monotonic() + 5.0,
    )
    assert broken_report.passed is False
    assert broken_report.oauth_protected_resource.passed is False
    finding_codes = {f.code for f in broken_report.oauth_protected_resource.findings}
    assert "oauth_auth_server_issuer_mismatch" in finding_codes
    assert "oauth_auth_server_unreachable" in finding_codes


def test_deep_endpoint_reachability_distinguishes_constrained_from_broken():
    requested: list[str] = []

    def constrained_handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        requested.append(url)
        if url == "https://api.example.com/.well-known/agent-card.json":
            return httpx.Response(
                200,
                json={
                    "name": "Auth Agent",
                    "url": "https://api.example.com/a2a",
                    "skills": ["search"],
                },
                headers={"Content-Type": "application/json"},
            )
        if url == "https://api.example.com/.well-known/mcp/server-card.json":
            return httpx.Response(
                200,
                json={
                    "name": "POST-only MCP",
                    "endpoint": "https://api.example.com/mcp",
                },
                headers={"Content-Type": "application/json"},
            )
        if url == "https://api.example.com/a2a":
            return httpx.Response(401, text="Unauthorized")
        if url == "https://api.example.com/mcp":
            return httpx.Response(405, text="Method Not Allowed")
        return httpx.Response(404)

    # Standard mode does not probe endpoints
    std_report = _run_check(constrained_handler, final_url="https://api.example.com/", depth="standard")
    assert std_report.agent_card.endpoint_check is None
    assert std_report.mcp_server_card.endpoint_check is None
    assert "https://api.example.com/a2a" not in requested
    assert "https://api.example.com/mcp" not in requested

    # Deep mode treats 401 and 405 as reachable with auth_or_method_constrained=True
    deep_ok = _run_check(
        constrained_handler,
        final_url="https://api.example.com/",
        depth="deep",
        deep_deadline=time.monotonic() + 5.0,
    )
    assert deep_ok.passed is True
    assert deep_ok.agent_card.endpoint_check is not None
    assert deep_ok.agent_card.endpoint_check.reachable is True
    assert deep_ok.agent_card.endpoint_check.auth_or_method_constrained is True
    assert deep_ok.agent_card.endpoint_check.status_code == 401
    assert deep_ok.mcp_server_card.endpoint_check is not None
    assert deep_ok.mcp_server_card.endpoint_check.reachable is True
    assert deep_ok.mcp_server_card.endpoint_check.auth_or_method_constrained is True
    assert deep_ok.mcp_server_card.endpoint_check.status_code == 405

    # Broken endpoints (404 / 500 / SSRF) fail with explicit findings
    async def block_private(url: str) -> None:
        if "127.0.0.1" in url:
            raise ValueError("Private address blocked")

    def broken_handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url == "https://api.example.com/.well-known/agent-card.json":
            return httpx.Response(
                200,
                json={
                    "name": "Missing Endpoint Agent",
                    "url": "https://api.example.com/a2a-missing",
                    "skills": ["search"],
                },
                headers={"Content-Type": "application/json"},
            )
        if url == "https://api.example.com/.well-known/mcp/server-card.json":
            return httpx.Response(
                200,
                json={
                    "name": "SSRF MCP",
                    "endpoint": "http://127.0.0.1/mcp",
                },
                headers={"Content-Type": "application/json"},
            )
        return httpx.Response(404)

    deep_broken = _run_check(
        broken_handler,
        final_url="https://api.example.com/",
        depth="deep",
        deep_deadline=time.monotonic() + 5.0,
        validate_url=block_private,
    )
    assert deep_broken.passed is False
    assert deep_broken.agent_card.passed is False
    assert deep_broken.agent_card.endpoint_check is not None
    assert deep_broken.agent_card.endpoint_check.reachable is False
    assert any(f.code == "agent_card_endpoint_unreachable" for f in deep_broken.agent_card.findings)

    assert deep_broken.mcp_server_card.passed is False
    assert deep_broken.mcp_server_card.endpoint_check is not None
    assert deep_broken.mcp_server_card.endpoint_check.reachable is False
    assert any(f.code == "mcp_server_card_endpoint_ssrf_blocked" for f in deep_broken.mcp_server_card.findings)
