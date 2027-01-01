import asyncio
import io
import json

from fastapi.testclient import TestClient
import httpx

from app import auditor, reports
from app.config import settings
from app.discovery import scan_sitemap_stream
from app.main import app
from app.models import AuditResponse, JavaScriptReport
from app.site_sampler import (
    run_site_sample,
    section_prefix_for_url,
    select_stratified_candidates,
)


def _healthy_html(
    *,
    title: str,
    canonical: str | None,
    schema_type: str | None = "Article",
    meta_robots: str | None = None,
) -> str:
    canonical_tag = f'<link rel="canonical" href="{canonical}">' if canonical else ""
    robots_tag = f'<meta name="robots" content="{meta_robots}">' if meta_robots else ""
    schema_block = ""
    if schema_type:
        ld = {
            "@context": "https://schema.org",
            "@type": schema_type,
            "headline": title,
            "author": {"@type": "Person", "name": "Jane Doe"},
            "publisher": {"@type": "Organization", "name": "Example Corp"},
            "datePublished": "2026-01-15",
            "dateModified": "2026-02-10",
        }
        schema_block = f'<script type="application/ld+json">{json.dumps(ld)}</script>'
    body_words = " ".join(["Structured documentation content for AI crawlers and agents."] * 15)
    return (
        f'<!doctype html><html lang="en"><head>'
        f"<title>{title}</title>"
        f'<meta name="description" content="Summary for {title}.">'
        f"{canonical_tag}{robots_tag}{schema_block}"
        f"</head><body><main><article>"
        f"<h1>{title}</h1>"
        f'<h2 id="overview">Overview</h2>'
        f"<p>{body_words}</p>"
        f"</article></main></body></html>"
    )


def _patch_httpx_client(monkeypatch, handler):
    real_async_client = httpx.AsyncClient
    transport = httpx.MockTransport(handler)

    def _client_factory(*args, **kwargs):
        kwargs["transport"] = transport
        return real_async_client(*args, **kwargs)

    monkeypatch.setattr(auditor.httpx, "AsyncClient", _client_factory)


def test_section_prefix_and_stratified_selection():
    assert section_prefix_for_url("https://example.com/") == "/"
    assert section_prefix_for_url("https://example.com/Docs/Getting-Started") == "/docs"
    assert section_prefix_for_url("https://example.com/blog/post-1?ref=home#top") == "/blog"

    sitemap_urls = [
        "https://example.com/",  # primary URL - excluded
        "https://example.com/docs/a",
        "https://example.com/docs/b",
        "https://example.com/docs/c",
        "https://example.com/docs/d",
        "https://example.com/blog/1",
        "https://example.com/blog/2",
        "https://example.com/products/x",
        "https://other.example.org/docs/external",  # cross-origin - excluded
    ]
    llms_urls = [
        "https://example.com/docs/a#intro",  # duplicate of sitemap URL -> merged as "both"
        "https://example.com/pricing/enterprise",
        "https://example.com/blog/1/",  # normalized duplicate of /blog/1
    ]

    result = select_stratified_candidates(
        primary_urls=["https://example.com/"],
        sitemap_urls=sitemap_urls,
        llms_urls=llms_urls,
        max_pages=5,
        max_per_section=2,
    )

    assert result.total_candidates == 8
    assert result.sitemap_candidates == 7
    assert result.llms_candidates == 3
    assert result.capped_by_limit is True
    assert len(result.selected) == 5

    # Round 1 picks one from each distinct section: /docs, /blog, /products, /pricing
    first_four_sections = [c.section for c in result.selected[:4]]
    assert first_four_sections == ["/docs", "/blog", "/products", "/pricing"]
    # Round 2 picks second /docs item
    assert result.selected[4].section == "/docs"

    by_url = {c.url: c for c in result.selected}
    assert by_url["https://example.com/docs/a"].source == "both"
    assert by_url["https://example.com/pricing/enterprise"].source == "llms"
    assert by_url["https://example.com/products/x"].source == "sitemap"


def test_scan_sitemap_stream_collects_bounded_stratified_candidates():
    urls = (
        ["https://example.com/"]
        + [f"https://example.com/docs/p{i}" for i in range(6)]
        + [f"https://example.com/blog/p{i}" for i in range(6)]
        + [f"https://example.com/products/p{i}" for i in range(6)]
    )
    xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
        + "".join(f"<url><loc>{u}</loc></url>" for u in urls)
        + "</urlset>"
    ).encode("utf-8")

    # Disabled by default -> zero candidates collected
    disabled_scan = scan_sitemap_stream(
        io.BytesIO(xml),
        sitemap_url="https://example.com/sitemap.xml",
        target_normalized_url="https://example.com/",
    )
    assert disabled_scan.valid is True
    assert disabled_scan.sample_candidates == []

    # Enabled with per-section cap=2 and total cap=5
    enabled_scan = scan_sitemap_stream(
        io.BytesIO(xml),
        sitemap_url="https://example.com/sitemap.xml",
        target_normalized_url="https://example.com/",
        collect_sample_candidates=True,
        max_candidates_per_section=2,
        max_total_candidates=5,
    )
    assert enabled_scan.valid is True
    assert enabled_scan.matched_target is True
    assert len(enabled_scan.sample_candidates) == 5
    assert "https://example.com/" not in enabled_scan.sample_candidates
    assert sum(1 for u in enabled_scan.sample_candidates if "/docs/" in u) == 2
    assert sum(1 for u in enabled_scan.sample_candidates if "/blog/" in u) == 2
    assert sum(1 for u in enabled_scan.sample_candidates if "/products/" in u) == 1


def test_api_audit_disabled_sampling_makes_no_extra_fetches_and_is_backward_compatible(monkeypatch):
    async def _allow_public(_url: str) -> None:
        return None

    async def _no_browser(url: str, raw_html: str, *, raw_snapshot=None, config=None):
        return (
            JavaScriptReport(
                raw_word_count=50,
                rendered_word_count=None,
                raw_to_rendered_ratio=None,
                js_reliant=None,
                rendering_available=False,
            ),
            None,
        )

    requested_paths: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requested_paths.append(request.url.path)
        if request.url.path == "/":
            return httpx.Response(
                200,
                text=_healthy_html(title="Home", canonical="https://example.com/"),
                headers={"content-type": "text/html; charset=utf-8"},
            )
        if request.url.path == "/robots.txt":
            return httpx.Response(
                200,
                text="User-agent: *\nAllow: /\nSitemap: https://example.com/sitemap.xml\n",
                headers={"content-type": "text/plain"},
            )
        if request.url.path == "/sitemap.xml":
            return httpx.Response(
                200,
                text=(
                    '<?xml version="1.0" encoding="UTF-8"?>'
                    '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
                    "<url><loc>https://example.com/</loc></url>"
                    "<url><loc>https://example.com/docs/guide</loc></url>"
                    "<url><loc>https://example.com/blog/post-1</loc></url>"
                    "</urlset>"
                ),
                headers={"content-type": "application/xml"},
            )
        return httpx.Response(404, text="Not Found")

    monkeypatch.setattr(auditor, "validate_public_url", _allow_public)
    monkeypatch.setattr(auditor, "check_javascript", _no_browser)
    _patch_httpx_client(monkeypatch, handler)

    client = TestClient(app)
    resp = client.post("/api/audit", json={"url": "https://example.com/"})
    assert resp.status_code == 200
    body = resp.json()
    assert body["site_sample"] is None
    assert "/docs/guide" not in requested_paths
    assert "/blog/post-1" not in requested_paths
    # Confirm model validates cleanly
    parsed = AuditResponse.model_validate(body)
    assert parsed.site_sample is None


def test_api_audit_with_sampling_enabled_evaluates_inner_templates_and_reuses_robots(monkeypatch):
    async def _allow_public(_url: str) -> None:
        return None

    async def _no_browser(url: str, raw_html: str, *, raw_snapshot=None, config=None):
        return (
            JavaScriptReport(
                raw_word_count=50,
                rendered_word_count=None,
                raw_to_rendered_ratio=None,
                js_reliant=None,
                rendering_available=False,
            ),
            None,
        )

    robots_fetches = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal robots_fetches
        path = request.url.path
        if path == "/":
            return httpx.Response(
                200,
                text=_healthy_html(title="Home", canonical="https://example.com/"),
                headers={"content-type": "text/html; charset=utf-8"},
            )
        if path == "/robots.txt":
            robots_fetches += 1
            return httpx.Response(
                200,
                text=(
                    "User-agent: *\n"
                    "Allow: /\n"
                    "Disallow: /admin/\n"
                    "Sitemap: https://example.com/sitemap.xml\n"
                ),
                headers={"content-type": "text/plain"},
            )
        if path == "/sitemap.xml":
            return httpx.Response(
                200,
                text=(
                    '<?xml version="1.0" encoding="UTF-8"?>'
                    '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
                    "<url><loc>https://example.com/</loc></url>"
                    "<url><loc>https://example.com/docs/guide</loc></url>"
                    "<url><loc>https://example.com/blog/broken</loc></url>"
                    "<url><loc>https://example.com/products/widget</loc></url>"
                    "<url><loc>https://example.com/admin/secret</loc></url>"
                    "</urlset>"
                ),
                headers={"content-type": "application/xml"},
            )
        if path == "/llms.txt":
            return httpx.Response(
                200,
                text=(
                    "# Example Docs\n\n"
                    "> Product documentation.\n\n"
                    "## Guides\n"
                    "- [Guide](https://example.com/docs/guide): Main guide\n"
                    "- [Noindex](https://example.com/legal/terms): Terms page\n"
                    "- [NoSchema](https://example.com/pricing/plans): Pricing page\n"
                ),
                headers={"content-type": "text/markdown"},
            )
        if path == "/docs/guide":
            return httpx.Response(
                200,
                text=_healthy_html(title="Docs Guide", canonical="https://example.com/docs/guide"),
                headers={"content-type": "text/html; charset=utf-8"},
            )
        if path == "/blog/broken":
            return httpx.Response(404, text="Not Found", headers={"content-type": "text/html"})
        if path == "/products/widget":
            return httpx.Response(
                200,
                text=_healthy_html(
                    title="Widget",
                    canonical="https://example.com/products/other-widget",
                ),
                headers={"content-type": "text/html; charset=utf-8"},
            )
        if path == "/admin/secret":
            return httpx.Response(
                200,
                text=_healthy_html(title="Admin", canonical="https://example.com/admin/secret"),
                headers={"content-type": "text/html; charset=utf-8"},
            )
        if path == "/legal/terms":
            return httpx.Response(
                200,
                text=_healthy_html(
                    title="Terms",
                    canonical="https://example.com/legal/terms",
                    meta_robots="noindex, noai",
                ),
                headers={
                    "content-type": "text/html; charset=utf-8",
                    "x-robots-tag": "noindex",
                },
            )
        if path == "/pricing/plans":
            return httpx.Response(
                200,
                text=_healthy_html(
                    title="Pricing",
                    canonical="https://example.com/pricing/plans",
                    schema_type=None,
                ),
                headers={"content-type": "text/html; charset=utf-8"},
            )
        return httpx.Response(404, text="Not Found")

    monkeypatch.setattr(auditor, "validate_public_url", _allow_public)
    monkeypatch.setattr(auditor, "check_javascript", _no_browser)
    _patch_httpx_client(monkeypatch, handler)

    client = TestClient(app)
    resp = client.post(
        "/api/audit",
        json={
            "url": "https://example.com/",
            "llms_link_check_mode": "syntax",
            "sample_pages": True,
            "max_sample_pages": 10,
        },
    )
    assert resp.status_code == 200
    body = resp.json()
    sample = body["site_sample"]
    assert sample is not None
    assert sample["enabled"] is True
    assert sample["sampled_count"] == 6
    assert sample["sitemap_candidates"] == 4
    assert sample["llms_candidates"] == 3
    assert sample["total_candidates"] == 6
    assert sample["truncated"] is False
    # Root robots.txt must be fetched only ONCE and reused for all sampled pages
    assert robots_fetches == 1

    pages_by_url = {p["url"]: p for p in sample["pages"]}

    guide = pages_by_url["https://example.com/docs/guide"]
    assert guide["source"] == "both"
    assert guide["passed"] is True
    assert guide["http_ok"] is True
    assert guide["canonical_passed"] is True
    assert guide["schema_present"] is True
    assert guide["robots_allowed"] is True

    broken = pages_by_url["https://example.com/blog/broken"]
    assert broken["status_code"] == 404
    assert broken["http_ok"] is False
    assert broken["passed"] is False
    assert any(f["code"] == "sampled_page_http_error" for f in broken["findings"])

    widget = pages_by_url["https://example.com/products/widget"]
    assert widget["canonical_status"] == "same_origin_mismatch"
    assert widget["canonical_passed"] is False
    assert widget["passed"] is False
    assert any(f["code"] == "sampled_page_canonical_mismatch" for f in widget["findings"])

    admin = pages_by_url["https://example.com/admin/secret"]
    assert admin["robots_allowed"] is False
    assert len(admin["robots_blocked_agents"]) > 0
    assert admin["passed"] is False
    assert any(f["code"] == "sampled_page_robots_blocked" for f in admin["findings"])

    terms = pages_by_url["https://example.com/legal/terms"]
    assert terms["directives_passed"] is False
    assert terms["passed"] is False
    assert any(f["code"] == "sampled_page_directive_blocked" for f in terms["findings"])

    pricing = pages_by_url["https://example.com/pricing/plans"]
    assert pricing["schema_present"] is False
    assert pricing["passed"] is False
    assert any(f["code"] == "sampled_page_schema_missing" for f in pricing["findings"])

    # Section summaries and pass rates are populated
    section_names = {s["section"] for s in sample["sections"]}
    assert {"/docs", "/blog", "/products", "/admin", "/legal", "/pricing"} == section_names
    assert sample["pass_rates"]["http_status"] == round(5 / 6, 3)
    assert sample["pass_rates"]["robots"] == round(5 / 6, 3)
    assert sample["pass_rates"]["directives"] == round(5 / 6, 3)
    assert sample["pass_rates"]["canonical"] == round(4 / 5, 3)
    assert sample["pass_rates"]["schema"] == round(4 / 5, 3)


def test_sampled_redirect_ssrf_is_blocked_without_requesting_private_host():
    requested_urls: list[str] = []

    async def strict_validate(url: str) -> None:
        if "127.0.0.1" in url or "169.254.169.254" in url:
            raise ValueError("Private, loopback, or reserved network addresses are not allowed")

    def handler(request: httpx.Request) -> httpx.Response:
        requested_urls.append(str(request.url))
        if request.url.path == "/products/redirect-ssrf":
            return httpx.Response(
                302,
                headers={"location": "http://127.0.0.1/internal-admin"},
            )
        if request.url.path == "/docs/safe":
            return httpx.Response(
                200,
                text=_healthy_html(title="Safe Docs", canonical="https://example.com/docs/safe"),
                headers={"content-type": "text/html; charset=utf-8"},
            )
        return httpx.Response(404, text="Not Found")

    async def _run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            return await run_site_sample(
                client,
                primary_urls=["https://example.com/"],
                sitemap_urls=[
                    "https://example.com/products/redirect-ssrf",
                    "https://example.com/docs/safe",
                ],
                llms_urls=[],
                validate_url=strict_validate,
            )

    summary = asyncio.run(_run())
    assert all("127.0.0.1" not in u for u in requested_urls)
    assert summary.sampled_count == 2
    by_url = {p.url: p for p in summary.pages}
    blocked = by_url["https://example.com/products/redirect-ssrf"]
    assert blocked.ssrf_blocked is True
    assert blocked.passed is False
    assert any(f.code == "sampled_page_ssrf_blocked" for f in blocked.findings)
    assert by_url["https://example.com/docs/safe"].passed is True


def test_site_sampling_budget_exhaustion_returns_partial_results_with_warning(monkeypatch):
    async def _allow_public(_url: str) -> None:
        return None

    async def slow_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/docs/fast":
            return httpx.Response(
                200,
                text=_healthy_html(title="Fast", canonical="https://example.com/docs/fast"),
                headers={"content-type": "text/html; charset=utf-8"},
            )
        await asyncio.sleep(1.5)
        return httpx.Response(
            200,
            text=_healthy_html(title="Slow", canonical=str(request.url)),
            headers={"content-type": "text/html; charset=utf-8"},
        )

    monkeypatch.setattr(settings, "site_sample_budget_seconds", 0.25)
    monkeypatch.setattr(settings, "site_sample_page_timeout_seconds", 2.0)

    async def _run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(slow_handler)) as client:
            return await run_site_sample(
                client,
                primary_urls=["https://example.com/"],
                sitemap_urls=[
                    "https://example.com/docs/fast",
                    "https://example.com/blog/slow-1",
                    "https://example.com/products/slow-2",
                ],
                llms_urls=[],
                validate_url=_allow_public,
            )

    summary = asyncio.run(_run())
    assert summary.truncated is True
    assert summary.truncation_reason == "budget_exceeded"
    assert summary.completed_count >= 1
    assert summary.completed_count < 3
    assert any(
        f.code == "site_sample_budget_exceeded" and f.severity == "warning"
        for f in summary.findings
    )
    assert any(p.url == "https://example.com/docs/fast" and p.passed for p in summary.pages)


def test_site_sampling_page_cap_records_truncation_and_warning():
    async def _allow_public(_url: str) -> None:
        return None

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            text=_healthy_html(title="Page", canonical=str(request.url)),
            headers={"content-type": "text/html; charset=utf-8"},
        )

    async def _run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            return await run_site_sample(
                client,
                primary_urls=["https://example.com/"],
                sitemap_urls=[
                    "https://example.com/docs/a",
                    "https://example.com/blog/b",
                    "https://example.com/products/c",
                    "https://example.com/pricing/d",
                ],
                llms_urls=[],
                max_pages=2,
                validate_url=_allow_public,
            )

    summary = asyncio.run(_run())
    assert summary.total_candidates == 4
    assert summary.selected_count == 2
    assert summary.sampled_count == 2
    assert summary.truncated is True
    assert summary.truncation_reason == "page_cap"
    assert any(f.code == "site_sample_capped" and f.severity == "warning" for f in summary.findings)


def test_site_sampling_runs_lightweight_js_render_parity_on_bounded_subset(monkeypatch):
    async def _allow_public(_url: str) -> None:
        return None

    render_calls: list[str] = []

    async def fake_check_js(url: str, raw_html: str, *, raw_snapshot=None, config=None):
        render_calls.append(url)
        return (
            JavaScriptReport(
                raw_word_count=20,
                rendered_word_count=200,
                raw_to_rendered_ratio=0.1,
                js_reliant=True,
                rendering_available=True,
            ),
            raw_html,
        )

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            text=_healthy_html(title="Page", canonical=str(request.url)),
            headers={"content-type": "text/html; charset=utf-8"},
        )

    monkeypatch.setattr(settings, "site_sample_max_render_pages", 1)

    async def _run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            return await run_site_sample(
                client,
                primary_urls=["https://example.com/"],
                sitemap_urls=[
                    "https://example.com/docs/a",
                    "https://example.com/blog/b",
                    "https://example.com/products/c",
                ],
                llms_urls=[],
                rendering_available=True,
                validate_url=_allow_public,
                check_javascript_fn=fake_check_js,
            )

    summary = asyncio.run(_run())
    assert len(render_calls) == 1
    assert summary.rendered_count == 1
    rendered_pages = [p for p in summary.pages if p.render_checked]
    assert len(rendered_pages) == 1
    assert rendered_pages[0].js_reliant is True
    assert rendered_pages[0].render_parity_passed is False
    assert any(f.code == "sampled_page_js_reliant" for f in rendered_pages[0].findings)


def test_mcp_get_report_supports_optional_sampling(monkeypatch):
    async def _allow_public(_url: str) -> None:
        return None

    async def _no_browser(url: str, raw_html: str, *, raw_snapshot=None, config=None):
        return (
            JavaScriptReport(
                raw_word_count=50,
                rendered_word_count=None,
                raw_to_rendered_ratio=None,
                js_reliant=None,
                rendering_available=False,
            ),
            None,
        )

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/":
            return httpx.Response(
                200,
                text=_healthy_html(title="Home", canonical="https://example.com/"),
                headers={"content-type": "text/html; charset=utf-8"},
            )
        if path == "/robots.txt":
            return httpx.Response(
                200,
                text="User-agent: *\nAllow: /\nSitemap: https://example.com/sitemap.xml\n",
                headers={"content-type": "text/plain"},
            )
        if path == "/sitemap.xml":
            return httpx.Response(
                200,
                text=(
                    '<?xml version="1.0" encoding="UTF-8"?>'
                    '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
                    "<url><loc>https://example.com/</loc></url>"
                    "<url><loc>https://example.com/docs/api</loc></url>"
                    "<url><loc>https://example.com/blog/launch</loc></url>"
                    "</urlset>"
                ),
                headers={"content-type": "application/xml"},
            )
        if path in {"/docs/api", "/blog/launch"}:
            return httpx.Response(
                200,
                text=_healthy_html(title=path, canonical=f"https://example.com{path}"),
                headers={"content-type": "text/html; charset=utf-8"},
            )
        return httpx.Response(404, text="Not Found")

    monkeypatch.setattr(auditor, "validate_public_url", _allow_public)
    monkeypatch.setattr(auditor, "check_javascript", _no_browser)
    monkeypatch.setattr(settings, "mcp_api_key", "secret-key")
    _patch_httpx_client(monkeypatch, handler)

    client = TestClient(app)
    client.headers.update(
        {
            "Authorization": "Bearer secret-key",
            "Accept": "application/json, text/event-stream",
        }
    )

    resp = client.post(
        "/api/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "get_report",
                "arguments": {
                    "domain": "example.com",
                    "sample_pages": True,
                    "max_sample_pages": 2,
                },
            },
        },
    )
    assert resp.status_code == 200
    result = resp.json()["result"]
    assert not result.get("isError")
    structured = result["structuredContent"]
    assert structured["site_sample"] is not None
    assert structured["site_sample"]["sampled_count"] == 2
    assert {s["section"] for s in structured["site_sample"]["sections"]} == {"/docs", "/blog"}


def test_sitemap_index_sampling_collects_sibling_child_sitemaps_and_intermediate_redirect_directives(
    monkeypatch,
):
    async def _allow_public(_url: str) -> None:
        return None

    async def _no_browser(url: str, raw_html: str, *, raw_snapshot=None, config=None):
        return (
            JavaScriptReport(
                raw_word_count=50,
                rendered_word_count=None,
                raw_to_rendered_ratio=None,
                js_reliant=None,
                rendering_available=False,
            ),
            None,
        )

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/":
            return httpx.Response(
                200,
                text=_healthy_html(title="Home", canonical="https://example.com/"),
                headers={"content-type": "text/html; charset=utf-8"},
            )
        if path == "/robots.txt":
            return httpx.Response(
                200,
                text="User-agent: *\nAllow: /\nSitemap: https://example.com/sitemap_index.xml\n",
                headers={"content-type": "text/plain"},
            )
        if path == "/sitemap_index.xml":
            return httpx.Response(
                200,
                text=(
                    '<?xml version="1.0" encoding="UTF-8"?>'
                    '<sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
                    "<sitemap><loc>https://example.com/sitemap-pages.xml</loc></sitemap>"
                    "<sitemap><loc>https://example.com/sitemap-blog.xml</loc></sitemap>"
                    "<sitemap><loc>https://example.com/sitemap-docs.xml</loc></sitemap>"
                    "</sitemapindex>"
                ),
                headers={"content-type": "application/xml"},
            )
        if path == "/sitemap-pages.xml":
            return httpx.Response(
                200,
                text=(
                    '<?xml version="1.0" encoding="UTF-8"?>'
                    '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
                    "<url><loc>https://example.com/</loc></url>"
                    "</urlset>"
                ),
                headers={"content-type": "application/xml"},
            )
        if path == "/sitemap-blog.xml":
            return httpx.Response(
                200,
                text=(
                    '<?xml version="1.0" encoding="UTF-8"?>'
                    '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
                    "<url><loc>https://example.com/blog/old-post</loc></url>"
                    "</urlset>"
                ),
                headers={"content-type": "application/xml"},
            )
        if path == "/sitemap-docs.xml":
            return httpx.Response(
                200,
                text=(
                    '<?xml version="1.0" encoding="UTF-8"?>'
                    '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
                    "<url><loc>https://example.com/docs/intro</loc></url>"
                    "</urlset>"
                ),
                headers={"content-type": "application/xml"},
            )
        if path == "/blog/old-post":
            return httpx.Response(
                301,
                headers={
                    "location": "https://example.com/blog/new-post",
                    "x-robots-tag": "noindex",
                },
            )
        if path == "/blog/new-post":
            return httpx.Response(
                200,
                text=_healthy_html(title="New Post", canonical="https://example.com/blog/new-post"),
                headers={"content-type": "text/html; charset=utf-8"},
            )
        if path == "/docs/intro":
            return httpx.Response(
                200,
                text=_healthy_html(title="Docs Intro", canonical="https://example.com/docs/intro"),
                headers={"content-type": "text/html; charset=utf-8"},
            )
        return httpx.Response(404, text="Not Found")

    monkeypatch.setattr(auditor, "validate_public_url", _allow_public)
    monkeypatch.setattr(auditor, "check_javascript", _no_browser)
    _patch_httpx_client(monkeypatch, handler)

    report = asyncio.run(auditor.run_audit("https://example.com/", sample_pages=True))
    assert report.site_sample is not None
    assert report.site_sample.sampled_count == 2
    by_url = {p.url: p for p in report.site_sample.pages}
    assert "https://example.com/docs/intro" in by_url
    assert by_url["https://example.com/docs/intro"].passed is True

    redirected = by_url["https://example.com/blog/old-post"]
    assert redirected.redirect_count == 1
    assert redirected.final_url == "https://example.com/blog/new-post"
    assert redirected.directives_passed is False
    assert any(f.code == "sampled_page_directive_blocked" for f in redirected.findings)


def test_sampled_page_and_pass_rates_gate_on_schema_passed():
    async def _allow_public(_url: str) -> None:
        return None

    def _html_with_custom_scripts(*, title: str, canonical: str, scripts: list[str]) -> str:
        body_words = " ".join(["Structured documentation content for AI crawlers and agents."] * 15)
        script_tags = "".join(
            f'<script type="application/ld+json">{script}</script>' for script in scripts
        )
        return (
            f'<!doctype html><html lang="en"><head>'
            f"<title>{title}</title>"
            f'<meta name="description" content="Summary for {title}.">'
            f'<link rel="canonical" href="{canonical}">'
            f"{script_tags}"
            f"</head><body><main><article>"
            f"<h1>{title}</h1>"
            f'<h2 id="overview">Overview</h2>'
            f"<p>{body_words}</p>"
            f"</article></main></body></html>"
        )

    incomplete_article = json.dumps(
        {
            "@context": "https://schema.org",
            "@type": "Article",
        }
    )
    invalid_context_article = json.dumps(
        {
            "@context": "https://invalid.example.com",
            "@type": "Article",
            "headline": "Bad Context",
            "author": {"@type": "Person", "name": "Jane Doe"},
            "publisher": {"@type": "Organization", "name": "Example Corp"},
            "datePublished": "2026-01-15",
            "dateModified": "2026-02-10",
        }
    )

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/docs/valid":
            return httpx.Response(
                200,
                text=_healthy_html(title="Valid Docs", canonical="https://example.com/docs/valid"),
                headers={"content-type": "text/html; charset=utf-8"},
            )
        if path == "/blog/incomplete-article":
            return httpx.Response(
                200,
                text=_html_with_custom_scripts(
                    title="Incomplete Article",
                    canonical="https://example.com/blog/incomplete-article",
                    scripts=[incomplete_article],
                ),
                headers={"content-type": "text/html; charset=utf-8"},
            )
        if path == "/guides/bad-context":
            return httpx.Response(
                200,
                text=_html_with_custom_scripts(
                    title="Bad Context",
                    canonical="https://example.com/guides/bad-context",
                    scripts=[invalid_context_article],
                ),
                headers={"content-type": "text/html; charset=utf-8"},
            )
        if path == "/news/syntax-error":
            return httpx.Response(
                200,
                text=_html_with_custom_scripts(
                    title="Broken JSON-LD",
                    canonical="https://example.com/news/syntax-error",
                    scripts=[incomplete_article, "{not valid json"],
                ),
                headers={"content-type": "text/html; charset=utf-8"},
            )
        return httpx.Response(404, text="Not Found")

    async def _run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            return await run_site_sample(
                client,
                primary_urls=["https://example.com/"],
                sitemap_urls=[
                    "https://example.com/docs/valid",
                    "https://example.com/blog/incomplete-article",
                    "https://example.com/guides/bad-context",
                    "https://example.com/news/syntax-error",
                ],
                llms_urls=[],
                validate_url=_allow_public,
            )

    summary = asyncio.run(_run())
    assert summary.sampled_count == 4
    assert summary.passed is False

    by_url = {p.url: p for p in summary.pages}

    valid_page = by_url["https://example.com/docs/valid"]
    assert valid_page.schema_present is True
    assert valid_page.schema_passed is True
    assert valid_page.passed is True

    incomplete_page = by_url["https://example.com/blog/incomplete-article"]
    assert incomplete_page.schema_present is True
    assert incomplete_page.schema_passed is False
    assert incomplete_page.passed is False
    assert any(
        f.code == "sampled_page_schema_incomplete" and f.severity == "warning"
        for f in incomplete_page.findings
    )

    bad_context_page = by_url["https://example.com/guides/bad-context"]
    assert bad_context_page.schema_present is True
    assert bad_context_page.schema_passed is False
    assert bad_context_page.passed is False
    assert any(
        f.code == "sampled_page_schema_incomplete" and f.severity == "warning"
        for f in bad_context_page.findings
    )

    syntax_error_page = by_url["https://example.com/news/syntax-error"]
    assert syntax_error_page.schema_present is True
    assert syntax_error_page.schema_passed is False
    assert syntax_error_page.passed is False
    assert any(
        f.code == "sampled_page_schema_invalid" and f.severity == "error"
        for f in syntax_error_page.findings
    )
    assert not any(
        f.code == "sampled_page_schema_incomplete" for f in syntax_error_page.findings
    )

    sections_by_name = {s.section: s for s in summary.sections}
    assert sections_by_name["/docs"].pass_rates.schema_org == 1.0
    assert sections_by_name["/blog"].pass_rates.schema_org == 0.0
    assert "sampled_page_schema_incomplete" in sections_by_name["/blog"].top_issue_codes
    assert sections_by_name["/guides"].pass_rates.schema_org == 0.0
    assert "sampled_page_schema_incomplete" in sections_by_name["/guides"].top_issue_codes
    assert sections_by_name["/news"].pass_rates.schema_org == 0.0
    assert summary.pass_rates.schema_org == round(1 / 4, 3)

    serialized = summary.model_dump(by_alias=True)
    assert serialized["pass_rates"]["schema"] == round(1 / 4, 3)
    serialized_sections = {s["section"]: s for s in serialized["sections"]}
    assert serialized_sections["/docs"]["pass_rates"]["schema"] == 1.0
    assert serialized_sections["/blog"]["pass_rates"]["schema"] == 0.0
    assert serialized_sections["/guides"]["pass_rates"]["schema"] == 0.0
    assert serialized_sections["/news"]["pass_rates"]["schema"] == 0.0


