import asyncio
from types import SimpleNamespace

import httpx
from fastapi.testclient import TestClient
from playwright.async_api import Error as PlaywrightError

from app import auditor
from app.auditor import (
    AI_AGENT_CATEGORIES,
    KEY_ENTITIES,
    MAX_SITEMAP_REDIRECTS,
    _body_word_count,
    check_discovery,
    check_javascript,
    check_llms_file,
    check_robots,
    extract_feeds,
    extract_provenance,
    extract_schema,
    parse_sitemap_xml,
    run_audit,
)
from app.main import app
from app.models import AgentRule, LLMsFileReport, LLMsReport, PageDirective, RobotsReport


def _mock_client(handler) -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


def _run_llms_check(url: str, handler, *, link_check_mode: str = "sampled") -> LLMsFileReport:
    async def _run():
        transport = httpx.MockTransport(handler)
        async with httpx.AsyncClient(transport=transport) as client:
            return await check_llms_file(client, url, link_check_mode=link_check_mode)  # type: ignore[arg-type]

    return asyncio.run(_run())


def test_body_word_count_ignores_head():
    assert _body_word_count("<head><title>ignore me</title></head><body>Count these three</body>") == 3


def test_body_word_count_returns_zero_without_body():
    assert _body_word_count("<html><head><title>Only head</title></head></html>") == 0


def test_body_word_count_ignores_non_visible_tags():
    html = """
    <body>
      <h1>Visible heading</h1>
      <script>const greeting = "ignored inline script words"; console.log(greeting);</script>
      <script id="__NEXT_DATA__" type="application/json">
        {"props":{"pageProps":{"title":"Hydration payload words that must not be counted"}}}
      </script>
      <style>.hero { content: "ignored css words"; color: red; }</style>
      <noscript>Please enable JavaScript to view this app<style>.ns { display: block; }</style></noscript>
      <template><p>Template content should not count</p><script>var nested = 1;</script></template>
      <svg viewBox="0 0 100 100"><title>Ignored icon title</title><text>Ignored SVG text</text></svg>
      <div hidden>Hidden modal content should not count</div>
      <span aria-hidden="true">Aria hidden decorative label</span>
      <p>Visible paragraph text</p>
    </body>
    """
    assert _body_word_count(html) == 5


def test_extract_schema_finds_nested_types_and_invalid_scripts():
    html = '''
      <script type="application/ld+json">{"@graph":[{"@type":"Organization"},{"@type":["WebSite", "Thing"]}]}</script>
      <script type="application/ld+json">not json</script>
    '''
    report = extract_schema(html)
    assert report.script_count == 2
    assert report.invalid_script_count == 1
    assert report.key_entities["Organization"] is True
    assert report.key_entities["Article"] is False
    assert report.passed is False
    assert report.valid_context_count == 0
    assert report.has_entity_links is False
    assert report.rendered_only_types is None
    checks_by_type = {check.entity_type: check for check in report.entity_checks}
    assert checks_by_type["Organization"].complete is False
    assert checks_by_type["Organization"].missing_properties == ["name", "url"]
    assert checks_by_type["WebSite"].complete is False
    assert checks_by_type["WebSite"].missing_properties == ["name", "url"]
    assert any("@context" in issue for issue in report.issues)


def test_extract_schema_rejects_empty_object_and_bare_stub():
    empty_report = extract_schema('<script type="application/ld+json">{}</script>')
    assert empty_report.script_count == 1
    assert empty_report.invalid_script_count == 0
    assert empty_report.valid_context_count == 0
    assert empty_report.passed is False
    assert any("@context" in issue for issue in empty_report.issues)

    stub_report = extract_schema('<script type="application/ld+json">{"@type": "Organization"}</script>')
    assert stub_report.script_count == 1
    assert stub_report.invalid_script_count == 0
    assert stub_report.valid_context_count == 0
    assert stub_report.passed is False
    assert len(stub_report.entity_checks) == 1
    assert stub_report.entity_checks[0].entity_type == "Organization"
    assert stub_report.entity_checks[0].complete is False
    assert stub_report.entity_checks[0].missing_properties == ["name", "url"]
    assert any("@context" in issue for issue in stub_report.issues)
    assert any("name, url" in issue for issue in stub_report.issues)


def test_extract_schema_validates_context_forms():
    valid_contexts = [
        '"https://schema.org"',
        '"http://schema.org/"',
        '["https://schema.org", {"@language": "en"}]',
        '{"@vocab": "https://schema.org/"}',
    ]
    for ctx in valid_contexts:
        html = (
            '<script type="application/ld+json">'
            f'{{"@context": {ctx}, "@type": "Organization", "name": "Acme", "url": "https://acme.example"}}'
            "</script>"
        )
        report = extract_schema(html)
        assert report.valid_context_count == 1, f"Expected valid context for {ctx}"
        assert report.passed is True, f"Expected passed=True for {ctx}"

    invalid_contexts = [
        '"https://example.com"',
        '"https://schema.org.evil.com"',
        '{"@vocab": "https://example.com/vocab"}',
    ]
    for ctx in invalid_contexts:
        html = (
            '<script type="application/ld+json">'
            f'{{"@context": {ctx}, "@type": "Organization", "name": "Acme", "url": "https://acme.example"}}'
            "</script>"
        )
        report = extract_schema(html)
        assert report.valid_context_count == 0, f"Expected invalid context for {ctx}"
        assert report.passed is False, f"Expected passed=False for {ctx}"


def test_extract_schema_tracks_all_twelve_key_entities_and_required_properties():
    expected_entities = {
        "Organization",
        "WebSite",
        "Article",
        "NewsArticle",
        "TechArticle",
        "BlogPosting",
        "ScholarlyArticle",
        "Product",
        "FAQPage",
        "HowTo",
        "Person",
        "SoftwareApplication",
        "Dataset",
        "BreadcrumbList",
        "ImageObject",
        "VideoObject",
        "AudioObject",
        "MediaObject",
        "LocalBusiness",
        "Event",
        "Course",
        "ClaimReview",
        "Recipe",
        "QAPage",
        "WebApplication",
        "NewsMediaOrganization",
        "Review",
        "WebPage",
        "ProfilePage",
        "ItemList",
    }
    assert set(KEY_ENTITIES) == expected_entities

    html = '''
      <script type="application/ld+json">
      {
        "@context": "https://schema.org",
        "@graph": [
          {"@type": "Article", "headline": "GEO Guide", "author": {"@type": "Person", "name": "Ada"}, "datePublished": "2026-01-01"},
          {"@type": "FAQPage", "mainEntity": [{"@type": "Question", "name": "What is GEO?", "acceptedAnswer": {"@type": "Answer", "text": "Generative Engine Optimization."}}]},
          {"@type": "Product", "name": "Widget"}
        ]
      }
      </script>
    '''
    report = extract_schema(html)
    assert set(report.key_entities.keys()) == expected_entities
    assert report.key_entities["Article"] is True
    assert report.key_entities["Person"] is True
    assert report.key_entities["FAQPage"] is True
    assert report.key_entities["Product"] is True
    assert report.key_entities["HowTo"] is False
    # Product is an incomplete primary content entity (missing 'offers'), so schema fails
    assert report.passed is False

    checks = {check.entity_type: check for check in report.entity_checks}
    assert checks["Article"].complete is True
    assert checks["Article"].missing_properties == []
    assert checks["Person"].complete is True
    assert checks["FAQPage"].complete is True
    assert checks["Product"].complete is False
    assert checks["Product"].missing_properties == ["offers"]


def test_extract_schema_detects_entity_links():
    without_links = extract_schema(
        '<script type="application/ld+json">'
        '{"@context": "https://schema.org", "@type": "Organization", "name": "Acme", "url": "https://acme.example", "sameAs": []}'
        "</script>"
    )
    assert without_links.passed is True
    assert without_links.has_entity_links is False

    for field, value in [
        ("@id", '"https://acme.example/#org"'),
        ("sameAs", '["https://en.wikipedia.org/wiki/Acme"]'),
        ("publisher", '{"@type": "Organization", "name": "Acme", "url": "https://acme.example"}'),
        ("author", '{"@type": "Person", "name": "Ada"}'),
    ]:
        with_links = extract_schema(
            '<script type="application/ld+json">'
            f'{{"@context": "https://schema.org", "@type": "Organization", "name": "Acme", "url": "https://acme.example", "{field}": {value}}}'
            "</script>"
        )
        assert with_links.has_entity_links is True, f"Expected has_entity_links=True for {field}"


def test_extract_schema_diffs_rendered_only_types():
    raw_html = "<html><body><h1>SPA</h1></body></html>"
    rendered_html = '''
      <html><body>
        <script type="application/ld+json">
          {"@context": "https://schema.org", "@type": "Product", "name": "Widget", "offers": {"@type": "Offer", "price": "10", "priceCurrency": "USD"}}
        </script>
      </body></html>
    '''
    report = extract_schema(raw_html, rendered_html=rendered_html)
    assert report.passed is False
    assert report.types == []
    assert report.rendered_only_types == ["Offer", "Product"]
    assert any("Rendered-only" in issue for issue in report.issues)

    same_report = extract_schema(rendered_html, rendered_html=rendered_html)
    assert same_report.passed is True
    assert same_report.rendered_only_types == []

    unavailable_report = extract_schema(rendered_html, rendered_html=None)
    assert unavailable_report.passed is True
    assert unavailable_report.rendered_only_types is None


def test_javascript_check_reports_unavailable_browser(monkeypatch):
    async def unavailable_browser(url: str) -> str:
        raise PlaywrightError("Executable doesn't exist")

    monkeypatch.setattr(auditor, "render_html", unavailable_browser)

    report, rendered_html = asyncio.run(check_javascript("https://example.com", "<body>Raw content</body>"))

    assert rendered_html is None
    assert report.rendering_available is False
    assert report.error == (
        "Browser rendering is unavailable in this deployment; "
        "JavaScript reliance could not be evaluated."
    )
    assert report.raw_word_count == 2
    assert report.rendered_word_count is None
    assert report.raw_to_rendered_ratio is None
    assert report.js_reliant is None
    assert report.raw_primary_word_count == 2
    assert report.rendered_primary_word_count is None
    assert report.primary_raw_to_rendered_ratio is None


def test_javascript_check_compares_rendered_content(monkeypatch):
    async def rendered_page(url: str) -> str:
        return "<body>one two three four five six</body>"

    monkeypatch.setattr(auditor, "render_html", rendered_page)

    report, rendered_html = asyncio.run(check_javascript("https://example.com", "<body>one</body>"))

    assert rendered_html == "<body>one two three four five six</body>"
    assert report.rendering_available is True
    assert report.error is None
    assert report.raw_to_rendered_ratio == 0.167
    assert report.js_reliant is True


def test_javascript_check_detects_js_reliance_despite_inline_scripts_and_styles(monkeypatch):
    raw_html = """
    <body>
      <div id="root"></div>
      <style>
        body { font-family: sans-serif; background: white; color: black; margin: 0; padding: 0; }
        .container { display: flex; flex-direction: column; align-items: center; }
      </style>
      <script id="__NEXT_DATA__" type="application/json">
        {"props":{"pageProps":{"items":["alpha","beta","gamma","delta","epsilon","zeta","eta","theta"]}}}
      </script>
      <script>
        function bootstrapApp(config) {
          const message = "client rendered application bundle initialization payload";
          return message + config.version;
        }
      </script>
    </body>
    """
    rendered_html = """
    <body>
      <div id="root">
        <h1>Rendered Application</h1>
        <p>This content is only visible after client side JavaScript runs in the browser.</p>
      </div>
      <style>body { color: black; }</style>
      <script>console.log("hydrated");</script>
    </body>
    """

    async def rendered_page(url: str) -> str:
        return rendered_html

    monkeypatch.setattr(auditor, "render_html", rendered_page)

    report, _ = asyncio.run(check_javascript("https://example.com", raw_html))

    assert report.rendering_available is True
    assert report.error is None
    assert report.raw_word_count == 0
    assert report.rendered_word_count == 15
    assert report.raw_to_rendered_ratio == 0.0
    assert report.js_reliant is True


def test_javascript_check_handles_zero_visible_words_without_division_error(monkeypatch):
    only_non_visible = "<body><script>var a = 1;</script><style>body{}</style></body>"

    async def rendered_page(url: str) -> str:
        return only_non_visible

    monkeypatch.setattr(auditor, "render_html", rendered_page)

    report, _ = asyncio.run(check_javascript("https://example.com", only_non_visible))

    assert report.rendering_available is True
    assert report.error is None
    assert report.raw_word_count == 0
    assert report.rendered_word_count == 0
    assert report.raw_to_rendered_ratio == 1.0
    assert report.js_reliant is False
    assert report.raw_primary_word_count == 0
    assert report.rendered_primary_word_count == 0
    assert report.primary_raw_to_rendered_ratio == 1.0


def test_javascript_check_flags_spa_with_large_ssr_shell_and_empty_main(monkeypatch):
    header_words = " ".join(f"nav{i}" for i in range(50))
    footer_words = " ".join(f"foot{i}" for i in range(50))
    main_words = " ".join(f"article{i}" for i in range(80))

    raw_html = f"""
    <body>
      <header><nav>{header_words}</nav></header>
      <main></main>
      <footer>{footer_words}</footer>
    </body>
    """
    rendered_html = f"""
    <body>
      <header><nav>{header_words}</nav></header>
      <main><h1>Client Rendered Article</h1><p>{main_words}</p></main>
      <footer>{footer_words}</footer>
    </body>
    """

    async def rendered_page(url: str) -> str:
        return rendered_html

    monkeypatch.setattr(auditor, "render_html", rendered_page)

    report, _ = asyncio.run(check_javascript("https://example.com", raw_html))

    assert report.rendering_available is True
    assert report.raw_word_count == 100
    assert report.rendered_word_count == 183
    assert report.raw_to_rendered_ratio == round(100 / 183, 3)
    assert report.raw_primary_word_count == 0
    assert report.rendered_primary_word_count == 83
    assert report.primary_raw_to_rendered_ratio == 0.0
    assert report.js_reliant is True


def test_javascript_check_passes_ssr_page_even_when_js_injects_boilerplate_and_hidden_widgets(monkeypatch):
    primary_words = " ".join(f"content{i}" for i in range(60))
    injected_boilerplate = " ".join(f"promo{i}" for i in range(200))
    hidden_widget = " ".join(f"modal{i}" for i in range(150))

    raw_html = f"""
    <body>
      <main>
        <h1>Server Rendered Documentation</h1>
        <p>{primary_words}</p>
      </main>
    </body>
    """
    rendered_html = f"""
    <body>
      <main>
        <h1>Server Rendered Documentation</h1>
        <p>{primary_words}</p>
        <div hidden>{hidden_widget}</div>
        <div aria-hidden="true">{hidden_widget}</div>
      </main>
      <aside>{injected_boilerplate}</aside>
      <footer>{injected_boilerplate}</footer>
    </body>
    """

    async def rendered_page(url: str) -> str:
        return rendered_html

    monkeypatch.setattr(auditor, "render_html", rendered_page)

    report, _ = asyncio.run(check_javascript("https://example.com", raw_html))

    assert report.rendering_available is True
    assert report.raw_primary_word_count == 63
    assert report.rendered_primary_word_count == 63
    assert report.primary_raw_to_rendered_ratio == 1.0
    assert report.js_reliant is False


def test_check_robots_extracts_sitemap_directives():
    robots_body = (
        "User-agent: *\n"
        "Allow: /\n"
        "Sitemap: https://example.com/sitemap-main.xml\n"
        "Sitemap: https://example.com/sitemap-news.xml\n"
    )

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url == httpx.URL("https://example.com/robots.txt"):
            return httpx.Response(200, text=robots_body)
        return httpx.Response(404)

    async def _run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            found = await check_robots(client, "https://example.com/")
            missing = await check_robots(client, "https://missing.example/")
            return found, missing

    found_report, missing_report = asyncio.run(_run())
    assert found_report.found is True
    assert found_report.passed is True
    assert found_report.sitemaps == [
        "https://example.com/sitemap-main.xml",
        "https://example.com/sitemap-news.xml",
    ]
    assert missing_report.found is False
    assert missing_report.passed is True
    assert missing_report.sitemaps == []


def test_parse_sitemap_xml_urlset_and_latest_lastmod():
    xml = """<?xml version="1.0" encoding="UTF-8"?>
    <urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"
            xmlns:image="http://www.google.com/schemas/sitemap-image/1.1">
      <url>
        <loc>https://example.com/</loc>
        <lastmod>2026-01-10</lastmod>
        <image:image>
          <image:loc>https://example.com/hero.png</image:loc>
        </image:image>
      </url>
      <url>
        <loc>https://example.com/blog</loc>
        <lastmod>2026-03-15T12:30:00Z</lastmod>
      </url>
      <url>
        <loc>https://example.com/about</loc>
        <lastmod>2026-03-15T10:00:00+02:00</lastmod>
      </url>
    </urlset>
    """
    valid, sitemap_type, url_count, latest_lastmod, error = parse_sitemap_xml(xml)
    assert valid is True
    assert sitemap_type == "urlset"
    assert url_count == 3
    assert latest_lastmod == "2026-03-15T12:30:00Z"
    assert error is None


def test_parse_sitemap_xml_sitemapindex():
    xml = """<?xml version="1.0" encoding="UTF-8"?>
    <sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
      <sitemap>
        <loc>https://example.com/sitemap-posts.xml</loc>
        <lastmod>2026-02-01</lastmod>
      </sitemap>
      <sitemap>
        <loc>https://example.com/sitemap-pages.xml</loc>
        <lastmod>2026-04-20T08:00:00Z</lastmod>
      </sitemap>
    </sitemapindex>
    """
    valid, sitemap_type, url_count, latest_lastmod, error = parse_sitemap_xml(xml)
    assert valid is True
    assert sitemap_type == "sitemapindex"
    assert url_count == 2
    assert latest_lastmod == "2026-04-20T08:00:00Z"
    assert error is None


def test_parse_sitemap_xml_rejects_malformed_dtd_and_unknown_root():
    valid, sitemap_type, count, lastmod, error = parse_sitemap_xml("<urlset><url><loc>broken")
    assert valid is False
    assert sitemap_type is None
    assert count == 0
    assert lastmod is None
    assert error is not None and "Malformed XML" in error

    dtd_xml = '<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><urlset><url><loc>&xxe;</loc></url></urlset>'
    valid, _, _, _, error = parse_sitemap_xml(dtd_xml)
    assert valid is False
    assert error == "XML DTD and entity declarations are not allowed"

    valid, _, _, _, error = parse_sitemap_xml("<html><body>not a sitemap</body></html>")
    assert valid is False
    assert error == "Unsupported sitemap root element: html"


def test_extract_feeds_detects_rss_atom_and_json_feed():
    html = """
    <html>
      <head>
        <link rel="alternate" type="application/rss+xml; charset=utf-8" title="Main RSS" href="/rss.xml" />
        <link rel="alternate" type="application/atom+xml" title="Updates Atom" href="atom.xml" />
        <link rel="alternate" type="application/feed+json" href="https://cdn.example.com/feed.json" />
        <link rel="alternate" type="application/rss+xml" href="/rss.xml" />
        <link rel="alternate" type="text/html" hreflang="fr" href="/fr" />
        <link rel="stylesheet" type="text/css" href="/styles.css" />
      </head>
      <body>
        <link rel="alternate" type="application/rss+xml" href="/ignored-body-feed.xml" />
      </body>
    </html>
    """
    feeds = extract_feeds(html, "https://example.com/blog/index.html")
    assert [(f.url, f.type, f.title) for f in feeds] == [
        ("https://example.com/rss.xml", "application/rss+xml", "Main RSS"),
        ("https://example.com/blog/atom.xml", "application/atom+xml", "Updates Atom"),
        ("https://cdn.example.com/feed.json", "application/feed+json", None),
    ]


def test_check_discovery_blocks_private_sitemap_and_private_redirect(monkeypatch):
    fetched_urls: list[str] = []

    async def fake_validate(url: str) -> None:
        if "127.0.0.1" in url or "localhost" in url:
            raise ValueError("Private, loopback, or reserved network addresses are not allowed")

    def handler(request: httpx.Request) -> httpx.Response:
        fetched_urls.append(str(request.url))
        if str(request.url) == "https://example.com/redirect-sitemap.xml":
            return httpx.Response(302, headers={"location": "http://127.0.0.1/secret.xml"})
        return httpx.Response(200, text="<urlset></urlset>")

    monkeypatch.setattr(auditor, "validate_public_url", fake_validate)

    async def _run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            direct = await check_discovery(
                client,
                "https://example.com/",
                "https://example.com/",
                "<html><head></head><body></body></html>",
                ["http://127.0.0.1/sitemap.xml"],
            )
            redirected = await check_discovery(
                client,
                "https://example.com/",
                "https://example.com/",
                "<html><head></head><body></body></html>",
                ["https://example.com/redirect-sitemap.xml"],
            )
            return direct, redirected

    direct_report, redirect_report = asyncio.run(_run())
    assert direct_report.passed is False
    assert direct_report.sitemap_found is False
    assert "Private, loopback" in (direct_report.error or "")

    assert redirect_report.passed is False
    assert redirect_report.sitemap_found is False
    assert "Private, loopback" in (redirect_report.error or "")
    assert "http://127.0.0.1/secret.xml" not in fetched_urls


def test_check_discovery_fails_cleanly_after_max_sitemap_redirects(monkeypatch):
    async def allow_all(url: str) -> None:
        return None

    def handler(request: httpx.Request) -> httpx.Response:
        hop = int(request.url.path.rsplit("-", 1)[-1].split(".")[0])
        return httpx.Response(302, headers={"location": f"https://example.com/hop-{hop + 1}.xml"})

    monkeypatch.setattr(auditor, "validate_public_url", allow_all)

    async def _run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            return await check_discovery(
                client,
                "https://example.com/",
                "https://example.com/",
                "<html><head></head><body></body></html>",
                ["https://example.com/hop-0.xml"],
            )

    report = asyncio.run(_run())
    assert MAX_SITEMAP_REDIRECTS == 5
    assert report.passed is False
    assert report.sitemap_found is False
    assert report.sitemap_valid is False
    assert "Exceeded maximum sitemap redirects" in (report.error or "")


def test_run_audit_discovery_scenarios(monkeypatch):
    async def allow_all_public_urls(url: str) -> None:
        return None

    async def fake_render_html(url: str) -> str:
        return "<body>hello world from rendered page</body>"

    monkeypatch.setattr(auditor, "validate_public_url", allow_all_public_urls)
    monkeypatch.setattr(auditor, "render_html", fake_render_html)
    original_async_client = httpx.AsyncClient

    def run_with_responses(responses: dict[str, tuple[int, str]]):
        requested: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            requested.append(str(request.url))
            status, body = responses.get(str(request.url), (404, "Not Found"))
            return httpx.Response(status, text=body)

        def mock_async_client(*args, **kwargs):
            kwargs["transport"] = httpx.MockTransport(handler)
            return original_async_client(*args, **kwargs)

        monkeypatch.setattr(auditor.httpx, "AsyncClient", mock_async_client)
        result = asyncio.run(run_audit("https://example.com/"))
        return result, requested

    # 1. Valid declared urlset + RSS feed (inspects multiple declared sitemaps and probes feed)
    html_with_feed = (
        '<html><head><link rel="alternate" type="application/rss+xml" title="Blog" href="/feed.xml"></head>'
        "<body>hello world from raw page</body></html>"
    )
    urlset_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
        "<url><loc>https://example.com/</loc><lastmod>2026-05-01</lastmod></url>"
        "</urlset>"
    )
    report, requested = run_with_responses(
        {
            "https://example.com/": (200, html_with_feed),
            "https://example.com/robots.txt": (
                200,
                "User-agent: *\nAllow: /\nSitemap: https://example.com/custom.xml\nSitemap: https://example.com/second.xml\n",
            ),
            "https://example.com/custom.xml": (200, urlset_xml),
            "https://example.com/feed.xml": (200, "<rss></rss>"),
        }
    )
    assert report.robots.sitemaps == ["https://example.com/custom.xml", "https://example.com/second.xml"]
    assert report.discovery.sitemap_source == "robots"
    assert report.discovery.sitemap_url == "https://example.com/custom.xml"
    assert report.discovery.sitemap_found is True
    assert report.discovery.sitemap_valid is True
    assert report.discovery.sitemap_type == "urlset"
    assert report.discovery.url_count == 1
    assert report.discovery.latest_lastmod == "2026-05-01"
    assert report.discovery.sitemaps_checked == 2
    assert report.discovery.final_url_in_sitemap is True
    assert report.discovery.passed is True
    assert len(report.discovery.feeds) == 1
    assert report.discovery.feeds[0].url == "https://example.com/feed.xml"
    assert report.discovery.feeds[0].reachable is True
    assert report.discovery.feeds[0].status_code == 200
    assert report.discovery.reachable_feed_count == 1
    assert "https://example.com/second.xml" in requested
    assert "https://example.com/feed.xml" in requested

    # 2. Fallback to /sitemap.xml returning valid sitemapindex (follows bounded child sitemaps)
    sitemapindex_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
        "<sitemap><loc>https://example.com/part1.xml</loc><lastmod>2026-06-10</lastmod></sitemap>"
        "</sitemapindex>"
    )
    report, requested = run_with_responses(
        {
            "https://example.com/": (200, "<html><head></head><body>hello world</body></html>"),
            "https://example.com/robots.txt": (200, "User-agent: *\nAllow: /\n"),
            "https://example.com/sitemap.xml": (200, sitemapindex_xml),
        }
    )
    assert report.discovery.sitemap_source == "default"
    assert report.discovery.sitemap_type == "sitemapindex"
    assert report.discovery.url_count == 1
    assert report.discovery.latest_lastmod == "2026-06-10"
    assert report.discovery.passed is True
    assert "https://example.com/part1.xml" in requested

    # 3. Missing /sitemap.xml
    report, _ = run_with_responses(
        {
            "https://example.com/": (200, "<html><head></head><body>hello world</body></html>"),
            "https://example.com/robots.txt": (404, "Not Found"),
        }
    )
    assert report.discovery.sitemap_source == "default"
    assert report.discovery.sitemap_found is False
    assert report.discovery.sitemap_valid is False
    assert report.discovery.passed is False
    assert report.discovery.error == "HTTP 404"

    # 4. Malformed XML sitemap
    report, _ = run_with_responses(
        {
            "https://example.com/": (200, "<html><head></head><body>hello world</body></html>"),
            "https://example.com/robots.txt": (404, "Not Found"),
            "https://example.com/sitemap.xml": (200, "<urlset><unclosed>"),
        }
    )
    assert report.discovery.sitemap_found is True
    assert report.discovery.sitemap_valid is False
    assert report.discovery.passed is False
    assert report.discovery.error is not None and "Malformed XML" in report.discovery.error


def test_check_llms_file_accepts_valid_llms_txt():
    body = (
        "# Example Docs\n\n"
        "> Concise documentation guide for AI systems.\n\n"
        "## Core Guides\n\n"
        "- [Getting Started](https://example.com/docs/start)\n"
        "- [API Reference](https://example.com/docs/api)\n\n"
        "## Resources\n\n"
        "- [Changelog](https://example.com/changelog)\n"
    )
    report = _run_llms_check(
        "https://example.com/llms.txt",
        lambda request: httpx.Response(200, text=body, headers={"Content-Type": "text/markdown; charset=utf-8"}),
    )

    assert report.found is True
    assert report.valid_markdown is True
    assert report.has_h1 is True
    assert report.content_type == "text/markdown"
    assert report.byte_length == len(body.encode("utf-8"))
    assert report.truncated is False
    assert report.has_blockquote_summary is True
    assert report.section_count == 2
    assert report.link_count == 3
    assert report.issues == []
    assert report.error is None
    assert LLMsReport(passed=report.valid_markdown, files=[report]).passed is True


def test_check_llms_file_accepts_text_plain_with_blockquote_and_link():
    body = "# Example\n\n> Summary without H2 sections.\n\n- [Home](https://example.com)\n"
    report = _run_llms_check(
        "https://example.com/llms.txt",
        lambda request: httpx.Response(200, text=body, headers={"Content-Type": "text/plain"}),
    )

    assert report.valid_markdown is True
    assert report.content_type == "text/plain"
    assert report.has_blockquote_summary is True
    assert report.section_count == 0
    assert report.link_count == 1
    assert report.issues == []


def test_check_llms_file_accepts_octet_stream_when_non_html():
    body = "# Example\n\n## Docs\n\n- [Guide](https://example.com/guide)\n"
    report = _run_llms_check(
        "https://example.com/llms.txt",
        lambda request: httpx.Response(200, text=body, headers={"Content-Type": "application/octet-stream"}),
    )

    assert report.valid_markdown is True
    assert report.content_type == "application/octet-stream"
    assert report.section_count == 1
    assert report.link_count == 1
    assert report.issues == []


def test_check_llms_full_txt_accepts_substantive_plain_text_without_links_or_h2():
    body = (
        "# Full Documentation Dump\n\n"
        "Complete plain text documentation covering architecture, authentication, "
        "request parameters, and response schemas for automated retrieval systems.\n\n"
        "Additional guidance explains error handling, pagination conventions, "
        "and rate limiting policies without requiring links or H2 headings.\n"
    )
    report = _run_llms_check(
        "https://example.com/llms-full.txt",
        lambda request: httpx.Response(200, text=body, headers={"Content-Type": "text/x-markdown"}),
    )

    assert report.found is True
    assert report.valid_markdown is True
    assert report.has_h1 is True
    assert report.content_type == "text/x-markdown"
    assert report.section_count == 0
    assert report.link_count == 0
    assert report.estimated_tokens > 0
    assert report.exceeds_token_budget is False
    assert report.issues == []


def test_check_llms_file_rejects_html_content_type_even_with_markdown_like_body():
    html_body = "<!doctype html><html><body><h1>Not Found</h1>\n# Fake Title\n</body></html>"
    report = _run_llms_check(
        "https://example.com/llms.txt",
        lambda request: httpx.Response(200, text=html_body, headers={"Content-Type": "text/html; charset=UTF-8"}),
    )

    assert report.found is True
    assert report.valid_markdown is False
    assert report.has_h1 is False
    assert report.content_type == "text/html"
    assert report.byte_length == len(html_body.encode("utf-8"))
    assert report.truncated is False
    assert len(report.issues) == 1
    assert "text/html" in report.issues[0]


def test_check_llms_file_rejects_html_body_with_plain_text_header():
    spa_body = "  <!DOCTYPE html>\n<html><body><h1>App Shell</h1>\n# Not Markdown\n</body></html>"
    report = _run_llms_check(
        "https://example.com/llms.txt",
        lambda request: httpx.Response(200, text=spa_body, headers={"Content-Type": "text/plain"}),
    )

    assert report.found is True
    assert report.valid_markdown is False
    assert report.has_h1 is False
    assert report.content_type == "text/plain"
    assert any("HTML" in issue for issue in report.issues)


def test_check_llms_file_rejects_xhtml_and_json_content_types():
    json_report = _run_llms_check(
        "https://example.com/llms.txt",
        lambda request: httpx.Response(200, text='{"error": "not found"}', headers={"Content-Type": "application/json"}),
    )
    xhtml_report = _run_llms_check(
        "https://example.com/llms.txt",
        lambda request: httpx.Response(
            200,
            text="<html><body><h1>Error</h1></body></html>",
            headers={"Content-Type": "application/xhtml+xml"},
        ),
    )

    assert json_report.found is True
    assert json_report.valid_markdown is False
    assert json_report.content_type == "application/json"
    assert any("application/json" in issue for issue in json_report.issues)

    assert xhtml_report.found is True
    assert xhtml_report.valid_markdown is False
    assert xhtml_report.content_type == "application/xhtml+xml"
    assert any("application/xhtml+xml" in issue for issue in xhtml_report.issues)


def test_check_llms_file_rejects_incomplete_markdown_with_only_h1():
    body = "# Bare Title Only\n"
    report = _run_llms_check(
        "https://example.com/llms.txt",
        lambda request: httpx.Response(200, text=body, headers={"Content-Type": "text/plain"}),
    )

    assert report.found is True
    assert report.has_h1 is True
    assert report.valid_markdown is False
    assert report.has_blockquote_summary is False
    assert report.section_count == 0
    assert report.link_count == 0
    assert "Missing blockquote summary or H2 section headings" in report.issues
    assert "Missing Markdown links" in report.issues


def test_check_llms_file_reports_http_and_transport_errors():
    not_found = _run_llms_check(
        "https://example.com/llms.txt",
        lambda request: httpx.Response(404, text="Not Found"),
    )
    assert not_found.found is False
    assert not_found.valid_markdown is False
    assert not_found.has_h1 is False
    assert not_found.error == "HTTP 404"
    assert not_found.byte_length is None
    assert not_found.truncated is False

    def fail_connect(request):
        raise httpx.ConnectError("connection refused", request=request)

    network_err = _run_llms_check("https://example.com/llms.txt", fail_connect)
    assert network_err.found is False
    assert network_err.valid_markdown is False
    assert network_err.has_h1 is False
    assert "connection refused" in (network_err.error or "")


def test_check_llms_file_reports_truncation_and_original_byte_length(monkeypatch):
    monkeypatch.setattr(auditor.settings, "max_response_bytes", 64)
    body = "# Full Guide\n\n" + ("Detailed documentation line.\n" * 10)
    expected_bytes = len(body.encode("utf-8"))
    assert expected_bytes > 64

    report = _run_llms_check(
        "https://example.com/llms-full.txt",
        lambda request: httpx.Response(200, text=body, headers={"Content-Type": "text/plain; charset=utf-8"}),
    )

    assert report.found is True
    assert report.valid_markdown is True
    assert report.has_h1 is True
    assert report.truncated is True
    assert report.byte_length == expected_bytes


def test_run_audit_returns_content_structure_when_rendering_unavailable(monkeypatch):
    semantic_html = """
    <html>
      <head>
        <title>Structured Page</title>
        <meta name="description" content="Clear semantic landmarks and readable content.">
      </head>
      <body>
        <main>
          <h1>Structured Page</h1>
          <h2 id="overview">Overview</h2>
          <p>
            This page has clear semantic landmarks and readable content designed for reliable
            deterministic retrieval by AI answer engines and crawlers, with enough substantive
            primary text to satisfy the minimum primary word count threshold without boilerplate.
            Structured documentation pages expose headings, lists, and clean prose directly in
            the initial server-rendered HTML payload.
          </p>
          <ul><li>Item one</li><li>Item two</li></ul>
        </main>
      </body>
    </html>
    """

    class DummyResponse:
        def __init__(self, url: str):
            self.url = url
            self.headers: dict[str, str] = {}

    async def fake_validate_public_url(url: str) -> None:
        return None

    async def fake_get_text(client, url: str, *, validate_redirects: bool = False):
        if url.endswith("robots.txt"):
            body = "User-agent: *\nAllow: /\n"
        elif url.endswith("llms.txt"):
            body = "# Example\n"
        elif url.endswith("llms-full.txt"):
            body = "# Example Full\n"
        else:
            body = semantic_html
        return DummyResponse(url), body, len(body.encode("utf-8")), False

    async def unavailable_browser(url: str) -> str:
        raise PlaywrightError("Executable doesn't exist")

    monkeypatch.setattr(auditor, "validate_public_url", fake_validate_public_url)
    monkeypatch.setattr(auditor, "_get_text", fake_get_text)
    monkeypatch.setattr(auditor, "render_html", unavailable_browser)

    result = asyncio.run(auditor.run_audit("https://example.com/docs"))

    assert result.javascript.rendering_available is False
    assert result.content_structure.passed is True
    assert result.content_structure.has_primary_landmark is True
    assert result.content_structure.h1_count == 1
    assert result.content_structure.list_count == 1
    assert result.content_structure.issues == []


def test_check_robots_evaluates_subpath_disallow():
    robots_txt = "User-agent: OAI-SearchBot\nDisallow: /docs/\n"

    def handler(request: httpx.Request) -> httpx.Response:
        assert str(request.url) == "https://example.com/robots.txt"
        return httpx.Response(200, text=robots_txt)

    async def _run():
        async with _mock_client(handler) as client:
            nested = await check_robots(client, "https://example.com/docs/guide")
            root = await check_robots(client, "https://example.com/")
            return nested, root

    nested_report, root_report = asyncio.run(_run())

    nested_by_agent = {rule.agent: rule for rule in nested_report.agents}
    root_by_agent = {rule.agent: rule for rule in root_report.agents}

    assert nested_report.evaluated_url == "https://example.com/docs/guide"
    assert nested_by_agent["OAI-SearchBot"].status == "blocked"
    assert nested_by_agent["OAI-SearchBot"].category == "search"
    assert nested_report.search_passed is False
    assert nested_report.training_passed is True
    assert nested_report.passed is False

    assert root_report.evaluated_url == "https://example.com/"
    assert root_by_agent["OAI-SearchBot"].status == "allowed"
    assert root_report.search_passed is True
    assert root_report.training_passed is True
    assert root_report.passed is True


def test_check_robots_separates_search_and_training_categories():
    robots_txt = (
        "User-agent: GPTBot\n"
        "Disallow: /\n\n"
        "User-agent: Google-Extended\n"
        "Disallow: /\n"
    )

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text=robots_txt)

    async def _run():
        async with _mock_client(handler) as client:
            return await check_robots(client, "https://example.com/blog/post")

    report = asyncio.run(_run())
    by_agent = {rule.agent: rule for rule in report.agents}

    assert set(by_agent) == set(AI_AGENT_CATEGORIES)
    assert by_agent["GPTBot"].status == "blocked"
    assert by_agent["GPTBot"].category == "training"
    assert by_agent["Google-Extended"].status == "blocked"
    assert by_agent["Google-Extended"].category == "training"
    assert by_agent["OAI-SearchBot"].status == "allowed"
    assert by_agent["OAI-SearchBot"].category == "search"
    assert report.search_passed is True
    assert report.training_passed is False
    assert report.passed is True


def test_check_robots_parses_x_robots_tag_headers():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="User-agent: *\nAllow: /\n")

    async def _run():
        async with _mock_client(handler) as client:
            global_block = await check_robots(
                client,
                "https://example.com/page",
                response_headers=httpx.Headers([("X-Robots-Tag", "noindex, nofollow")]),
            )
            bot_specific = await check_robots(
                client,
                "https://example.com/page",
                response_headers=httpx.Headers([
                    ("X-Robots-Tag", "GPTBot: noai, noimageai"),
                    ("X-Robots-Tag", "OAI-SearchBot: nosnippet"),
                    ("X-Robots-Tag", "max-snippet: 0"),
                ]),
            )
            search_bot_block = await check_robots(
                client,
                "https://example.com/page",
                response_headers={"X-Robots-Tag": "OAI-SearchBot: noindex"},
            )
            return global_block, bot_specific, search_bot_block

    global_block, bot_specific, search_bot_block = asyncio.run(_run())

    assert global_block.page_directives == [
        PageDirective(source="x-robots-tag", directive="noindex", target=None),
    ]
    assert global_block.search_passed is False
    assert global_block.training_passed is False
    assert global_block.passed is False

    assert bot_specific.page_directives == [
        PageDirective(source="x-robots-tag", directive="noai", target="GPTBot"),
        PageDirective(source="x-robots-tag", directive="noimageai", target="GPTBot"),
        PageDirective(source="x-robots-tag", directive="nosnippet", target="OAI-SearchBot"),
        PageDirective(source="x-robots-tag", directive="max-snippet", target=None, value="0"),
    ]
    assert bot_specific.search_passed is False
    assert bot_specific.training_passed is False
    assert bot_specific.passed is False

    assert search_bot_block.page_directives == [
        PageDirective(source="x-robots-tag", directive="noindex", target="OAI-SearchBot"),
    ]
    assert search_bot_block.search_passed is False
    assert search_bot_block.training_passed is True
    assert search_bot_block.passed is False


def test_check_robots_snippet_and_expiration_directives_headers_and_meta():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="User-agent: *\nAllow: /\n")

    html_meta_max_snippet_zero = """
    <html>
      <head>
        <meta name="robots" content="max-snippet:0, max-image-preview:none, max-video-preview:0" />
      </head>
      <body>Hello</body>
    </html>
    """
    html_meta_expired_rfc2822 = """
    <html>
      <head>
        <meta name="robots" content="unavailable_after: Mon, 25 Jun 2020 15:00:00 GMT, max-snippet: 160" />
      </head>
      <body>Hello</body>
    </html>
    """
    html_meta_future_iso = """
    <html>
      <head>
        <meta name="robots" content="unavailable_after: 2099-12-31T23:59:59Z, max-snippet: -1" />
      </head>
      <body>Hello</body>
    </html>
    """
    html_meta_malformed = """
    <html>
      <head>
        <meta name="robots" content="max-snippet: not-a-number, unavailable_after: not-a-date" />
      </head>
      <body>Hello</body>
    </html>
    """

    async def _run():
        async with _mock_client(handler) as client:
            nosnippet_search_bot = await check_robots(
                client,
                "https://example.com/page",
                response_headers={"X-Robots-Tag": "OAI-SearchBot: nosnippet"},
            )
            nosnippet_training_bot = await check_robots(
                client,
                "https://example.com/page",
                response_headers={"X-Robots-Tag": "GPTBot: nosnippet"},
            )
            header_expired_rfc2822 = await check_robots(
                client,
                "https://example.com/page",
                response_headers=httpx.Headers([
                    (
                        "X-Robots-Tag",
                        "OAI-SearchBot: unavailable_after: Mon, 25 Jun 2020 15:00:00 GMT, max-image-preview: standard",
                    ),
                ]),
            )
            header_future_rfc2822 = await check_robots(
                client,
                "https://example.com/page",
                response_headers=httpx.Headers([
                    ("X-Robots-Tag", "unavailable_after: Thu, 31 Dec 2099 23:59:59 GMT"),
                ]),
            )
            meta_zero = await check_robots(
                client, "https://example.com/page", html=html_meta_max_snippet_zero
            )
            meta_expired = await check_robots(
                client, "https://example.com/page", html=html_meta_expired_rfc2822
            )
            meta_future = await check_robots(
                client, "https://example.com/page", html=html_meta_future_iso
            )
            meta_malformed = await check_robots(
                client, "https://example.com/page", html=html_meta_malformed
            )
            return (
                nosnippet_search_bot,
                nosnippet_training_bot,
                header_expired_rfc2822,
                header_future_rfc2822,
                meta_zero,
                meta_expired,
                meta_future,
                meta_malformed,
            )

    (
        nosnippet_search_bot,
        nosnippet_training_bot,
        header_expired_rfc2822,
        header_future_rfc2822,
        meta_zero,
        meta_expired,
        meta_future,
        meta_malformed,
    ) = asyncio.run(_run())

    assert nosnippet_search_bot.page_directives == [
        PageDirective(source="x-robots-tag", directive="nosnippet", target="OAI-SearchBot"),
    ]
    assert nosnippet_search_bot.search_passed is False
    assert nosnippet_search_bot.passed is False
    assert nosnippet_search_bot.training_passed is True

    assert nosnippet_training_bot.search_passed is True
    assert nosnippet_training_bot.passed is True

    assert header_expired_rfc2822.page_directives == [
        PageDirective(
            source="x-robots-tag",
            directive="unavailable_after",
            target="OAI-SearchBot",
            value="Mon, 25 Jun 2020 15:00:00 GMT",
        ),
        PageDirective(
            source="x-robots-tag",
            directive="max-image-preview",
            target="OAI-SearchBot",
            value="standard",
        ),
    ]
    assert header_expired_rfc2822.search_passed is False
    assert header_expired_rfc2822.passed is False
    assert header_expired_rfc2822.training_passed is True

    assert header_future_rfc2822.page_directives == [
        PageDirective(
            source="x-robots-tag",
            directive="unavailable_after",
            target=None,
            value="Thu, 31 Dec 2099 23:59:59 GMT",
        ),
    ]
    assert header_future_rfc2822.search_passed is True
    assert header_future_rfc2822.passed is True
    assert header_future_rfc2822.training_passed is True

    assert meta_zero.page_directives == [
        PageDirective(source="meta", directive="max-snippet", target=None, value="0"),
        PageDirective(source="meta", directive="max-image-preview", target=None, value="none"),
        PageDirective(source="meta", directive="max-video-preview", target=None, value="0"),
    ]
    assert meta_zero.search_passed is False
    assert meta_zero.passed is False
    assert meta_zero.training_passed is True

    assert meta_expired.page_directives == [
        PageDirective(
            source="meta",
            directive="unavailable_after",
            target=None,
            value="Mon, 25 Jun 2020 15:00:00 GMT",
        ),
        PageDirective(source="meta", directive="max-snippet", target=None, value="160"),
    ]
    assert meta_expired.search_passed is False
    assert meta_expired.training_passed is False
    assert meta_expired.passed is False

    assert meta_future.page_directives == [
        PageDirective(
            source="meta",
            directive="unavailable_after",
            target=None,
            value="2099-12-31T23:59:59Z",
        ),
        PageDirective(source="meta", directive="max-snippet", target=None, value="-1"),
    ]
    assert meta_future.search_passed is True
    assert meta_future.training_passed is True
    assert meta_future.passed is True

    assert meta_malformed.page_directives == [
        PageDirective(source="meta", directive="max-snippet", target=None, value="not-a-number"),
        PageDirective(source="meta", directive="unavailable_after", target=None, value="not-a-date"),
    ]
    assert meta_malformed.search_passed is True
    assert meta_malformed.training_passed is True
    assert meta_malformed.passed is True


def test_check_robots_parses_html_meta_directives():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="User-agent: *\nAllow: /\n")

    html_global = """
    <html>
      <head>
        <meta name="description" content="none" />
        <meta name="robots" content="noai, nosnippet" />
      </head>
      <body>Hello</body>
    </html>
    """
    html_training_only = """
    <html>
      <head>
        <meta name="ClaudeBot" content="noimageai" />
      </head>
      <body>Hello</body>
    </html>
    """

    async def _run():
        async with _mock_client(handler) as client:
            global_report = await check_robots(client, "https://example.com/article", html=html_global)
            training_report = await check_robots(client, "https://example.com/article", html=html_training_only)
            return global_report, training_report

    global_report, training_report = asyncio.run(_run())

    assert global_report.page_directives == [
        PageDirective(source="meta", directive="noai", target=None),
        PageDirective(source="meta", directive="nosnippet", target=None),
    ]
    assert global_report.search_passed is False
    assert global_report.training_passed is False
    assert global_report.passed is False

    assert training_report.page_directives == [
        PageDirective(source="meta", directive="noimageai", target="ClaudeBot"),
    ]
    assert training_report.search_passed is True
    assert training_report.training_passed is False
    assert training_report.passed is True


def test_check_robots_handles_404_and_http_or_network_errors():
    def handler_404(request: httpx.Request) -> httpx.Response:
        return httpx.Response(404, text="Not found")

    def handler_500(request: httpx.Request) -> httpx.Response:
        return httpx.Response(500, text="Server error")

    def handler_network_error(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused", request=request)

    async def _run():
        async with _mock_client(handler_404) as c404:
            r404 = await check_robots(c404, "https://example.com/docs/guide")
            r404_noindex = await check_robots(
                c404,
                "https://example.com/docs/guide",
                response_headers={"X-Robots-Tag": "none"},
            )
        async with _mock_client(handler_500) as c500:
            r500 = await check_robots(c500, "https://example.com/docs/guide")
        async with _mock_client(handler_network_error) as cnet:
            rnet = await check_robots(cnet, "https://example.com/docs/guide")
        return r404, r404_noindex, r500, rnet

    r404, r404_noindex, r500, rnet = asyncio.run(_run())

    assert r404.found is False
    assert r404.passed is True
    assert r404.search_passed is True
    assert r404.training_passed is True
    assert r404.error is None
    assert all(rule.status == "allowed" for rule in r404.agents)

    assert r404_noindex.found is False
    assert r404_noindex.passed is False
    assert r404_noindex.search_passed is False
    assert r404_noindex.page_directives == [PageDirective(source="x-robots-tag", directive="none", target=None)]

    assert r500.found is False
    assert r500.passed is False
    assert r500.search_passed is False
    assert r500.training_passed is False
    assert r500.error == "HTTP 500"
    assert all(rule.status == "blocked" for rule in r500.agents)

    assert rnet.found is False
    assert rnet.passed is False
    assert rnet.search_passed is False
    assert rnet.training_passed is False
    assert rnet.error
    assert all(rule.status == "unknown" for rule in rnet.agents)


def test_run_audit_passes_final_url_headers_and_html_to_check_robots(monkeypatch):
    async def allow_url(url: str) -> None:
        return None

    async def fake_render(url: str) -> str:
        return "<body>Rendered documentation content</body>"

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url == "https://example.com/start":
            return httpx.Response(302, headers={"Location": "https://example.com/docs/guide"})
        if url == "https://example.com/docs/guide":
            return httpx.Response(
                200,
                headers={"X-Robots-Tag": "noindex"},
                text='<html><head><meta name="robots" content="noai" /></head><body>Docs</body></html>',
            )
        if url == "https://example.com/robots.txt":
            return httpx.Response(200, text="User-agent: OAI-SearchBot\nDisallow: /docs/\n")
        return httpx.Response(404, text="Not found")

    real_async_client = httpx.AsyncClient

    def patched_async_client(*args, **kwargs):
        kwargs["transport"] = httpx.MockTransport(handler)
        return real_async_client(*args, **kwargs)

    monkeypatch.setattr(auditor, "validate_public_url", allow_url)
    monkeypatch.setattr(auditor, "render_html", fake_render)
    monkeypatch.setattr(auditor.httpx, "AsyncClient", patched_async_client)

    response = asyncio.run(run_audit("https://example.com/start"))

    assert response.final_url == "https://example.com/docs/guide"
    assert response.robots.evaluated_url == "https://example.com/docs/guide"
    assert response.robots.passed is False
    by_agent = {rule.agent: rule for rule in response.robots.agents}
    assert by_agent["OAI-SearchBot"].status == "blocked"
    assert response.robots.page_directives == [
        PageDirective(source="x-robots-tag", directive="noindex", target=None),
        PageDirective(source="meta", directive="noai", target=None),
    ]


def test_run_audit_diffs_rendered_jsonld_and_degrades_gracefully(monkeypatch):
    raw_html = (
        '<html><body><p>Hello world</p>'
        '<script type="application/ld+json">'
        '{"@context": "https://schema.org", "@type": "Organization", "name": "Acme", "url": "https://example.com"}'
        "</script></body></html>"
    )
    rendered_html = (
        raw_html
        + '<script type="application/ld+json">'
        '{"@context": "https://schema.org", "@type": "FAQPage", "mainEntity": [{"@type": "Question", "name": "Q?"}]}'
        "</script>"
    )

    async def fake_validate(url: str) -> None:
        return None

    async def fake_get_text(client, url: str, *, validate_redirects: bool = False):
        return SimpleNamespace(url=url, headers={}), raw_html, len(raw_html.encode("utf-8")), False

    async def fake_robots(client, target_url: str, response_headers=None, html: str = "") -> RobotsReport:
        return RobotsReport(
            url="https://example.com/robots.txt",
            found=True,
            passed=True,
            agents=[AgentRule(agent="GPTBot", status="allowed")],
        )

    async def fake_llms(client, url: str) -> LLMsFileReport:
        return LLMsFileReport(url=url, found=True, valid_markdown=True, has_h1=True)

    monkeypatch.setattr(auditor, "validate_public_url", fake_validate)
    monkeypatch.setattr(auditor, "_get_text", fake_get_text)
    monkeypatch.setattr(auditor, "check_robots", fake_robots)
    monkeypatch.setattr(auditor, "check_llms_file", fake_llms)

    async def fake_render_success(url: str) -> str:
        return rendered_html

    monkeypatch.setattr(auditor, "render_html", fake_render_success)
    result = asyncio.run(run_audit("https://example.com"))
    assert result.schema_org.passed is True
    assert result.schema_org.rendered_only_types == ["FAQPage", "Question"]

    async def fake_render_unavailable(url: str) -> str:
        raise PlaywrightError("Browser binary missing")

    monkeypatch.setattr(auditor, "render_html", fake_render_unavailable)
    degraded = asyncio.run(run_audit("https://example.com"))
    assert degraded.javascript.rendering_available is False
    assert degraded.schema_org.passed is True
    assert degraded.schema_org.rendered_only_types is None


def test_extract_provenance_parses_http_last_modified_and_html_signals():
    html = '''
      <html>
        <head>
          <link rel="canonical" href="/articles/provenance" />
          <meta name="author" content="Ada Lovelace" />
          <meta property="article:published_time" content="2025-03-10T12:00:00+02:00" />
          <meta property="article:modified_time" content="2025-03-12T08:30:00Z" />
        </head>
        <body>
          <a rel="author" href="/team/grace">Grace Hopper</a>
          <time datetime="2025-01-01">Jan 1, 2025</time>
        </body>
      </html>
    '''
    report = extract_provenance(
        html,
        base_url="https://example.com/articles/provenance?utm=1",
        headers={"Last-Modified": "Wed, 21 Oct 2015 07:28:00 GMT"},
    )
    assert report.passed is True
    assert report.canonical_url == "https://example.com/articles/provenance"
    assert report.authors == ["Ada Lovelace", "Grace Hopper"]
    assert report.published_date == "2025-03-10T10:00:00Z"
    assert report.modified_date == "2025-03-12T08:30:00Z"
    assert report.last_modified == "2015-10-21T07:28:00Z"


def test_extract_provenance_uses_time_element_as_timestamp_fallback():
    html = '''
      <html>
        <head>
          <link rel="canonical" href="https://example.com/post" />
          <meta name="author" content="Alan Turing" />
        </head>
        <body>
          <time datetime="2025-04-01">April 1, 2025</time>
        </body>
      </html>
    '''
    report = extract_provenance(html, base_url="https://example.com/post")
    assert report.passed is True
    assert report.published_date == "2025-04-01"
    assert report.modified_date is None
    assert report.last_modified is None


def test_extract_schema_and_provenance_from_jsonld_with_person_and_graph_refs():
    html = '''
      <html>
        <head>
          <link rel="canonical" href="https://example.com/blog/geo" />
          <script type="application/ld+json">
            {
              "@context": "https://schema.org",
              "@graph": [
                {
                  "@type": "Article",
                  "@id": "https://example.com/blog/geo#article",
                  "author": {"@id": "https://example.com/#author-1"},
                  "publisher": {
                    "@type": "Organization",
                    "@id": "https://example.com/#org",
                    "name": "Geo Audit Press",
                    "sameAs": "https://github.com/efeefeoglu"
                  },
                  "datePublished": "2025-05-01T09:00:00Z",
                  "dateModified": "2025-05-02T11:15:00+01:00"
                },
                {
                  "@type": "Person",
                  "@id": "https://example.com/#author-1",
                  "name": "Jane Doe",
                  "sameAs": [
                    "https://www.linkedin.com/in/janedoe",
                    "not-a-valid-url"
                  ]
                }
              ]
            }
          </script>
        </head>
      </html>
    '''
    schema = extract_schema(html)
    assert schema.key_entities["Person"] is True
    assert schema.key_entities["Article"] is True
    assert schema.key_entities["Organization"] is True

    provenance = extract_provenance(html, base_url="https://example.com/blog/geo")
    assert provenance.passed is True
    assert provenance.authors == ["Jane Doe"]
    assert provenance.publishers == ["Geo Audit Press"]
    assert provenance.published_date == "2025-05-01T09:00:00Z"
    assert provenance.modified_date == "2025-05-02T10:15:00Z"
    assert provenance.same_as == [
        "https://github.com/efeefeoglu",
        "https://www.linkedin.com/in/janedoe",
    ]
    assert provenance.entity_ids == [
        "https://example.com/blog/geo#article",
        "https://example.com/#author-1",
        "https://example.com/#org",
    ]


def test_extract_provenance_handles_malformed_dates_urls_and_jsonld_gracefully():
    html = '''
      <html>
        <head>
          <link rel="canonical" href="javascript:alert(1)" />
          <meta property="article:published_time" content="yesterday" />
          <meta property="article:modified_time" content="2025-13-45" />
          <script type="application/ld+json">{broken json</script>
          <script type="application/ld+json">{"@type": "Article", "datePublished": 2025, "dateModified": "invalid"}</script>
        </head>
        <body>
          <time datetime="not-a-date">Recently</time>
        </body>
      </html>
    '''
    report = extract_provenance(
        html,
        base_url="https://example.com/bad",
        headers={"Last-Modified": "not a valid http date"},
    )
    assert report.passed is False
    assert report.canonical_url is None
    assert report.authors == []
    assert report.publishers == []
    assert report.published_date is None
    assert report.modified_date is None
    assert report.last_modified is None


def test_provenance_pass_rules_require_canonical_attribution_and_timestamp():
    headers = {"Last-Modified": "Wed, 21 Oct 2015 07:28:00 GMT"}

    missing_canonical = extract_provenance(
        '<meta name="author" content="Jane Doe" />',
        base_url="https://example.com/",
        headers=headers,
    )
    assert missing_canonical.passed is False

    missing_attribution = extract_provenance(
        '<link rel="canonical" href="https://example.com/" />',
        base_url="https://example.com/",
        headers=headers,
    )
    assert missing_attribution.passed is False

    missing_timestamp = extract_provenance(
        '<link rel="canonical" href="https://example.com/" /><meta name="author" content="Jane Doe" />',
        base_url="https://example.com/",
    )
    assert missing_timestamp.passed is False

    valid_with_header_only_timestamp = extract_provenance(
        '<link rel="canonical" href="https://example.com/" /><script type="application/ld+json">{"@type":"Organization","publisher":"Acme"}</script>',
        base_url="https://example.com/",
        headers=headers,
    )
    assert valid_with_header_only_timestamp.passed is True


def test_run_audit_and_api_endpoint_serialize_provenance_without_extra_requests(monkeypatch):
    requested_urls: list[str] = []
    page_html = '''
      <html>
        <head>
          <link rel="canonical" href="https://example.com/article" />
          <script type="application/ld+json">
            {
              "@type": "Article",
              "@id": "https://example.com/article#main",
              "author": {"@type": "Person", "name": "Jane Doe"},
              "publisher": {"@type": "Organization", "name": "Example Media"},
              "datePublished": "2025-06-01T10:00:00Z",
              "sameAs": "https://en.wikipedia.org/wiki/Example"
            }
          </script>
        </head>
        <body><p>Hello world provenance test content.</p></body>
      </html>
    '''

    async def allow_url(url: str) -> None:
        return None

    async def fake_render(url: str) -> str:
        return page_html

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        requested_urls.append(url)
        if url == "https://example.com/article":
            return httpx.Response(
                200,
                text=page_html,
                headers={"Last-Modified": "Mon, 02 Jun 2025 12:00:00 GMT"},
            )
        if url == "https://example.com/robots.txt":
            return httpx.Response(200, text="User-agent: *\nAllow: /\n")
        if url == "https://example.com/llms.txt":
            return httpx.Response(200, text="# Example\nSummary")
        return httpx.Response(404, text="Not found")

    transport = httpx.MockTransport(handler)
    original_async_client = httpx.AsyncClient

    def mock_async_client(*args, **kwargs):
        kwargs["transport"] = transport
        return original_async_client(*args, **kwargs)

    monkeypatch.setattr(auditor, "validate_public_url", allow_url)
    monkeypatch.setattr(auditor, "render_html", fake_render)
    monkeypatch.setattr(auditor.httpx, "AsyncClient", mock_async_client)

    report = asyncio.run(run_audit("https://example.com/article"))
    assert report.provenance.passed is True
    assert report.provenance.canonical_url == "https://example.com/article"
    assert report.provenance.authors == ["Jane Doe"]
    assert report.provenance.publishers == ["Example Media"]
    assert report.provenance.published_date == "2025-06-01T10:00:00Z"
    assert report.provenance.last_modified == "2025-06-02T12:00:00Z"
    assert report.provenance.same_as == ["https://en.wikipedia.org/wiki/Example"]
    assert report.provenance.entity_ids == ["https://example.com/article#main"]
    assert report.schema_org.key_entities["Person"] is True
    assert set(requested_urls) == {
        "https://example.com/article",
        "https://example.com/robots.txt",
        "https://example.com/sitemap.xml",
        "https://example.com/llms.txt",
        "https://example.com/llms-full.txt",
        "https://example.com/.well-known/tdmrep.json",
        "https://example.com/ai.txt",
        "https://example.com/.well-known/rsl.xml",
        "https://example.com/.well-known/agent-card.json",
        "https://example.com/.well-known/agent.json",
        "https://example.com/.well-known/api-catalog",
        "https://example.com/.well-known/oauth-protected-resource/article",
        "https://example.com/.well-known/oauth-protected-resource",
        "https://example.com/.well-known/mcp/server-card.json",
    }

    client = TestClient(app)
    response = client.post("/api/audit", json={"url": "https://example.com/article"})
    assert response.status_code == 200
    payload = response.json()
    for key in (
        "requested_url",
        "final_url",
        "robots",
        "llms",
        "javascript",
        "schema",
        "provenance",
        "discovery",
        "agent_discovery",
    ):
        assert key in payload
    assert payload["provenance"]["passed"] is True
    assert payload["provenance"]["canonical_url"] == "https://example.com/article"
    assert payload["provenance"]["last_modified"] == "2025-06-02T12:00:00Z"


def test_run_audit_marks_unattributed_undated_page_as_failed_provenance(monkeypatch):
    bare_html = "<html><body><p>Plain marketing page without provenance metadata.</p></body></html>"

    async def allow_url(url: str) -> None:
        return None

    async def fake_render(url: str) -> str:
        return bare_html

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url == "https://example.com/landing":
            return httpx.Response(200, text=bare_html)
        if url == "https://example.com/robots.txt":
            return httpx.Response(200, text="User-agent: *\nAllow: /\n")
        if url == "https://example.com/llms.txt":
            return httpx.Response(200, text="# Example\nSummary")
        return httpx.Response(404, text="Not found")

    transport = httpx.MockTransport(handler)
    original_async_client = httpx.AsyncClient

    def mock_async_client(*args, **kwargs):
        kwargs["transport"] = transport
        return original_async_client(*args, **kwargs)

    monkeypatch.setattr(auditor, "validate_public_url", allow_url)
    monkeypatch.setattr(auditor, "render_html", fake_render)
    monkeypatch.setattr(auditor.httpx, "AsyncClient", mock_async_client)

    report = asyncio.run(run_audit("https://example.com/landing"))
    assert report.provenance.passed is False
    assert report.provenance.canonical_url is None
    assert report.provenance.authors == []
    assert report.provenance.publishers == []
    assert report.provenance.published_date is None
    assert report.provenance.modified_date is None
    assert report.provenance.last_modified is None


def test_javascript_check_flags_partial_hydration_missing_primary_headings(monkeypatch):
    wrapper_text = " ".join(f"intro{i}" for i in range(60))
    extra_text = " ".join(f"detail{i}" for i in range(20))

    raw_html = f"""
    <html>
      <body>
        <main>
          <p>{wrapper_text}</p>
        </main>
      </body>
    </html>
    """
    rendered_html = f"""
    <html>
      <body>
        <main>
          <h1>Hydrated Article Title</h1>
          <h2>Hydrated Section One</h2>
          <p>{wrapper_text} {extra_text}</p>
        </main>
      </body>
    </html>
    """

    async def rendered_page(url: str) -> str:
        return rendered_html

    monkeypatch.setattr(auditor, "render_html", rendered_page)

    report, _ = asyncio.run(check_javascript("https://example.com", raw_html))

    assert report.primary_raw_to_rendered_ratio >= 0.5
    assert report.raw_primary_heading_count == 0
    assert report.rendered_primary_heading_count == 2
    assert report.primary_heading_parity is False
    assert report.js_reliant is True


def test_javascript_check_respects_env_configured_primary_js_word_ratio(monkeypatch):
    from app.config import Settings

    raw_html = "<body><main><h1>Title</h1><p>one two three four</p></main></body>"
    rendered_html = "<body><main><h1>Title</h1><p>one two three four five six seven</p></main></body>"

    async def rendered_page(url: str) -> str:
        return rendered_html

    monkeypatch.setattr(auditor, "render_html", rendered_page)
    monkeypatch.setenv("GEO_AUDIT_PRIMARY_JS_WORD_RATIO", "0.8")
    strict_settings = Settings()

    default_report, _ = asyncio.run(check_javascript("https://example.com", raw_html))
    strict_report, _ = asyncio.run(
        check_javascript("https://example.com", raw_html, config=strict_settings)
    )

    assert default_report.primary_heading_parity is True
    assert default_report.js_reliant is False
    assert strict_report.js_reliant is True


def test_run_audit_parses_raw_and_rendered_html_once_into_dom_snapshots(monkeypatch):
    raw_html = """
    <html>
      <head>
        <title>Unified Pipeline</title>
        <meta name="description" content="Single-pass DOM snapshot audit.">
      </head>
      <body>
        <main>
          <h1>Unified Pipeline</h1>
          <p>
            Server rendered primary content for deterministic auditing across semantic landmarks,
            heading hierarchy, paragraph chunking, and metadata checks. Having substantive visible
            text directly in the initial HTML response ensures search crawlers and retrieval
            pipelines parse the complete page without depending on client-side script execution,
            deferred hydration, or dynamic client templates.
          </p>
        </main>
      </body>
    </html>
    """
    rendered_html = raw_html + "<footer>Client footer</footer>"

    async def allow_url(url: str) -> None:
        return None

    async def fake_render(url: str) -> str:
        return rendered_html

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url == "https://example.com/page":
            return httpx.Response(200, text=raw_html)
        if url == "https://example.com/robots.txt":
            return httpx.Response(200, text="User-agent: *\nAllow: /\n")
        return httpx.Response(404, text="Not found")

    transport = httpx.MockTransport(handler)
    original_async_client = httpx.AsyncClient

    def mock_async_client(*args, **kwargs):
        kwargs["transport"] = transport
        return original_async_client(*args, **kwargs)

    parse_calls: list[str] = []
    original_build = auditor.build_dom_snapshot

    def spy_build_dom_snapshot(html: str):
        parse_calls.append(html)
        return original_build(html)

    monkeypatch.setattr(auditor, "validate_public_url", allow_url)
    monkeypatch.setattr(auditor, "render_html", fake_render)
    monkeypatch.setattr(auditor.httpx, "AsyncClient", mock_async_client)
    monkeypatch.setattr(auditor, "build_dom_snapshot", spy_build_dom_snapshot)

    report = asyncio.run(run_audit("https://example.com/page"))

    assert parse_calls == [raw_html, rendered_html]
    assert report.javascript.primary_heading_parity is True
    assert report.javascript.js_reliant is False
    assert report.content_structure.passed is True
    assert report.content_structure.chunkability_score == 90


def test_check_robots_rfc9309_specificity_and_matched_rule_reporting():
    robots_txt = (
        "User-agent: *\n"
        "Disallow: /\n"
        "Allow: /docs/\n"
        "Disallow: /*.pdf$\n\n"
        "User-agent: GPTBot\n"
        "Disallow: /docs/\n"
        "Allow: /docs/\n"
    )

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text=robots_txt)

    async def _run():
        async with _mock_client(handler) as client:
            docs = await check_robots(client, "https://example.com/docs/guide")
            pdf = await check_robots(client, "https://example.com/files/spec.pdf")
            return docs, pdf

    docs_report, pdf_report = asyncio.run(_run())

    docs_by_agent = {rule.agent: rule for rule in docs_report.agents}
    assert docs_by_agent["OAI-SearchBot"].status == "allowed"
    assert docs_by_agent["OAI-SearchBot"].matched_rule == "Allow: /docs/"
    assert docs_by_agent["OAI-SearchBot"].matched_group == "*"
    # Equal-length Allow vs Disallow resolves in favor of Allow
    assert docs_by_agent["GPTBot"].status == "allowed"
    assert docs_by_agent["GPTBot"].matched_rule == "Allow: /docs/"
    assert docs_by_agent["GPTBot"].matched_group == "GPTBot"
    assert docs_report.passed is True

    pdf_by_agent = {rule.agent: rule for rule in pdf_report.agents}
    assert pdf_by_agent["OAI-SearchBot"].status == "blocked"
    assert pdf_by_agent["OAI-SearchBot"].matched_rule == "Disallow: /*.pdf$"
    assert pdf_by_agent["OAI-SearchBot"].matched_group == "*"
    assert pdf_report.passed is False


def test_run_audit_records_multihop_redirects_and_intermediate_x_robots_tag(monkeypatch):
    requested_urls: list[str] = []

    async def allow_url(url: str) -> None:
        return None

    async def fake_render(url: str) -> str:
        return "<body><main><h1>Docs Guide</h1><p>Final documentation page.</p></main></body>"

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        requested_urls.append(url)
        if url == "https://example.com/old":
            return httpx.Response(
                301,
                headers={"Location": "https://example.com/intermediate"},
            )
        if url == "https://example.com/intermediate":
            return httpx.Response(
                302,
                headers={
                    "Location": "https://example.com/docs/guide",
                    "X-Robots-Tag": "noindex",
                },
            )
        if url == "https://example.com/docs/guide":
            return httpx.Response(
                200,
                text="<html><body><main><h1>Docs Guide</h1><p>Final documentation page.</p></main></body></html>",
            )
        if url == "https://example.com/robots.txt":
            return httpx.Response(200, text="User-agent: *\nAllow: /\n")
        return httpx.Response(404, text="Not found")

    real_async_client = httpx.AsyncClient

    def patched_async_client(*args, **kwargs):
        kwargs["transport"] = httpx.MockTransport(handler)
        return real_async_client(*args, **kwargs)

    monkeypatch.setattr(auditor, "validate_public_url", allow_url)
    monkeypatch.setattr(auditor, "render_html", fake_render)
    monkeypatch.setattr(auditor.httpx, "AsyncClient", patched_async_client)

    report = asyncio.run(run_audit("https://example.com/old"))

    assert report.final_url == "https://example.com/docs/guide"
    assert report.robots.redirect_count == 2
    assert len(report.robots.redirect_hops) == 2
    assert report.robots.redirect_hops[0].url == "https://example.com/old"
    assert report.robots.redirect_hops[0].status_code == 301
    assert report.robots.redirect_hops[0].x_robots_tag == []
    assert report.robots.redirect_hops[1].url == "https://example.com/intermediate"
    assert report.robots.redirect_hops[1].status_code == 302
    assert report.robots.redirect_hops[1].x_robots_tag == ["noindex"]

    # Intermediate X-Robots-Tag: noindex must be surfaced and fail RobotsReport.passed
    assert any(
        d.source == "x-robots-tag"
        and d.directive == "noindex"
        and d.hop_url == "https://example.com/intermediate"
        for d in report.robots.page_directives
    )
    assert report.robots.search_passed is False
    assert report.robots.passed is False
    # Baseline GeoAuditBot/1.0 has no duplicate fetches of redirected URLs
    # (plus 1 bounded probe per configured crawler agent)
    probe_count = len(auditor.settings.crawler_probe_agents)
    assert requested_urls.count("https://example.com/old") == 1 + probe_count
    assert requested_urls.count("https://example.com/intermediate") == 1 + probe_count
    assert requested_urls.count("https://example.com/docs/guide") == 2 + probe_count


def test_run_audit_and_api_detect_waf_header_challenges_without_502(monkeypatch):
    async def allow_url(url: str) -> None:
        return None

    async def fake_render(url: str) -> str:
        return "<body>Just a moment...</body>"

    monkeypatch.setattr(auditor, "validate_public_url", allow_url)
    monkeypatch.setattr(auditor, "render_html", fake_render)
    real_async_client = httpx.AsyncClient

    for status_code, headers, expected_provider in [
        (403, {"cf-mitigated": "challenge", "server": "cloudflare"}, "cloudflare"),
        (503, {"cf-mitigated": "challenge", "server": "cloudflare"}, "cloudflare"),
        (403, {"x-datadome": "protected"}, "datadome"),
        (403, {"x-amzn-waf-action": "challenge"}, "aws-waf"),
    ]:
        def make_handler(sc: int, hdrs: dict[str, str]):
            def handler(request: httpx.Request) -> httpx.Response:
                url = str(request.url)
                if url == "https://protected.example/page":
                    return httpx.Response(sc, headers=hdrs, text="<html><body>Blocked</body></html>")
                if url == "https://protected.example/robots.txt":
                    return httpx.Response(200, text="User-agent: *\nAllow: /\n")
                return httpx.Response(404, text="Not found")

            return handler

        def patched_async_client(*args, _h=make_handler(status_code, headers), **kwargs):
            kwargs["transport"] = httpx.MockTransport(_h)
            return real_async_client(*args, **kwargs)

        monkeypatch.setattr(auditor.httpx, "AsyncClient", patched_async_client)

        client = TestClient(app)
        resp = client.post("/api/audit", json={"url": "https://protected.example/page"})
        assert resp.status_code == 200, f"Expected 200 for {expected_provider} HTTP {status_code}, got {resp.status_code}"
        payload = resp.json()
        assert payload["robots"]["passed"] is False
        assert payload["robots"]["search_passed"] is False
        assert payload["robots"]["waf_detected"] is True
        assert len(payload["robots"]["waf_barriers"]) >= 1
        assert payload["robots"]["waf_barriers"][0]["provider"] == expected_provider
        assert payload["robots"]["waf_barriers"][0]["signal_type"] == "header"
        assert payload["robots"]["waf_barriers"][0]["status_code"] == status_code


def test_run_audit_detects_http_200_html_interstitial_and_meta_refresh_waf(monkeypatch):
    async def allow_url(url: str) -> None:
        return None

    async def fake_render(url: str) -> str:
        return "<body>Challenge</body>"

    monkeypatch.setattr(auditor, "validate_public_url", allow_url)
    monkeypatch.setattr(auditor, "render_html", fake_render)
    real_async_client = httpx.AsyncClient

    cf_interstitial = (
        "<!doctype html><html><head><title>Just a moment...</title></head>"
        '<body><script src="/cdn-cgi/challenge-platform/h/b/orchestrate/chl_page/v1"></script>'
        "<p>Enable JavaScript and cookies to continue</p></body></html>"
    )
    meta_refresh_gate = (
        '<html><head><meta http-equiv="refresh" content="0;url=/_Incapsula_Resource?CWUDNSAI=24" /></head>'
        "<body>Redirecting...</body></html>"
    )

    for html_body, expected_provider, expected_signal_type in [
        (cf_interstitial, "cloudflare", "html_interstitial"),
        (meta_refresh_gate, "imperva", "meta_refresh"),
    ]:
        def make_handler(body: str):
            def handler(request: httpx.Request) -> httpx.Response:
                url = str(request.url)
                if url == "https://gated.example/":
                    return httpx.Response(200, text=body)
                if url == "https://gated.example/robots.txt":
                    return httpx.Response(200, text="User-agent: *\nAllow: /\n")
                return httpx.Response(404, text="Not found")

            return handler

        def patched_async_client(*args, _h=make_handler(html_body), **kwargs):
            kwargs["transport"] = httpx.MockTransport(_h)
            return real_async_client(*args, **kwargs)

        monkeypatch.setattr(auditor.httpx, "AsyncClient", patched_async_client)

        report = asyncio.run(run_audit("https://gated.example/"))
        assert report.robots.waf_detected is True
        assert report.robots.passed is False
        assert any(
            b.provider == expected_provider and b.signal_type == expected_signal_type
            for b in report.robots.waf_barriers
        )


def test_plain_http_403_still_returns_502_and_normal_page_has_no_waf_false_positives(monkeypatch):
    async def allow_url(url: str) -> None:
        return None

    async def fake_render(url: str) -> str:
        return "<body><main><h1>Cloudflare Guide</h1><p>How Cloudflare CDN and meta refresh work.</p></main></body>"

    monkeypatch.setattr(auditor, "validate_public_url", allow_url)
    monkeypatch.setattr(auditor, "render_html", fake_render)
    real_async_client = httpx.AsyncClient

    # 1. Plain 403 without WAF challenge markers now completes with structured block in CrawlAccessReport
    def plain_403_handler(request: httpx.Request) -> httpx.Response:
        if str(request.url) == "https://plain403.example/robots.txt":
            return httpx.Response(200, text="User-agent: *\nAllow: /\n")
        return httpx.Response(403, text="<html><body>Forbidden</body></html>")

    def patched_403(*args, **kwargs):
        kwargs["transport"] = httpx.MockTransport(plain_403_handler)
        return real_async_client(*args, **kwargs)

    monkeypatch.setattr(auditor.httpx, "AsyncClient", patched_403)
    client = TestClient(app)
    resp = client.post("/api/audit", json={"url": "https://plain403.example/"})
    assert resp.status_code == 200
    payload_403 = resp.json()
    assert payload_403["crawl_access"]["final_status_code"] == 403
    assert payload_403["crawl_access"]["waf_detected"] is True
    assert payload_403["crawl_access"]["passed"] is False
    assert payload_403["crawl_access"]["waf_barriers"][0]["signal_type"] == "status_code"

    # Unrecognized HTTP 500 still raises HTTP 502 from API
    def plain_500_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(500, text="Internal Server Error")

    def patched_500(*args, **kwargs):
        kwargs["transport"] = httpx.MockTransport(plain_500_handler)
        return real_async_client(*args, **kwargs)

    monkeypatch.setattr(auditor.httpx, "AsyncClient", patched_500)
    resp_500 = client.post("/api/audit", json={"url": "https://plain500.example/"})
    assert resp_500.status_code == 502

    # 2. Normal 200 page mentioning Cloudflare & normal meta-refresh has zero WAF barriers
    normal_html = (
        '<html><head><title>Cloudflare Guide</title><meta http-equiv="refresh" content="300"></head>'
        "<body><main><h1>Cloudflare Guide</h1><p>How Cloudflare CDN works.</p></main></body></html>"
    )

    def normal_handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url == "https://normal.example/":
            return httpx.Response(200, headers={"server": "cloudflare"}, text=normal_html)
        if url == "https://normal.example/robots.txt":
            return httpx.Response(200, text="User-agent: *\nAllow: /\n")
        return httpx.Response(404, text="Not found")

    def patched_normal(*args, **kwargs):
        kwargs["transport"] = httpx.MockTransport(normal_handler)
        return real_async_client(*args, **kwargs)

    monkeypatch.setattr(auditor.httpx, "AsyncClient", patched_normal)
    report = asyncio.run(run_audit("https://normal.example/"))
    assert report.robots.waf_detected is False
    assert report.robots.waf_barriers == []
    assert report.robots.passed is True
    assert report.crawl_access.waf_detected is False
    assert report.crawl_access.waf_barriers == []
    assert report.crawl_access.passed is True


def test_check_robots_uses_robots_txt_parser_without_protego(monkeypatch):
    assert not hasattr(auditor, "Protego")

    parse_calls: list[str] = []
    original_init = auditor.RobotsTxtParser.__init__

    def spy_init(self, content: str = ""):
        parse_calls.append(content)
        original_init(self, content)

    monkeypatch.setattr(auditor.RobotsTxtParser, "__init__", spy_init)

    robots_txt = (
        "\ufeffUser-agent: *\n"
        "Disallow: /\n"
        "Allow: /docs/\n"
        "Disallow: /*.pdf$\n"
        "Sitemap: https://example.com/sitemap.xml\n"
    )

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text=robots_txt)

    async def _run():
        async with _mock_client(handler) as client:
            docs = await check_robots(client, "https://example.com/docs/guide")
            pdf = await check_robots(client, "https://example.com/files/spec.pdf")
            docs_pdf = await check_robots(client, "https://example.com/docs/spec.pdf")
            docs_pdf_query = await check_robots(client, "https://example.com/docs/spec.pdf?download=1")
            return docs, pdf, docs_pdf, docs_pdf_query

    docs_report, pdf_report, docs_pdf_report, docs_pdf_query_report = asyncio.run(_run())

    assert len(parse_calls) == 4
    assert all(not call.startswith("\ufeff") for call in parse_calls)

    docs_by_agent = {rule.agent: rule for rule in docs_report.agents}
    assert docs_by_agent["OAI-SearchBot"].status == "allowed"
    assert docs_by_agent["OAI-SearchBot"].matched_rule == "Allow: /docs/"
    assert docs_by_agent["OAI-SearchBot"].matched_group == "*"
    assert docs_by_agent["GPTBot"].status == "allowed"
    assert docs_report.sitemaps == ["https://example.com/sitemap.xml"]
    assert docs_report.passed is True

    pdf_by_agent = {rule.agent: rule for rule in pdf_report.agents}
    assert pdf_by_agent["OAI-SearchBot"].status == "blocked"
    assert pdf_by_agent["OAI-SearchBot"].matched_rule == "Disallow: /*.pdf$"
    assert pdf_by_agent["GPTBot"].status == "blocked"
    assert pdf_report.passed is False

    # Disallow: /*.pdf$ (7 octets) overrides Allow: /docs/ (6 octets) for exact .pdf end
    docs_pdf_by_agent = {rule.agent: rule for rule in docs_pdf_report.agents}
    assert docs_pdf_by_agent["GPTBot"].status == "blocked"
    assert docs_pdf_by_agent["GPTBot"].matched_rule == "Disallow: /*.pdf$"

    # End anchor '$' does not match when a query string follows .pdf, so Allow: /docs/ wins
    docs_pdf_query_by_agent = {rule.agent: rule for rule in docs_pdf_query_report.agents}
    assert docs_pdf_query_by_agent["GPTBot"].status == "allowed"
    assert docs_pdf_query_by_agent["GPTBot"].matched_rule == "Allow: /docs/"


def test_check_robots_rfc9309_4xx_and_5xx_status_codes():
    async def _fetch_status(code: int, *, headers: dict[str, str] | None = None, text: str | None = None):
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(code, headers=headers or {}, text=text if text is not None else f"Status {code}")

        async with _mock_client(handler) as client:
            return await check_robots(client, "https://example.com/docs/guide")

    async def _run():
        results_missing = [await _fetch_status(code) for code in (404, 410)]
        r403_cf = await _fetch_status(
            403,
            headers={"cf-mitigated": "challenge", "server": "cloudflare"},
            text="<html><title>Just a moment...</title><body>Enable JavaScript and cookies to continue cloudflare</body></html>",
        )
        r403_generic = await _fetch_status(403, headers={"server": "nginx"}, text="Forbidden")
        r429 = await _fetch_status(429, headers={"retry-after": "60"}, text="Too Many Requests")
        results_5xx = [await _fetch_status(code) for code in (500, 502, 503)]
        return results_missing, r403_cf, r403_generic, r429, results_5xx

    results_missing, r403_cf, r403_generic, r429, results_5xx = asyncio.run(_run())

    for report in results_missing:
        assert report.found is False
        assert report.passed is True
        assert report.search_passed is True
        assert report.training_passed is True
        assert report.waf_detected is False
        assert report.waf_barriers == []
        assert report.error is None
        assert all(rule.status == "allowed" for rule in report.agents)

    for report in (r403_cf, r403_generic):
        assert report.found is False
        assert report.passed is False
        assert report.search_passed is False
        assert report.training_passed is False
        assert report.waf_detected is True
        assert len(report.waf_barriers) >= 1
        assert report.error is not None
        assert all(rule.status == "blocked" for rule in report.agents)
        assert any(f.code == "robots_waf_blocked" and f.severity == "error" for f in report.findings)

    assert any(b.provider == "cloudflare" for b in r403_cf.waf_barriers)

    assert r429.found is False
    assert r429.passed is False
    assert r429.search_passed is False
    assert r429.training_passed is False
    assert r429.error is not None and "429" in r429.error
    assert all(rule.status == "blocked" for rule in r429.agents)
    assert any(f.code == "robots_rate_limited" and f.severity == "error" for f in r429.findings)

    for code, report in zip((500, 502, 503), results_5xx, strict=True):
        assert report.found is False
        assert report.passed is False
        assert report.search_passed is False
        assert report.training_passed is False
        assert report.error == f"HTTP {code}"
        assert all(rule.status == "blocked" for rule in report.agents)


def test_check_robots_rejects_http_200_waf_interstitial_and_flags_html_soft_404():
    waf_html = (
        "<!DOCTYPE html><html><head><title>Just a moment...</title></head>"
        "<body><script src='/cdn-cgi/challenge-platform/scripts/jsd/main.js'></script>"
        "<p>Enable JavaScript and cookies to continue</p></body></html>"
    )
    soft_404_html = "<!DOCTYPE html><html><head><title>Page Not Found</title></head><body><h1>404</h1></body></html>"

    async def _run():
        async with _mock_client(
            lambda req: httpx.Response(200, headers={"content-type": "text/html; charset=utf-8"}, text=waf_html)
        ) as c_waf:
            r_waf = await check_robots(c_waf, "https://example.com/docs/guide")

        async with _mock_client(
            lambda req: httpx.Response(200, headers={"content-type": "text/html"}, text=soft_404_html)
        ) as c_soft:
            r_soft_html_ct = await check_robots(c_soft, "https://example.com/docs/guide")

        async with _mock_client(
            lambda req: httpx.Response(200, headers={"content-type": "text/plain"}, text=soft_404_html)
        ) as c_soft_plain:
            r_soft_plain_ct = await check_robots(c_soft_plain, "https://example.com/docs/guide")

        return r_waf, r_soft_html_ct, r_soft_plain_ct

    r_waf, r_soft_html_ct, r_soft_plain_ct = asyncio.run(_run())

    assert r_waf.found is False
    assert r_waf.passed is False
    assert r_waf.search_passed is False
    assert r_waf.training_passed is False
    assert r_waf.waf_detected is True
    assert len(r_waf.waf_barriers) >= 1
    assert r_waf.error is not None
    assert all(rule.status == "blocked" for rule in r_waf.agents)
    assert any(f.code == "robots_waf_interstitial" and f.severity == "error" for f in r_waf.findings)

    for report in (r_soft_html_ct, r_soft_plain_ct):
        assert report.found is False
        assert not (report.found and report.passed)
        assert report.waf_detected is False
        assert report.error is None
        assert any(f.code == "robots_html_soft_404" and f.severity == "warning" for f in report.findings)


def test_check_robots_over_512_kib_and_crawl_delay_reporting(monkeypatch):
    from app.robots_parser import MAX_ROBOTS_BYTES

    header = (
        "User-agent: *\n"
        "Crawl-delay: 3\n"
        "Allow: /docs/\n\n"
        "User-agent: GPTBot\n"
        "Crawl-delay: 15\n"
        "Disallow: /docs/\n\n"
    )
    padding_line = "# " + ("a" * 1000) + "\n"
    repetitions = (MAX_ROBOTS_BYTES // len(padding_line.encode("utf-8"))) + 5
    # Rule after 512 KiB must be ignored consistently by the single parser
    robots_txt = header + (padding_line * repetitions) + "User-agent: *\nDisallow: /docs/\n"
    expected_bytes = len(robots_txt.encode("utf-8"))
    assert expected_bytes > MAX_ROBOTS_BYTES

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text=robots_txt)

    async def _run():
        async with _mock_client(handler) as client:
            return await check_robots(client, "https://example.com/docs/guide")

    report = asyncio.run(_run())
    assert report.found is True
    assert report.truncated is True
    assert report.byte_length == expected_bytes
    assert report.crawl_delay == 3.0
    assert report.crawl_delays == {"*": 3.0, "GPTBot": 15.0}

    finding_codes = {(f.code, f.severity, f.target) for f in report.findings}
    assert ("robots_truncated", "warning", "https://example.com/robots.txt") in finding_codes
    assert ("robots_excessive_crawl_delay", "warning", "GPTBot") in finding_codes
    assert ("robots_excessive_crawl_delay", "warning", "*") not in finding_codes

    # Configurable threshold on Settings lowers the warning bar
    monkeypatch.setattr(auditor.settings, "robots_max_crawl_delay_seconds", 2.0)
    stricter_report = asyncio.run(_run())
    stricter_targets = {
        f.target for f in stricter_report.findings if f.code == "robots_excessive_crawl_delay"
    }
    assert stricter_targets == {"*", "GPTBot"}

    by_agent = {rule.agent: rule for rule in report.agents}
    assert by_agent["OAI-SearchBot"].status == "allowed"
    assert by_agent["OAI-SearchBot"].matched_rule == "Allow: /docs/"
    assert by_agent["OAI-SearchBot"].matched_group == "*"
    assert by_agent["OAI-SearchBot"].crawl_delay == 3.0

    assert by_agent["GPTBot"].status == "blocked"
    assert by_agent["GPTBot"].matched_rule == "Disallow: /docs/"
    assert by_agent["GPTBot"].matched_group == "GPTBot"
    assert by_agent["GPTBot"].crawl_delay == 15.0


def test_fetch_ai_txt_file_valid_ssrf_and_truncation(monkeypatch):
    async def check_public(url: str) -> None:
        if "127.0.0.1" in url:
            raise ValueError("Private, loopback, or reserved network addresses are not allowed")

    monkeypatch.setattr(auditor, "validate_public_url", check_public)

    def ok_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            text="User-agent: *\nAllow: /\nContent-Usage: train-ai=n, search=y\nUser-agent: GPTBot\nDisallow: /\n",
        )

    def redirect_private_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"Location": "http://127.0.0.1/ai.txt"})

    def oversized_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="User-agent: *\nAllow: /\n" + ("# pad\n" * 500))

    async def _run():
        async with _mock_client(ok_handler) as c_ok:
            ok = await auditor.fetch_ai_txt_file(c_ok, "https://example.com/", "https://example.com/docs")
        async with _mock_client(redirect_private_handler) as c_ssrf:
            ssrf = await auditor.fetch_ai_txt_file(c_ssrf, "https://example.com/", "https://example.com/docs")
        monkeypatch.setattr(auditor.settings, "max_response_bytes", 64)
        async with _mock_client(oversized_handler) as c_big:
            big = await auditor.fetch_ai_txt_file(c_big, "https://example.com/", "https://example.com/docs")
        return ok, ssrf, big

    ok_report, ssrf_report, big_report = asyncio.run(_run())
    assert ok_report.found is True
    assert ok_report.valid is True
    assert ok_report.matched_agents["GPTBot"] == "blocked"
    assert ok_report.matched_agents["OAI-SearchBot"] == "allowed"
    assert ok_report.usage_preferences["*"] == {"search": "allowed", "ai_train": "blocked"}

    assert ssrf_report.found is False
    assert ssrf_report.error == "Private, loopback, or reserved network addresses are not allowed"

    assert big_report.found is True
    assert big_report.valid is False
    assert big_report.error == "ai.txt exceeded max_response_bytes"


def test_run_audit_manual_redirect_validates_every_hop_and_populates_crawl_access(monkeypatch):
    events: list[tuple[str, str]] = []
    client_follow_redirects_flags: list[bool] = []

    async def spy_validate(url: str) -> None:
        events.append(("validate", url))

    async def fake_render(url: str) -> str:
        return "<body><main><h1>Final Guide</h1><p>Content here.</p></main></body>"

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        events.append(("fetch", url))
        if url == "https://example.com/start":
            return httpx.Response(301, headers={"Location": "/step-two"})
        if url == "https://example.com/step-two":
            return httpx.Response(
                307,
                headers={
                    "Location": "https://cdn.example.com/step-three",
                    "X-Robots-Tag": "noindex",
                },
            )
        if url == "https://cdn.example.com/step-three":
            return httpx.Response(308, headers={"Location": "/docs/guide"})
        if url == "https://cdn.example.com/docs/guide":
            return httpx.Response(
                200,
                text="<html><body><main><h1>Final Guide</h1><p>Content here.</p></main></body></html>",
            )
        if url == "https://cdn.example.com/robots.txt":
            return httpx.Response(200, text="User-agent: *\nAllow: /\n")
        return httpx.Response(404, text="Not found")

    real_async_client = httpx.AsyncClient

    def patched_async_client(*args, **kwargs):
        client_follow_redirects_flags.append(bool(kwargs.get("follow_redirects", False)))
        kwargs["transport"] = httpx.MockTransport(handler)
        return real_async_client(*args, **kwargs)

    monkeypatch.setattr(auditor, "validate_public_url", spy_validate)
    monkeypatch.setattr(auditor, "render_html", fake_render)
    monkeypatch.setattr(auditor.httpx, "AsyncClient", patched_async_client)

    report = asyncio.run(run_audit("https://example.com/start"))

    assert client_follow_redirects_flags == [False]
    assert report.final_url == "https://cdn.example.com/docs/guide"

    # Every hop must be validated before it is fetched
    expected_hop_urls = [
        "https://example.com/start",
        "https://example.com/step-two",
        "https://cdn.example.com/step-three",
        "https://cdn.example.com/docs/guide",
    ]
    for hop_url in expected_hop_urls:
        validate_idx = events.index(("validate", hop_url))
        fetch_idx = events.index(("fetch", hop_url))
        assert validate_idx < fetch_idx, f"Expected validate before fetch for {hop_url}"

    ca = report.crawl_access
    assert ca.initial_url == "https://example.com/start"
    assert ca.final_url == "https://cdn.example.com/docs/guide"
    assert ca.final_status_code == 200
    assert ca.redirect_count == 3
    assert ca.redirect_loop is False
    assert ca.max_hops_exceeded is False
    assert ca.waf_detected is False
    assert ca.passed is True
    assert [(h.url, h.status_code, h.location, h.x_robots_tag) for h in ca.redirect_hops] == [
        ("https://example.com/start", 301, "/step-two", []),
        ("https://example.com/step-two", 307, "https://cdn.example.com/step-three", ["noindex"]),
        ("https://cdn.example.com/step-three", 308, "/docs/guide", []),
    ]

    assert any(
        d.source == "x-robots-tag"
        and d.directive == "noindex"
        and d.hop_url == "https://example.com/step-two"
        for d in report.robots.page_directives
    )
    assert report.robots.passed is False


def test_run_audit_blocks_intermediate_private_redirect_ssrf(monkeypatch):
    fetched_urls: list[str] = []

    async def validate_blocking_private(url: str) -> None:
        if "127.0.0.1" in url:
            raise ValueError("Private, loopback, or reserved network addresses are not allowed")

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        fetched_urls.append(url)
        if url == "https://public.example/redirect":
            return httpx.Response(302, headers={"Location": "http://127.0.0.1/admin"})
        return httpx.Response(200, text="should never be reached")

    real_async_client = httpx.AsyncClient

    def patched_async_client(*args, **kwargs):
        kwargs["transport"] = httpx.MockTransport(handler)
        return real_async_client(*args, **kwargs)

    monkeypatch.setattr(auditor, "validate_public_url", validate_blocking_private)
    monkeypatch.setattr(auditor.httpx, "AsyncClient", patched_async_client)

    client = TestClient(app)
    resp = client.post("/api/audit", json={"url": "https://public.example/redirect"})
    assert resp.status_code == 400
    assert "Private, loopback, or reserved" in resp.json()["detail"]
    assert fetched_urls == ["https://public.example/redirect"]


def test_run_audit_redirect_loop_and_max_hops_terminate_cleanly(monkeypatch):
    async def allow_url(url: str) -> None:
        return None

    async def fake_render(url: str) -> str:
        return "<body>Redirecting</body>"

    monkeypatch.setattr(auditor, "validate_public_url", allow_url)
    monkeypatch.setattr(auditor, "render_html", fake_render)
    real_async_client = httpx.AsyncClient

    # 1. Explicit redirect loop: /a -> /b -> /a
    def loop_handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url == "https://loop.example/a":
            return httpx.Response(301, headers={"Location": "/b"})
        if url == "https://loop.example/b":
            return httpx.Response(302, headers={"Location": "/a"})
        if url == "https://loop.example/robots.txt":
            return httpx.Response(200, text="User-agent: *\nAllow: /\n")
        return httpx.Response(404, text="Not found")

    def patched_loop_client(*args, **kwargs):
        kwargs["transport"] = httpx.MockTransport(loop_handler)
        return real_async_client(*args, **kwargs)

    monkeypatch.setattr(auditor.httpx, "AsyncClient", patched_loop_client)

    client = TestClient(app)
    resp = client.post("/api/audit", json={"url": "https://loop.example/a"})
    assert resp.status_code == 200
    payload = resp.json()
    ca = payload["crawl_access"]
    assert ca["redirect_loop"] is True
    assert ca["max_hops_exceeded"] is False
    assert ca["passed"] is False
    assert ca["redirect_count"] == 2
    assert ca["error"] is not None and "loop" in ca["error"].lower()

    # 2. Unbounded redirect chain terminates cleanly at MAX_REDIRECT_HOPS
    def chain_handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url.startswith("https://chain.example/step/"):
            step_num = int(url.rsplit("/", 1)[-1])
            return httpx.Response(303, headers={"Location": f"/step/{step_num + 1}"})
        if url == "https://chain.example/robots.txt":
            return httpx.Response(200, text="User-agent: *\nAllow: /\n")
        return httpx.Response(404, text="Not found")

    def patched_chain_client(*args, **kwargs):
        kwargs["transport"] = httpx.MockTransport(chain_handler)
        return real_async_client(*args, **kwargs)

    monkeypatch.setattr(auditor.httpx, "AsyncClient", patched_chain_client)

    chain_report = asyncio.run(run_audit("https://chain.example/step/0"))
    assert chain_report.crawl_access.max_hops_exceeded is True
    assert chain_report.crawl_access.redirect_loop is False
    assert chain_report.crawl_access.passed is False
    assert chain_report.crawl_access.redirect_count == auditor.MAX_REDIRECT_HOPS
    assert chain_report.crawl_access.error is not None


def test_api_audit_crawl_access_exposes_waf_barriers_for_403_503_and_200_interstitial(monkeypatch):
    async def allow_url(url: str) -> None:
        return None

    async def fake_render(url: str) -> str:
        return "<body>Challenge</body>"

    monkeypatch.setattr(auditor, "validate_public_url", allow_url)
    monkeypatch.setattr(auditor, "render_html", fake_render)
    real_async_client = httpx.AsyncClient

    cf_interstitial = (
        "<!doctype html><html><head><title>Just a moment...</title></head>"
        '<body><script src="/cdn-cgi/challenge-platform/h/b/orchestrate/chl_page/v1"></script>'
        "<p>Enable JavaScript and cookies to continue</p></body></html>"
    )

    cases = [
        (403, {"cf-mitigated": "challenge", "server": "cloudflare"}, "<html><body>Blocked</body></html>", "header"),
        (503, {"cf-mitigated": "challenge", "server": "cloudflare"}, "<html><body>Blocked</body></html>", "header"),
        (200, {"server": "cloudflare"}, cf_interstitial, "html_interstitial"),
    ]

    for status_code, headers, body, expected_signal_type in cases:
        def make_handler(sc: int, hdrs: dict[str, str], html_body: str):
            def handler(request: httpx.Request) -> httpx.Response:
                url = str(request.url)
                if url == "https://waf.example/target":
                    return httpx.Response(sc, headers=hdrs, text=html_body)
                if url == "https://waf.example/robots.txt":
                    return httpx.Response(200, text="User-agent: *\nAllow: /\n")
                return httpx.Response(404, text="Not found")

            return handler

        def patched_client(*args, _h=make_handler(status_code, headers, body), **kwargs):
            kwargs["transport"] = httpx.MockTransport(_h)
            return real_async_client(*args, **kwargs)

        monkeypatch.setattr(auditor.httpx, "AsyncClient", patched_client)

        client = TestClient(app)
        resp = client.post("/api/audit", json={"url": "https://waf.example/target"})
        assert resp.status_code == 200
        ca = resp.json()["crawl_access"]
        assert ca["final_status_code"] == status_code
        assert ca["waf_detected"] is True
        assert ca["passed"] is False
        assert any(
            b["provider"] == "cloudflare" and b["signal_type"] == expected_signal_type
            for b in ca["waf_barriers"]
        )


def test_check_robots_parses_content_signal_valid_missing_and_malformed():
    robots_valid = (
        "User-agent: *\n"
        "Content-Signal: ai-train=no, search=yes\n"
        "Allow: /\n\n"
        "User-agent: GPTBot\n"
        "Content-Signal: ai-input=no\n"
        "Allow: /\n"
    )
    robots_malformed = (
        "Content-Signal: ai-train=no\n"
        "User-agent: *\n"
        "Content-Signal: ai-train=maybe, badtoken, search=yes,\n"
        "Allow: /\n"
    )

    def make_handler(body: str):
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, text=body)

        return handler

    async def _run():
        async with _mock_client(make_handler(robots_valid)) as client:
            valid = await check_robots(
                client,
                "https://example.com/article",
                response_headers=httpx.Headers([("Content-Signal", "ai-train=no, ai-input=yes")]),
            )
            missing = await check_robots(
                client,
                "https://example.com/article",
                response_headers={},
            )
        async with _mock_client(make_handler("User-agent: *\nAllow: /\n")) as plain_client:
            no_signals = await check_robots(plain_client, "https://example.com/article")
        async with _mock_client(make_handler(robots_malformed)) as bad_client:
            malformed = await check_robots(
                bad_client,
                "https://example.com/article",
                response_headers={"Content-Signal": "unknown=yes, search=invalid"},
            )
        return valid, missing, no_signals, malformed

    valid, missing, no_signals, malformed = asyncio.run(_run())

    # Valid header + robots.txt directives
    assert valid.passed is True
    assert valid.search_passed is True
    assert valid.training_passed is True
    assert valid.malformed_content_signals == []
    assert len(valid.content_signals) == 3
    header_directives = [d for d in valid.content_signals if d.source == "http_header"]
    robots_directives = {d.user_agent: d for d in valid.content_signals if d.source == "robots.txt"}
    assert len(header_directives) == 1
    assert header_directives[0].signals == {"ai-train": "no", "ai-input": "yes"}
    assert robots_directives["*"].signals == {"ai-train": "no", "search": "yes"}
    assert robots_directives["GPTBot"].signals == {"ai-input": "no"}

    # Robots-only when header is absent
    assert len(missing.content_signals) == 2
    assert all(d.source == "robots.txt" for d in missing.content_signals)

    # Completely missing
    assert no_signals.content_signals == []
    assert no_signals.malformed_content_signals == []

    # Malformed directives recorded without crashing or altering robots pass status
    assert malformed.passed is True
    assert malformed.search_passed is True
    assert malformed.training_passed is True
    assert len(malformed.content_signals) == 1
    assert malformed.content_signals[0].source == "robots.txt"
    assert malformed.content_signals[0].signals == {"search": "yes"}
    assert "unknown=yes" in malformed.malformed_content_signals
    assert "search=invalid" in malformed.malformed_content_signals
    assert "ai-train=maybe" in malformed.malformed_content_signals
    assert "badtoken" in malformed.malformed_content_signals
    assert any("Orphan Content-Signal" in item for item in malformed.malformed_content_signals)


def test_check_robots_parses_tdm_headers_and_meta_valid_missing_and_malformed():
    def handler_200(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="User-agent: *\nAllow: /\n")

    def handler_404(request: httpx.Request) -> httpx.Response:
        return httpx.Response(404, text="Not found")

    html_reserved = (
        '<html><head>'
        '<meta name="tdm-reservation" content="1" />'
        '<meta name="tdm-policy" content="/policies/meta-tdm.json" />'
        "</head><body><p>Hello</p></body></html>"
    )
    html_malformed = (
        '<html><head>'
        '<meta name="tdm-reservation" content="maybe" />'
        '<meta name="tdm-policy" content="javascript:alert(1)" />'
        "</head><body><p>Hello</p></body></html>"
    )

    async def _run():
        async with _mock_client(handler_200) as client:
            header_precedence = await check_robots(
                client,
                "https://example.com/posts/1",
                response_headers={
                    "TDM-Reservation": "0",
                    "TDM-Policy": "https://example.com/policies/header-tdm.json",
                },
                html=html_reserved,
            )
            meta_only = await check_robots(
                client,
                "https://example.com/posts/1",
                html=html_reserved,
            )
            missing = await check_robots(
                client,
                "https://example.com/posts/1",
                html="<html><head><title>Plain</title></head><body>Hi</body></html>",
            )
            malformed = await check_robots(
                client,
                "https://example.com/posts/1",
                response_headers={"TDM-Reservation": "2", "TDM-Policy": "ftp://example.com/policy"},
                html=html_malformed,
            )
        async with _mock_client(handler_404) as client_404:
            on_404 = await check_robots(
                client_404,
                "https://example.com/posts/1",
                response_headers={
                    "Content-Signal": "ai-train=no",
                    "TDM-Reservation": "1",
                    "TDM-Policy": "/legal/tdm.json",
                },
                html=html_reserved,
            )
        return header_precedence, meta_only, missing, malformed, on_404

    header_precedence, meta_only, missing, malformed, on_404 = asyncio.run(_run())

    # Header takes precedence over HTML meta; both signals preserved
    assert header_precedence.passed is True
    assert header_precedence.search_passed is True
    assert header_precedence.training_passed is True
    assert header_precedence.tdm_reservation == "not_reserved"
    assert header_precedence.tdm_policy_url is None
    assert [s.source for s in header_precedence.tdm_signals] == ["http_header", "html_meta"]

    # Meta-only reservation resolves relative policy URL
    assert meta_only.tdm_reservation == "reserved"
    assert meta_only.tdm_policy_url == "https://example.com/policies/meta-tdm.json"
    assert len(meta_only.tdm_signals) == 1
    assert meta_only.tdm_signals[0].source == "html_meta"

    # Missing TDM
    assert missing.tdm_signals == []
    assert missing.tdm_reservation == "not_declared"
    assert missing.tdm_policy_url is None

    # Malformed TDM ignored safely
    assert malformed.tdm_signals == []
    assert malformed.tdm_reservation == "not_declared"
    assert malformed.tdm_policy_url is None
    assert malformed.passed is True

    # Passive header/meta signals preserved even when robots.txt is 404
    assert on_404.found is False
    assert on_404.passed is True
    assert len(on_404.content_signals) == 1
    assert on_404.content_signals[0].source == "http_header"
    assert on_404.tdm_reservation == "reserved"
    assert on_404.tdm_policy_url == "https://example.com/legal/tdm.json"


def test_check_discovery_extracts_markdown_alternates_and_vary_accept_without_altering_feeds(monkeypatch):
    async def allow_url(url: str) -> None:
        return None

    monkeypatch.setattr(auditor, "validate_public_url", allow_url)

    sitemap_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
        "<url><loc>https://example.com/docs</loc></url>"
        "</urlset>"
    )
    html = """
    <html>
      <head>
        <link rel="alternate" type="application/rss+xml" title="Blog RSS" href="/rss.xml" />
        <link rel="alternate" type="application/atom+xml" title="Atom" href="/atom.xml" />
        <link rel="alternate" type="text/markdown" title="Markdown Guide" href="/docs/guide.md" />
        <link rel="alternate" type="text/markdown" title="Duplicate" href="https://example.com/docs/guide.md" />
        <link rel="alternate" type="text/x-markdown; charset=utf-8" href="raw.md" />
        <link rel="alternate" type="text/markdown" href="   " />
        <link rel="stylesheet" type="text/markdown" href="/ignored.md" />
      </head>
      <body><p>Guide</p></body>
    </html>
    """

    def handler_ok(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text=sitemap_xml)

    def handler_404(request: httpx.Request) -> httpx.Response:
        return httpx.Response(404, text="Not found")

    async def _run():
        async with _mock_client(handler_ok) as client:
            with_vary = await check_discovery(
                client,
                "https://example.com/",
                "https://example.com/docs/guide",
                html,
                [],
                response_headers={"Vary": "Accept-Encoding, Accept"},
            )
            multi_vary = await check_discovery(
                client,
                "https://example.com/",
                "https://example.com/docs/guide",
                html,
                [],
                response_headers=httpx.Headers([("Vary", "User-Agent"), ("Vary", "accept")]),
            )
            non_matching_vary = await check_discovery(
                client,
                "https://example.com/",
                "https://example.com/docs/guide",
                html,
                [],
                response_headers={"Vary": "Accept-Encoding, Origin"},
            )
            star_vary = await check_discovery(
                client,
                "https://example.com/",
                "https://example.com/docs/guide",
                html,
                [],
                response_headers={"Vary": "*"},
            )
            missing_vary = await check_discovery(
                client,
                "https://example.com/",
                "https://example.com/docs/guide",
                "<html><head></head><body>Plain</body></html>",
                [],
            )
        async with _mock_client(handler_404) as client_404:
            on_404 = await check_discovery(
                client_404,
                "https://example.com/",
                "https://example.com/docs/guide",
                html,
                [],
                response_headers={"Vary": "Accept"},
            )
        return with_vary, multi_vary, non_matching_vary, star_vary, missing_vary, on_404

    with_vary, multi_vary, non_matching_vary, star_vary, missing_vary, on_404 = asyncio.run(_run())

    # RSS and Atom feeds are unchanged and exclude Markdown alternates
    assert [(f.url, f.type, f.title) for f in with_vary.feeds] == [
        ("https://example.com/rss.xml", "application/rss+xml", "Blog RSS"),
        ("https://example.com/atom.xml", "application/atom+xml", "Atom"),
    ]
    # Markdown alternates collected separately, deduplicated, and resolved
    assert [(m.url, m.type, m.title) for m in with_vary.markdown_alternates] == [
        ("https://example.com/docs/guide.md", "text/markdown", "Markdown Guide"),
        ("https://example.com/docs/raw.md", "text/x-markdown", None),
    ]
    assert with_vary.vary_accept is True
    assert multi_vary.vary_accept is True
    assert non_matching_vary.vary_accept is False
    assert star_vary.vary_accept is False
    assert missing_vary.vary_accept is False
    assert missing_vary.markdown_alternates == []

    # Preserved even when sitemap.xml is 404
    assert on_404.sitemap_found is False
    assert on_404.vary_accept is True
    assert len(on_404.markdown_alternates) == 2


def test_api_audit_populates_passive_signals_on_robots_and_discovery_without_extra_requests(monkeypatch):
    page_html = """
    <html>
      <head>
        <title>Docs</title>
        <meta name="tdm-reservation" content="1" />
        <meta name="tdm-policy" content="/legal/tdm-policy.json" />
        <link rel="alternate" type="application/rss+xml" title="Updates" href="/feed.xml" />
        <link rel="alternate" type="text/markdown" title="Markdown" href="/docs/page.md" />
      </head>
      <body><main><h1>Docs</h1><p>Passive policy and Markdown discovery test.</p></main></body>
    </html>
    """
    requests_made: list[tuple[str, str]] = []

    async def allow_url(url: str) -> None:
        return None

    async def fake_render(url: str) -> str:
        return page_html

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        accept = request.headers.get("accept", "")
        requests_made.append((url, accept))
        if url == "https://example.com/docs/page":
            if accept == "text/markdown":
                return httpx.Response(200, text=page_html, headers={"Content-Type": "text/html"})
            return httpx.Response(
                200,
                text=page_html,
                headers={
                    "Content-Type": "text/html",
                    "Content-Signal": "ai-train=no, search=yes",
                    "Vary": "Accept-Encoding, Accept",
                },
            )
        if url == "https://example.com/robots.txt":
            return httpx.Response(
                200,
                text="User-agent: *\nContent-Signal: ai-input=yes\nAllow: /\n",
            )
        if url == "https://example.com/sitemap.xml":
            return httpx.Response(
                200,
                text=(
                    '<?xml version="1.0" encoding="UTF-8"?>'
                    '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
                    "<url><loc>https://example.com/docs/page</loc></url>"
                    "</urlset>"
                ),
            )
        return httpx.Response(404, text="Not Found")

    real_async_client = httpx.AsyncClient

    def patched_async_client(*args, **kwargs):
        kwargs["transport"] = httpx.MockTransport(handler)
        return real_async_client(*args, **kwargs)

    monkeypatch.setattr(auditor, "validate_public_url", allow_url)
    monkeypatch.setattr(auditor, "render_html", fake_render)
    monkeypatch.setattr(auditor.httpx, "AsyncClient", patched_async_client)

    client = TestClient(app)
    response = client.post("/api/audit", json={"url": "https://example.com/docs/page"})
    assert response.status_code == 200
    payload = response.json()

    robots = payload["robots"]
    assert robots["passed"] is True
    assert robots["search_passed"] is True
    assert robots["training_passed"] is True
    assert robots["tdm_reservation"] == "reserved"
    assert robots["tdm_policy_url"] == "https://example.com/legal/tdm-policy.json"
    assert len(robots["tdm_signals"]) == 1
    assert robots["tdm_signals"][0]["source"] == "html_meta"
    assert {cs["source"] for cs in robots["content_signals"]} == {"http_header", "robots.txt"}
    assert robots["malformed_content_signals"] == []

    discovery = payload["discovery"]
    assert discovery["vary_accept"] is True
    assert discovery["feeds"] == [
        {
            "url": "https://example.com/feed.xml",
            "type": "application/rss+xml",
            "title": "Updates",
            "reachable": False,
            "status_code": 404,
            "content_type": "text/plain",
            "error": "HTTP 404",
        }
    ]
    assert discovery["markdown_alternates"] == [
        {
            "url": "https://example.com/docs/page.md",
            "type": "text/markdown",
            "title": "Markdown",
            "source": "html_link",
        }
    ]

    # Exact outbound requests including /ai.txt, /.well-known/rsl.xml, well-known agent/API probes, bounded feed probe, subpath llms probes, and crawler probes
    probe_count = len(auditor.settings.crawler_probe_agents)
    requested_urls = [url for url, _ in requests_made]
    assert len(requests_made) == 18 + probe_count
    assert requested_urls.count("https://example.com/robots.txt") == 1
    assert requested_urls.count("https://example.com/sitemap.xml") == 1
    assert requested_urls.count("https://example.com/llms.txt") == 1
    assert requested_urls.count("https://example.com/llms-full.txt") == 1
    assert requested_urls.count("https://example.com/docs/llms.txt") == 1
    assert requested_urls.count("https://example.com/docs/llms-full.txt") == 1
    assert requested_urls.count("https://example.com/.well-known/tdmrep.json") == 1
    assert requested_urls.count("https://example.com/ai.txt") == 1
    assert requested_urls.count("https://example.com/.well-known/rsl.xml") == 1
    assert requested_urls.count("https://example.com/.well-known/agent-card.json") == 1
    assert requested_urls.count("https://example.com/.well-known/agent.json") == 1
    assert requested_urls.count("https://example.com/.well-known/api-catalog") == 1
    assert requested_urls.count("https://example.com/.well-known/oauth-protected-resource/docs/page") == 1
    assert requested_urls.count("https://example.com/.well-known/oauth-protected-resource") == 1
    assert requested_urls.count("https://example.com/.well-known/mcp/server-card.json") == 1
    assert requested_urls.count("https://example.com/feed.xml") == 1
    assert requested_urls.count("https://example.com/docs/page") == 2 + probe_count


def test_provenance_canonical_alignment_classification():
    base_body = '<meta name="author" content="Ada Lovelace" /><time datetime="2025-05-01">May 1</time>'

    exact = extract_provenance(
        f'<html lang="en"><head><link rel="canonical" href="https://example.com/articles/geo" />{base_body}</head></html>',
        base_url="https://example.com/articles/geo",
    )
    assert exact.canonical_status == "match"
    assert exact.canonical_matches_final_url is True
    assert exact.passed is True
    assert exact.issues == []

    normalized = extract_provenance(
        f'<html lang="en"><head><link rel="canonical" href="HTTPS://EXAMPLE.COM:443/articles/geo/" />{base_body}</head></html>',
        base_url="https://example.com/articles/geo?utm_source=newsletter&fbclid=abc&gclid=xyz#top",
    )
    assert normalized.canonical_status == "normalized_match"
    assert normalized.canonical_matches_final_url is True
    assert normalized.passed is True
    assert normalized.issues == []

    same_origin = extract_provenance(
        f'<html lang="en"><head><link rel="canonical" href="https://example.com/articles/original" />{base_body}</head></html>',
        base_url="https://example.com/articles/copy",
    )
    assert same_origin.canonical_status == "same_origin_mismatch"
    assert same_origin.canonical_matches_final_url is False
    assert same_origin.passed is True
    assert any("same origin" in issue for issue in same_origin.issues)

    cross_origin = extract_provenance(
        f'<html lang="en"><head><link rel="canonical" href="https://other.example/articles/geo" />{base_body}</head></html>',
        base_url="https://example.com/articles/geo",
    )
    assert cross_origin.canonical_status == "cross_origin_mismatch"
    assert cross_origin.canonical_matches_final_url is False
    assert cross_origin.passed is False
    assert any("different origin" in issue for issue in cross_origin.issues)

    missing = extract_provenance(
        f'<html lang="en"><head>{base_body}</head></html>',
        base_url="https://example.com/articles/geo",
    )
    assert missing.canonical_status == "missing"
    assert missing.canonical_matches_final_url is False
    assert missing.passed is False
    assert any("Missing canonical" in issue for issue in missing.issues)


def test_provenance_locale_and_hreflang_validation():
    html = """
    <html lang="en-US">
      <head>
        <link rel="canonical" href="https://example.com/en/guide" />
        <meta property="og:locale" content="en_US" />
        <link rel="alternate" hreflang="es" href="https://example.com/es/guide" />
        <link rel="alternate" hreflang="not_a_tag!!" href="https://example.com/bad/guide" />
        <meta name="author" content="Ada Lovelace" />
        <time datetime="2025-05-01">May 1</time>
      </head>
    </html>
    """
    report = extract_provenance(
        html,
        base_url="https://example.com/en/guide",
        headers={"Content-Language": "fr-FR"},
    )
    assert report.html_lang == "en-US"
    assert report.content_language == "fr-FR"
    assert report.og_locale == "en_US"
    assert len(report.hreflang_links) == 2
    assert report.hreflang_links[0].hreflang == "es"
    assert report.hreflang_links[0].valid_tag is True
    assert report.hreflang_links[1].hreflang == "not_a_tag!!"
    assert report.hreflang_links[1].valid_tag is False
    assert any("Language mismatch" in issue for issue in report.issues)
    assert any("Invalid BCP-47 hreflang tag" in issue for issue in report.issues)
    assert any("self-referencing" in issue for issue in report.issues)

    valid_html = """
    <html lang="en">
      <head>
        <link rel="canonical" href="https://example.com/en/guide" />
        <meta property="og:locale" content="en_US" />
        <link rel="alternate" hreflang="en" href="https://example.com/en/guide" />
        <link rel="alternate" hreflang="x-default" href="https://example.com/" />
        <meta name="author" content="Ada Lovelace" />
        <time datetime="2025-05-01">May 1</time>
      </head>
    </html>
    """
    valid_report = extract_provenance(
        valid_html,
        base_url="https://example.com/en/guide",
        headers={"Content-Language": "en-GB"},
    )
    assert valid_report.issues == []
    assert all(link.valid_tag for link in valid_report.hreflang_links)

    missing_lang = extract_provenance(
        '<html><head><link rel="canonical" href="https://example.com/" /><meta name="author" content="Ada" /><time datetime="2025-05-01"></time></head></html>',
        base_url="https://example.com/",
    )
    assert missing_lang.html_lang is None
    assert any("Missing <html lang>" in issue for issue in missing_lang.issues)


def test_provenance_date_ordering_and_future_date_validation():
    from datetime import datetime, timedelta, timezone

    inverted_html = """
    <html lang="en">
      <head>
        <link rel="canonical" href="https://example.com/post" />
        <meta name="author" content="Ada Lovelace" />
        <meta property="article:published_time" content="2025-06-10T12:00:00Z" />
        <meta property="article:modified_time" content="2025-06-09T12:00:00Z" />
      </head>
    </html>
    """
    inverted = extract_provenance(inverted_html, base_url="https://example.com/post")
    assert inverted.dates_valid is False
    assert inverted.passed is False
    assert any("precedes published_date" in issue for issue in inverted.issues)

    future_ts = (datetime.now(timezone.utc) + timedelta(hours=48)).strftime("%Y-%m-%dT%H:%M:%SZ")
    future_html = f"""
    <html lang="en">
      <head>
        <link rel="canonical" href="https://example.com/post" />
        <meta name="author" content="Ada Lovelace" />
        <meta property="article:published_time" content="{future_ts}" />
      </head>
    </html>
    """
    future = extract_provenance(future_html, base_url="https://example.com/post")
    assert future.dates_valid is False
    assert future.passed is False
    assert any("more than 24 hours in the future" in issue for issue in future.issues)

    near_future_ts = (datetime.now(timezone.utc) + timedelta(hours=6)).strftime("%Y-%m-%dT%H:%M:%SZ")
    near_future_html = f"""
    <html lang="en">
      <head>
        <link rel="canonical" href="https://example.com/post" />
        <meta name="author" content="Ada Lovelace" />
        <meta property="article:published_time" content="{near_future_ts}" />
      </head>
    </html>
    """
    near_future = extract_provenance(near_future_html, base_url="https://example.com/post")
    assert near_future.dates_valid is True
    assert near_future.passed is True


def test_provenance_author_grounding_and_generic_placeholder_warnings():
    html = """
    <html lang="en">
      <head>
        <link rel="canonical" href="https://example.com/post" />
        <meta name="author" content="Admin" />
        <time datetime="2025-05-01">May 1</time>
        <script type="application/ld+json">
          {
            "@context": "https://schema.org",
            "@type": "Article",
            "author": [
              {"@type": "Person", "name": "Jane Doe", "url": "https://example.com/authors/jane"},
              {"@type": "Person", "name": "Staff"},
              {"@type": "Person", "name": "Alan Turing", "sameAs": "https://en.wikipedia.org/wiki/Alan_Turing"}
            ],
            "datePublished": "2025-05-01"
          }
        </script>
      </head>
      <body>
        <a rel="author" href="/team/grace">Grace Hopper</a>
        <a rel="author" href="javascript:alert(1)">Ungrounded Link</a>
      </body>
    </html>
    """
    report = extract_provenance(html, base_url="https://example.com/post")
    assert report.passed is True
    assert report.grounded_authors == ["Jane Doe", "Alan Turing", "Grace Hopper"]
    assert "Staff" not in report.grounded_authors
    assert "Admin" not in report.grounded_authors
    assert "Ungrounded Link" not in report.grounded_authors
    assert any("Generic placeholder author" in issue and "Admin" in issue for issue in report.issues)
    assert any("Generic placeholder author" in issue and "Staff" in issue for issue in report.issues)


def test_check_discovery_multi_sitemap_and_caps(monkeypatch):
    from app.config import Settings

    async def allow_all(url: str) -> None:
        return None

    monkeypatch.setattr(auditor, "validate_public_url", allow_all)

    s1 = '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>https://example.com/other</loc></url></urlset>'
    s2 = '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>https://example.com/blog/post/</loc></url></urlset>'

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url == "https://example.com/s1.xml":
            return httpx.Response(200, text=s1)
        if url == "https://example.com/s2.xml":
            return httpx.Response(200, text=s2)
        return httpx.Response(200, text=s1)

    async def _run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            found_in_second = await check_discovery(
                client,
                "https://example.com/",
                "https://example.com/blog/post?utm_source=x",
                "<html><head></head><body></body></html>",
                ["https://example.com/s1.xml", "https://example.com/s2.xml"],
            )
            not_found = await check_discovery(
                client,
                "https://example.com/",
                "https://example.com/missing-page",
                "<html><head></head><body></body></html>",
                ["https://example.com/s1.xml", "https://example.com/s2.xml"],
            )
            capped = await check_discovery(
                client,
                "https://example.com/",
                "https://example.com/blog/post",
                "<html><head></head><body></body></html>",
                ["https://example.com/s1.xml", "https://example.com/s3.xml", "https://example.com/s2.xml"],
                config=Settings(max_sitemaps_to_check=2),
            )
            return found_in_second, not_found, capped

    found_in_second, not_found, capped = asyncio.run(_run())
    assert found_in_second.sitemaps_checked == 2
    assert found_in_second.final_url_in_sitemap is True
    assert found_in_second.url_count == 2

    assert not_found.sitemaps_checked == 2
    assert not_found.final_url_in_sitemap is False
    assert any("was not found" in issue for issue in not_found.issues)

    assert capped.sitemaps_checked == 2
    assert capped.final_url_in_sitemap is None


def test_check_discovery_sitemapindex_prioritization_caps_and_ssrf(monkeypatch):
    from app.config import Settings

    fetched: list[str] = []

    async def fake_validate(url: str) -> None:
        if "127.0.0.1" in url:
            raise ValueError("Private, loopback, or reserved network addresses are not allowed")

    monkeypatch.setattr(auditor, "validate_public_url", fake_validate)

    index_xml = """
    <sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
      <sitemap><loc>https://other.example/sitemap-1.xml</loc></sitemap>
      <sitemap><loc>https://example.com/products-sitemap.xml</loc></sitemap>
      <sitemap><loc>http://127.0.0.1/private-sitemap.xml</loc></sitemap>
      <sitemap><loc>https://example.com/blog/sitemap.xml</loc></sitemap>
    </sitemapindex>
    """
    blog_xml = '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>https://example.com/blog/geo</loc></url></urlset>'
    products_xml = '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>https://example.com/products/1</loc></url></urlset>'

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        fetched.append(url)
        if url == "https://example.com/sitemap.xml":
            return httpx.Response(200, text=index_xml)
        if url == "https://example.com/blog/sitemap.xml":
            return httpx.Response(200, text=blog_xml)
        if url == "https://example.com/products-sitemap.xml":
            return httpx.Response(200, text=products_xml)
        return httpx.Response(404)

    async def _run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            prioritized = await check_discovery(
                client,
                "https://example.com/",
                "https://example.com/blog/geo",
                "<html><head></head><body></body></html>",
                [],
                config=Settings(max_sitemap_index_children=1),
            )
            fetched.clear()
            capped_miss = await check_discovery(
                client,
                "https://example.com/",
                "https://example.com/unlisted",
                "<html><head></head><body></body></html>",
                [],
                config=Settings(max_sitemap_index_children=2),
            )
            return prioritized, capped_miss

    prioritized, capped_miss = asyncio.run(_run())
    assert prioritized.final_url_in_sitemap is True
    assert prioritized.sitemaps_checked == 2

    assert capped_miss.final_url_in_sitemap is None
    assert "http://127.0.0.1/private-sitemap.xml" not in fetched


def test_check_discovery_feed_reachability_fallback_ssrf_and_cap(monkeypatch):
    from app.config import Settings

    methods_seen: list[tuple[str, str]] = []

    async def fake_validate(url: str) -> None:
        if "127.0.0.1" in url:
            raise ValueError("Private, loopback, or reserved network addresses are not allowed")

    monkeypatch.setattr(auditor, "validate_public_url", fake_validate)

    html = """
    <html>
      <head>
        <link rel="alternate" type="application/rss+xml" title="OK" href="/feed-ok.xml" />
        <link rel="alternate" type="application/atom+xml" title="Fallback405" href="/feed-405.xml" />
        <link rel="alternate" type="application/feed+json" title="Broken" href="/feed-404.json" />
        <link rel="alternate" type="application/rss+xml" title="SSRFRedirect" href="/feed-redirect.xml" />
        <link rel="alternate" type="application/rss+xml" title="Uncapped" href="/feed-extra.xml" />
      </head>
      <body></body>
    </html>
    """

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        methods_seen.append((request.method, url))
        if url == "https://example.com/sitemap.xml":
            return httpx.Response(
                200,
                text='<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>https://example.com/</loc></url></urlset>',
            )
        if url == "https://example.com/feed-ok.xml":
            return httpx.Response(200, headers={"Content-Type": "application/rss+xml; charset=utf-8"})
        if url == "https://example.com/feed-405.xml":
            if request.method == "HEAD":
                return httpx.Response(405)
            return httpx.Response(200, text="<feed/>", headers={"Content-Type": "application/atom+xml"})
        if url == "https://example.com/feed-404.json":
            return httpx.Response(404, text="Not Found")
        if url == "https://example.com/feed-redirect.xml":
            return httpx.Response(302, headers={"location": "http://127.0.0.1/secret.xml"})
        return httpx.Response(200, text="<rss/>")

    async def _run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            return await check_discovery(
                client,
                "https://example.com/",
                "https://example.com/",
                html,
                [],
                config=Settings(max_feeds_to_check=4),
            )

    report = asyncio.run(_run())
    assert len(report.feeds) == 5
    by_title = {feed.title: feed for feed in report.feeds}

    assert by_title["OK"].reachable is True
    assert by_title["OK"].status_code == 200
    assert by_title["OK"].content_type == "application/rss+xml"
    assert by_title["OK"].error is None

    assert by_title["Fallback405"].reachable is True
    assert by_title["Fallback405"].status_code == 200
    assert by_title["Fallback405"].content_type == "application/atom+xml"
    assert ("HEAD", "https://example.com/feed-405.xml") in methods_seen
    assert ("GET", "https://example.com/feed-405.xml") in methods_seen

    assert by_title["Broken"].reachable is False
    assert by_title["Broken"].status_code == 404
    assert by_title["Broken"].error == "HTTP 404"

    assert by_title["SSRFRedirect"].reachable is False
    assert "Private, loopback" in (by_title["SSRFRedirect"].error or "")
    assert all("127.0.0.1" not in u for _, u in methods_seen)

    assert by_title["Uncapped"].reachable is None
    assert all("feed-extra.xml" not in u for _, u in methods_seen)

    assert report.reachable_feed_count == 2
    assert any("feed-404.json" in issue for issue in report.issues)
    assert any("feed-redirect.xml" in issue for issue in report.issues)


def test_extruct_microdata_itemref_and_nested_itemscope_normalization():
    html = """
    <html lang="en">
      <head>
        <title>Enterprise Microdata Itemref Guide</title>
        <link rel="canonical" href="https://example.com/itemref-guide" />
      </head>
      <body>
        <article itemscope itemtype="https://schema.org/Article" itemref="shared-meta shared-publisher" itemid="https://example.com/itemref-guide#article">
          <h1 itemprop="headline">Enterprise Microdata Itemref Guide</h1>
        </article>
        <div id="shared-meta">
          <div itemprop="author" itemscope itemtype="https://schema.org/Person">
            <span itemprop="name">Grace Hopper</span>
            <a itemprop="url" href="https://example.com/authors/grace">Author Page</a>
          </div>
          <time itemprop="datePublished" datetime="2025-07-04">July 4, 2025</time>
        </div>
        <div id="shared-publisher" itemprop="publisher" itemscope itemtype="https://schema.org/Organization">
          <span itemprop="name">Enterprise Docs</span>
          <link itemprop="url" href="https://example.com/" />
        </div>
      </body>
    </html>
    """
    schema, provenance = auditor._analyze_page_metadata(
        html,
        base_url="https://example.com/itemref-guide",
    )
    assert schema.passed is True
    assert "microdata" in schema.detected_formats
    assert schema.key_entities["Article"] is True
    assert schema.key_entities["Person"] is True
    assert schema.key_entities["Organization"] is True

    checks = {check.entity_type: check for check in schema.entity_checks}
    assert checks["Article"].source_format == "microdata"
    assert checks["Article"].is_primary is True
    assert checks["Article"].complete is True
    assert checks["Article"].missing_properties == []
    assert checks["Article"].entity_id == "https://example.com/itemref-guide#article"
    assert checks["Person"].is_primary is False
    assert checks["Organization"].is_primary is False

    assert provenance.passed is True
    assert provenance.authors == ["Grace Hopper"]
    assert provenance.grounded_authors == ["Grace Hopper"]
    assert provenance.publishers == ["Enterprise Docs"]
    assert provenance.published_date == "2025-07-04"
    assert "https://example.com/itemref-guide#article" in provenance.entity_ids


def test_extruct_rdfa_curie_prefix_and_vocab_normalization():
    html = """
    <html lang="en" prefix="sc: https://schema.org/">
      <head>
        <title>RDFa CURIE Prefix Architecture</title>
        <link rel="canonical" href="https://example.com/rdfa-curie" />
      </head>
      <body>
        <article typeof="sc:TechArticle" resource="https://example.com/rdfa-curie#article">
          <h1 property="sc:headline">RDFa CURIE Prefix Architecture</h1>
          <div property="sc:author" typeof="sc:Person">
            <span property="sc:name">Barbara Liskov</span>
            <a property="sc:url" href="https://example.com/authors/barbara">Profile</a>
          </div>
          <meta property="sc:datePublished" content="2025-08-12" />
        </article>
      </body>
    </html>
    """
    schema, provenance = auditor._analyze_page_metadata(
        html,
        base_url="https://example.com/rdfa-curie",
    )
    assert schema.passed is True
    assert "rdfa" in schema.detected_formats
    assert schema.key_entities["TechArticle"] is True
    assert schema.key_entities["Person"] is True

    checks = {check.entity_type: check for check in schema.entity_checks}
    assert checks["TechArticle"].source_format == "rdfa"
    assert checks["TechArticle"].is_primary is True
    assert checks["TechArticle"].complete is True
    assert checks["TechArticle"].entity_id == "https://example.com/rdfa-curie#article"
    assert checks["Person"].is_primary is False
    assert checks["Person"].entity_id is None

    assert provenance.passed is True
    assert provenance.authors == ["Barbara Liskov"]
    assert provenance.grounded_authors == ["Barbara Liskov"]
    assert provenance.published_date == "2025-08-12"
    assert "https://example.com/rdfa-curie#article" in provenance.entity_ids
    assert all(not eid.startswith("_:") for eid in provenance.entity_ids)


def test_unified_validator_prevents_primary_entity_masking_and_flags_dangling_ids():
    html = """
    <html lang="en">
      <head>
        <script type="application/ld+json">
        {
          "@context": "https://schema.org",
          "@graph": [
            {
              "@type": "Article",
              "@id": "https://example.com/post#article",
              "headline": "Graph Validation Post",
              "author": {"@id": "https://example.com/#nonexistent-author"},
              "datePublished": "2025-09-01",
              "publisher": {"@id": "https://example.com/#org"}
            },
            {
              "@type": "Organization",
              "@id": "https://example.com/#org",
              "name": "Example Org",
              "url": "https://example.com/"
            }
          ]
        }
        </script>
      </head>
    </html>
    """
    report = extract_schema(html, base_url="https://example.com/post")
    assert report.passed is False
    checks = {check.entity_type: check for check in report.entity_checks}
    assert checks["Article"].is_primary is True
    assert checks["Article"].complete is False
    assert checks["Article"].missing_properties == ["author"]
    assert checks["Organization"].is_primary is False
    assert checks["Organization"].complete is True
    assert any("https://example.com/#nonexistent-author" in issue for issue in report.issues)


def test_extruct_multiformat_opengraph_dublincore_twitter_citation_coverage():
    html = """
    <html lang="en">
      <head>
        <title>Unified Metadata Study</title>
        <link rel="canonical" href="https://journal.example/study" />
        <meta property="og:title" content="Unified Metadata Study" />
        <meta property="og:url" content="https://journal.example/study" />
        <meta property="og:site_name" content="Open Knowledge Press" />
        <meta property="article:author" content="Dr. Elena Rostova" />
        <meta name="twitter:card" content="summary_large_image" />
        <meta name="twitter:title" content="Unified Metadata Study" />
        <meta name="twitter:creator" content="@erostova" />
        <meta name="DC.creator" content="Dr. Marcus Vance" />
        <meta name="DC.publisher" content="Dublin Core Press" />
        <meta name="dcterms.issued" content="2025-05-10" />
        <meta name="dcterms.modified" content="2025-05-18" />
        <meta name="citation_title" content="Unified Metadata Study" />
        <meta name="citation_author" content="Dr. Elena Rostova" />
        <meta name="citation_doi" content="10.1234/ums.2025.01" />
      </head>
      <body><p>Scholarly paper body.</p></body>
    </html>
    """
    schema, provenance = auditor._analyze_page_metadata(
        html,
        base_url="https://journal.example/study",
    )
    assert "opengraph" in schema.detected_formats
    assert "twitter-cards" in schema.detected_formats
    assert "dublincore" in schema.detected_formats
    assert "citation" in schema.detected_formats

    assert schema.opengraph["og:title"] == "Unified Metadata Study"
    assert schema.twitter_cards["twitter:card"] == "summary_large_image"
    assert schema.dublin_core["dc.creator"] == ["Dr. Marcus Vance"]
    assert schema.dublin_core["dc.publisher"] == ["Dublin Core Press"]
    assert schema.scholarly_citation["citation_doi"] == ["10.1234/ums.2025.01"]

    assert provenance.passed is True
    assert "Dr. Elena Rostova" in provenance.authors
    assert "Dr. Marcus Vance" in provenance.authors
    assert "Dublin Core Press" in provenance.publishers
    assert "Open Knowledge Press" in provenance.publishers
    assert provenance.published_date == "2025-05-10"
    assert provenance.modified_date == "2025-05-18"


def test_extruct_per_syntax_error_isolation_and_no_external_http_requests(monkeypatch):
    import urllib.request
    import extruct
    import requests

    real_extract = extruct.extract

    def flaky_extract(html, *args, syntaxes=None, **kwargs):
        if syntaxes and ("rdfa" in syntaxes or "microdata" in syntaxes):
            raise RuntimeError("Simulated malformed RDFa/Microdata crash")
        return real_extract(html, *args, syntaxes=syntaxes, **kwargs)

    monkeypatch.setattr(extruct, "extract", flaky_extract)

    html = """
    <html lang="en">
      <head>
        <title>Isolated Syntax Test</title>
        <link rel="canonical" href="https://example.com/isolated" />
        <meta property="og:title" content="Isolated Syntax Test" />
        <script type="application/ld+json">
        {
          "@context": "https://schema.org",
          "@type": "Article",
          "headline": "Isolated Syntax Test",
          "author": {"@type": "Person", "name": "Ada Lovelace"},
          "datePublished": "2025-06-01"
        }
        </script>
      </head>
      <body vocab="https://schema.org/">
        <div typeof="Article"><span property="headline">Broken RDFa</span></div>
      </body>
    </html>
    """
    schema, provenance = auditor._analyze_page_metadata(
        html,
        base_url="https://example.com/isolated",
    )
    assert schema.passed is True
    assert "json-ld" in schema.detected_formats
    assert "opengraph" in schema.detected_formats
    assert provenance.passed is True
    assert provenance.authors == ["Ada Lovelace"]

    # Restore real extruct and verify zero external HTTP calls during RDFa extraction
    monkeypatch.setattr(extruct, "extract", real_extract)

    def fail_network(*args, **kwargs):
        raise AssertionError("External HTTP request attempted during metadata extraction")

    monkeypatch.setattr(urllib.request, "urlopen", fail_network)
    monkeypatch.setattr(requests.sessions.Session, "request", fail_network)

    rdfa_html = """
    <html lang="en" prefix="sc: https://schema.org/">
      <body vocab="https://schema.org/">
        <article typeof="sc:Article">
          <h1 property="sc:headline">Offline RDFa Extraction</h1>
          <span property="sc:author" typeof="sc:Person"><span property="sc:name">Ada</span></span>
          <meta property="sc:datePublished" content="2025-06-01" />
        </article>
      </body>
    </html>
    """
    offline_schema = extract_schema(rdfa_html, base_url="https://example.com/offline")
    assert offline_schema.passed is True
    assert "rdfa" in offline_schema.detected_formats


def test_check_llms_file_validates_url_syntax_relative_paths_and_descriptions(monkeypatch):
    async def allow_all(url: str) -> None:
        return None

    monkeypatch.setattr(auditor, "validate_public_url", allow_all)
    probed_urls: list[str] = []

    body = (
        "# Example Docs\n\n"
        "> Summary of documentation.\n\n"
        "## Guides\n\n"
        "- [Relative Root](/docs/start): Quickstart guide for new users\n"
        "- [Relative Local](guides/api.md) - REST endpoints for `v2`\n"
        "- [Undescribed](https://example.com/plain)\n"
        "- [JS Scheme](javascript:alert(1)): Should be flagged\n"
        "- [Mailto](mailto:help@example.com)\n"
        "- [No Host](https:///missing-host)\n"
        "- [Bad Port](http://example.com:99999/bad)\n"
        "- [Bad Prefix](://broken)\n\n"
        "See [Inline Paragraph Link](https://example.com/inline) for details.\n"
    )

    def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url) == "https://example.com/sub/llms.txt":
            return httpx.Response(200, text=body, headers={"Content-Type": "text/markdown"})
        probed_urls.append(str(request.url))
        return httpx.Response(200)

    report = _run_llms_check("https://example.com/sub/llms.txt", handler)

    assert report.found is True
    assert report.valid_markdown is True
    assert report.link_count == 9
    assert report.invalid_link_count == 5
    assert report.checked_link_count == 4
    assert report.broken_link_count == 0
    assert report.described_link_count == 3
    assert set(probed_urls) == {
        "https://example.com/docs/start",
        "https://example.com/sub/guides/api.md",
        "https://example.com/plain",
        "https://example.com/inline",
    }
    assert any("invalid Markdown link" in issue for issue in report.issues)


def test_check_llms_file_probes_broken_links_head_to_get_fallback_and_probe_cap(monkeypatch):
    async def allow_all(url: str) -> None:
        return None

    monkeypatch.setattr(auditor, "validate_public_url", allow_all)
    monkeypatch.setattr(auditor.settings, "llms_max_links_to_check", 5)

    methods_by_url: dict[str, list[str]] = {}
    body = (
        "# Example Docs\n\n"
        "## Links\n\n"
        "- [OK](https://example.com/ok): Healthy page\n"
        "- [OK Fragment Dup](https://example.com/ok#section): Deduplicated\n"
        "- [Head 405](https://example.com/head-405): Falls back to GET\n"
        "- [Head 501](https://example.com/head-501): Falls back to GET\n"
        "- [Missing](https://example.com/missing): Returns 404\n"
        "- [Server Error](https://example.com/error): Returns 500\n"
        "- [Over Cap](https://example.com/over-cap): Should not be probed\n"
    )

    def handler(request: httpx.Request) -> httpx.Response:
        url_str = str(request.url)
        if url_str == "https://example.com/llms.txt":
            return httpx.Response(200, text=body, headers={"Content-Type": "text/markdown"})
        methods_by_url.setdefault(url_str, []).append(request.method)
        if url_str == "https://example.com/ok":
            return httpx.Response(200)
        if url_str == "https://example.com/head-405":
            return httpx.Response(405) if request.method == "HEAD" else httpx.Response(200, text="ok")
        if url_str == "https://example.com/head-501":
            return httpx.Response(501) if request.method == "HEAD" else httpx.Response(200, text="ok")
        if url_str == "https://example.com/missing":
            return httpx.Response(404)
        if url_str == "https://example.com/error":
            return httpx.Response(500)
        return httpx.Response(200)

    report = _run_llms_check("https://example.com/llms.txt", handler)

    assert report.link_count == 7
    assert report.invalid_link_count == 0
    assert report.checked_link_count == 5
    assert report.broken_link_count == 2
    assert report.described_link_count == 7
    assert methods_by_url["https://example.com/ok"] == ["HEAD"]
    assert methods_by_url["https://example.com/head-405"] == ["HEAD", "GET"]
    assert methods_by_url["https://example.com/head-501"] == ["HEAD", "GET"]
    assert "https://example.com/over-cap" not in methods_by_url
    assert any("2 broken or unreachable link(s) out of 5 checked" in issue for issue in report.issues)


def test_check_llms_file_blocks_ssrf_targets_and_private_redirects(monkeypatch):
    fetched_urls: list[str] = []

    async def fake_validate(url: str) -> None:
        if "127.0.0.1" in url or "169.254.169.254" in url or "localhost" in url:
            raise ValueError("Private, loopback, or reserved network addresses are not allowed")

    monkeypatch.setattr(auditor, "validate_public_url", fake_validate)
    monkeypatch.setattr(auditor.settings, "llms_link_max_redirect_hops", 3)

    body = (
        "# Example Docs\n\n"
        "## Targets\n\n"
        "- [Direct Private](http://127.0.0.1/admin)\n"
        "- [Private Redirect](https://example.com/redir-private)\n"
        "- [Too Many Hops](https://example.com/hop-0)\n"
        "- [Valid Redirect](https://example.com/good-redir)\n"
    )

    def handler(request: httpx.Request) -> httpx.Response:
        url_str = str(request.url)
        fetched_urls.append(url_str)
        if url_str == "https://example.com/llms.txt":
            return httpx.Response(200, text=body, headers={"Content-Type": "text/markdown"})
        if url_str == "https://example.com/redir-private":
            return httpx.Response(302, headers={"location": "http://169.254.169.254/latest/meta-data/"})
        if url_str.startswith("https://example.com/hop-"):
            hop = int(url_str.rsplit("-", 1)[-1])
            return httpx.Response(302, headers={"location": f"https://example.com/hop-{hop + 1}"})
        if url_str == "https://example.com/good-redir":
            return httpx.Response(301, headers={"location": "https://example.com/final-ok"})
        if url_str == "https://example.com/final-ok":
            return httpx.Response(200)
        return httpx.Response(404)

    report = _run_llms_check("https://example.com/llms.txt", handler)

    assert report.checked_link_count == 4
    assert report.broken_link_count == 3
    assert "http://127.0.0.1/admin" not in fetched_urls
    assert "http://169.254.169.254/latest/meta-data/" not in fetched_urls
    assert "https://example.com/hop-4" not in fetched_urls
    assert any("SSRF protection" in issue for issue in report.issues)


def test_check_llms_full_txt_rejects_stub_and_accepts_substantive_content():
    stub_report = _run_llms_check(
        "https://example.com/llms-full.txt",
        lambda request: httpx.Response(200, text="# Title\n", headers={"Content-Type": "text/markdown"}),
    )
    assert stub_report.found is True
    assert stub_report.has_h1 is True
    assert stub_report.valid_markdown is False
    assert any("stub" in issue.lower() for issue in stub_report.issues)
    assert auditor._evaluate_llms_report_passed([stub_report]) is False

    h2_body = (
        "# Platform Docs\n\n"
        "## Authentication\n\n"
        "All API requests must include a bearer token issued by the identity service "
        "and rotated every ninety days to maintain compliance across environments.\n"
    )
    h2_report = _run_llms_check(
        "https://example.com/llms-full.txt",
        lambda request: httpx.Response(200, text=h2_body, headers={"Content-Type": "text/markdown"}),
    )
    assert h2_report.found is True
    assert h2_report.has_h1 is True
    assert h2_report.section_count == 1
    assert h2_report.valid_markdown is True
    assert h2_report.issues == []
    assert auditor._evaluate_llms_report_passed([h2_report]) is True


def test_check_llms_file_estimates_tokens_deterministically_and_flags_budget(monkeypatch):
    async def allow_all(url: str) -> None:
        return None

    monkeypatch.setattr(auditor, "validate_public_url", allow_all)
    monkeypatch.setattr(auditor.settings, "llms_txt_token_budget", 25)
    monkeypatch.setattr(auditor.settings, "llms_full_txt_token_budget", 40)

    llms_body = (
        "# Example Docs\n\n"
        "> Detailed summary covering installation, configuration, authentication, and deployment workflows.\n\n"
        "## Guides\n\n"
        "- [Getting Started](https://example.com/start): Step by step onboarding instructions for developers.\n"
    )
    report_a = _run_llms_check(
        "https://example.com/llms.txt",
        lambda request: httpx.Response(200, text=llms_body, headers={"Content-Type": "text/markdown"}),
    )
    report_b = _run_llms_check(
        "https://example.com/llms.txt",
        lambda request: httpx.Response(200, text=llms_body, headers={"Content-Type": "text/markdown"}),
    )
    assert report_a.estimated_tokens == report_b.estimated_tokens
    assert report_a.estimated_tokens > 25
    assert report_a.exceeds_token_budget is True
    assert report_a.valid_markdown is True
    assert any("token" in issue.lower() and "budget" in issue.lower() for issue in report_a.issues)

    full_body = (
        "# Complete Platform Reference\n\n"
        "## Overview\n\n"
        + ("This section explains core API endpoints, authentication tokens, and pagination rules. " * 4)
    )
    full_report = _run_llms_check(
        "https://example.com/llms-full.txt",
        lambda request: httpx.Response(200, text=full_body, headers={"Content-Type": "text/markdown"}),
    )
    assert full_report.estimated_tokens > 40
    assert full_report.exceeds_token_budget is True
    assert full_report.valid_markdown is True
    assert any("budget" in issue.lower() for issue in full_report.issues)


def test_run_audit_llms_pass_rejects_bare_stub_and_broken_links(monkeypatch):
    async def allow_all(url: str) -> None:
        return None

    async def fake_render_html(url: str) -> str:
        return "<body>hello world</body>"

    monkeypatch.setattr(auditor, "validate_public_url", allow_all)
    monkeypatch.setattr(auditor, "render_html", fake_render_html)
    original_async_client = httpx.AsyncClient

    def run_scenario(responses: dict[str, tuple[int, str, str]]):
        def handler(request: httpx.Request) -> httpx.Response:
            status, body, content_type = responses.get(
                str(request.url),
                (404, "Not Found", "text/plain"),
            )
            return httpx.Response(status, text=body, headers={"Content-Type": content_type})

        def mock_async_client(*args, **kwargs):
            kwargs["transport"] = httpx.MockTransport(handler)
            return original_async_client(*args, **kwargs)

        monkeypatch.setattr(auditor.httpx, "AsyncClient", mock_async_client)
        return asyncio.run(run_audit("https://example.com/"))

    # Bare llms-full.txt stub alone must not pass LLMsReport
    stub_only = run_scenario(
        {
            "https://example.com/": (200, "<html><body><main><h1>Home</h1><p>Hello world</p></main></body></html>", "text/html"),
            "https://example.com/llms-full.txt": (200, "# Title\n", "text/markdown"),
        }
    )
    assert stub_only.llms.passed is False
    full_file = next(f for f in stub_only.llms.files if f.url.endswith("llms-full.txt"))
    assert full_file.valid_markdown is False
    assert any("stub" in issue.lower() for issue in full_file.issues)

    # Valid llms.txt with a broken 404 link must not pass LLMsReport
    broken_link = run_scenario(
        {
            "https://example.com/": (200, "<html><body><main><h1>Home</h1><p>Hello world</p></main></body></html>", "text/html"),
            "https://example.com/llms.txt": (
                200,
                "# Docs\n\n## Core\n\n- [Broken](https://example.com/missing): Dead endpoint\n",
                "text/markdown",
            ),
        }
    )
    assert broken_link.llms.passed is False
    llms_file = next(f for f in broken_link.llms.files if f.url.endswith("llms.txt"))
    assert llms_file.broken_link_count == 1
    assert any("broken" in issue.lower() for issue in llms_file.issues)


def test_run_audit_surfaces_render_parity_findings_with_single_browser_render(monkeypatch):
    raw_html = """
    <html lang="en">
      <head>
        <title>Raw Product Page</title>
        <meta name="description" content="Raw description" />
        <link rel="canonical" href="https://example.com/product" />
        <script type="application/ld+json">
          {
            "@context": "https://schema.org",
            "@type": "Article",
            "headline": "Raw Product Page"
          }
        </script>
      </head>
      <body>
        <main>
          <h1>Loading Product</h1>
          <p>Server rendered shell text with enough words to pass ratio checks easily.</p>
        </main>
      </body>
    </html>
    """
    rendered_html = """
    <html lang="de">
      <head>
        <title>Hydrated Product Page</title>
        <meta name="description" content="Hydrated description" />
        <meta name="robots" content="noindex" />
        <link rel="canonical" href="https://example.com/product-v2" />
        <meta property="og:title" content="Hydrated Product Page" />
        <script type="application/ld+json">
          {
            "@context": "https://schema.org",
            "@type": "Article",
            "headline": "Raw Product Page",
            "author": {"@type": "Person", "name": "Ada Lovelace"},
            "datePublished": "2026-03-01"
          }
        </script>
      </head>
      <body>
        <main>
          <h1>Hydrated Product Title</h1>
          <p>Server rendered shell text with enough words to pass ratio checks easily.</p>
          <table><thead><tr><th>Spec</th></tr></thead><tbody><tr><td>Fast</td></tr></tbody></table>
          <details><summary>FAQ?</summary><p>Yes.</p></details>
        </main>
      </body>
    </html>
    """

    render_calls: list[str] = []

    async def allow_all(url: str) -> None:
        return None

    async def fake_render(url: str) -> str:
        render_calls.append(url)
        return rendered_html

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url == "https://example.com/product":
            return httpx.Response(200, text=raw_html, headers={"Content-Type": "text/html"})
        if url == "https://example.com/robots.txt":
            return httpx.Response(200, text="User-agent: *\nAllow: /\n", headers={"Content-Type": "text/plain"})
        return httpx.Response(404, text="Not Found")

    original_async_client = httpx.AsyncClient

    def mock_async_client(*args, **kwargs):
        kwargs["transport"] = httpx.MockTransport(handler)
        return original_async_client(*args, **kwargs)

    monkeypatch.setattr(auditor, "validate_public_url", allow_all)
    monkeypatch.setattr(auditor, "render_html", fake_render)
    monkeypatch.setattr(auditor.httpx, "AsyncClient", mock_async_client)

    report = asyncio.run(run_audit("https://example.com/product"))

    assert render_calls == ["https://example.com/product"]
    assert report.javascript.rendering_available is True
    assert report.javascript.primary_heading_parity is True
    assert report.javascript.parity_passed is False
    assert report.javascript.js_reliant is True
    assert report.javascript.directive_parity is False
    assert report.javascript.metadata_parity is False
    assert report.javascript.schema_parity is False
    assert report.javascript.structure_parity is False

    codes = {f.code for f in report.javascript.findings}
    assert "robots_meta_directive_added" in codes
    assert "canonical_parity_mismatch" in codes
    assert "title_parity_mismatch" in codes
    assert "meta_description_parity_mismatch" in codes
    assert "html_lang_parity_mismatch" in codes
    assert "schema_properties_hydrated" in codes
    assert "opengraph_parity_mismatch" in codes
    assert "rendered_only_data_tables" in codes
    assert "rendered_only_faqs" in codes
    assert "heading_text_parity_mismatch" in codes


def test_run_audit_leaves_parity_fields_unset_when_playwright_unavailable(monkeypatch):
    raw_html = "<html><head><title>Page</title></head><body><main><h1>Page</h1><p>Hello world.</p></main></body></html>"

    async def allow_all(url: str) -> None:
        return None

    async def fail_render(url: str) -> str:
        raise PlaywrightError("Browser binary missing")

    def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url) == "https://example.com/page":
            return httpx.Response(200, text=raw_html, headers={"Content-Type": "text/html"})
        return httpx.Response(404, text="Not Found")

    original_async_client = httpx.AsyncClient

    def mock_async_client(*args, **kwargs):
        kwargs["transport"] = httpx.MockTransport(handler)
        return original_async_client(*args, **kwargs)

    monkeypatch.setattr(auditor, "validate_public_url", allow_all)
    monkeypatch.setattr(auditor, "render_html", fail_render)
    monkeypatch.setattr(auditor.httpx, "AsyncClient", mock_async_client)

    report = asyncio.run(run_audit("https://example.com/page"))

    assert report.javascript.rendering_available is False
    assert report.javascript.parity_passed is None
    assert report.javascript.directive_parity is None
    assert report.javascript.metadata_parity is None
    assert report.javascript.schema_parity is None
    assert report.javascript.structure_parity is None
    assert report.javascript.findings == []


def test_run_audit_propagates_http_link_headers_end_to_end(monkeypatch):
    raw_html = """
    <html lang="en">
      <head>
        <title>Header Driven Page</title>
        <meta property="og:url" content="https://example.com/wrong-og" />
        <meta name="author" content="Grace Hopper" />
        <meta property="article:published_time" content="2025-06-01" />
        <script type="application/ld+json">
          {
            "@context": "https://schema.org",
            "@type": "Article",
            "headline": "Header Driven Page",
            "author": {"@type": "Person", "name": "Grace Hopper"},
            "datePublished": "2025-06-01"
          }
        </script>
      </head>
      <body><main><h1>Header Driven Page</h1><p>Content served with RFC 8288 Link headers.</p></main></body>
    </html>
    """
    page_headers = httpx.Headers(
        [
            ("Content-Type", "text/html"),
            ("Link", '</guide>; rel="canonical"'),
            ("Link", '</guide.md>; rel="alternate"; type="text/markdown"; title="Markdown Guide"'),
            ("Link", '</rss.xml>; rel="alternate"; type="application/rss+xml"; title="Site RSS"'),
            ("Link", '<https://creativecommons.org/licenses/by/4.0/>; rel="license"'),
        ]
    )

    async def allow_all(url: str) -> None:
        return None

    async def fail_render(url: str) -> str:
        raise PlaywrightError("Browser binary missing")

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url == "https://example.com/guide":
            return httpx.Response(200, text=raw_html, headers=page_headers)
        if url == "https://example.com/rss.xml":
            return httpx.Response(
                200,
                text='<rss version="2.0"><channel><title>Site RSS</title><item><title>Item</title></item></channel></rss>',
                headers={"Content-Type": "application/rss+xml"},
            )
        return httpx.Response(404, text="Not Found")

    original_async_client = httpx.AsyncClient

    def mock_async_client(*args, **kwargs):
        kwargs["transport"] = httpx.MockTransport(handler)
        return original_async_client(*args, **kwargs)

    monkeypatch.setattr(auditor, "validate_public_url", allow_all)
    monkeypatch.setattr(auditor, "render_html", fail_render)
    monkeypatch.setattr(auditor.httpx, "AsyncClient", mock_async_client)

    report = asyncio.run(run_audit("https://example.com/guide"))

    assert report.provenance.canonical_url == "https://example.com/guide"
    assert report.provenance.canonical_status == "match"
    assert report.provenance.license_urls == ["https://creativecommons.org/licenses/by/4.0/"]
    assert any("og:url" in issue and "https://example.com/guide" in issue for issue in report.schema_org.issues)
    assert [f.url for f in report.discovery.feeds] == ["https://example.com/rss.xml"]
    assert [m.url for m in report.discovery.markdown_alternates] == ["https://example.com/guide.md"]
    assert [m.url for m in report.markdown_delivery.alternate_links] == ["https://example.com/guide.md"]


def test_render_html_serializes_open_shadow_dom_and_falls_back_to_content(monkeypatch):
    evaluated_scripts: list[str] = []
    serialized_dom = (
        '<!DOCTYPE html>\n<html lang="en"><body>'
        '<x-card><template shadowrootmode="open"><main><h1>Shadow Title</h1>'
        "<p>Client rendered shadow content.</p></main></template></x-card>"
        "</body></html>"
    )

    class FakePage:
        def __init__(self, eval_result):
            self._eval_result = eval_result
            self.content_called = False

        async def goto(self, url: str, **kwargs):
            return None

        async def evaluate(self, script: str):
            evaluated_scripts.append(script)
            return self._eval_result

        async def content(self) -> str:
            self.content_called = True
            return "<html><body>Fallback content</body></html>"

    class FakeBrowser:
        def __init__(self, page: FakePage):
            self._page = page

        async def new_page(self):
            return self._page

        async def close(self):
            return None

    class FakePlaywrightManager:
        def __init__(self, page: FakePage):
            self.chromium = SimpleNamespace(launch=self._launch)
            self._page = page

        async def _launch(self, headless: bool = True):
            return FakeBrowser(self._page)

        async def __aenter__(self):
            return self

        async def __aexit__(self, exc_type, exc, tb):
            return False

    page_with_shadow = FakePage(serialized_dom)
    monkeypatch.setattr(auditor, "async_playwright", lambda: FakePlaywrightManager(page_with_shadow))
    result = asyncio.run(auditor.render_html("https://example.com/wc"))
    assert result == serialized_dom
    assert page_with_shadow.content_called is False
    assert len(evaluated_scripts) == 1
    assert "getHTML" in evaluated_scripts[0]
    assert "serializableShadowRoots" in evaluated_scripts[0]

    page_empty_eval = FakePage("")
    monkeypatch.setattr(auditor, "async_playwright", lambda: FakePlaywrightManager(page_empty_eval))
    fallback = asyncio.run(auditor.render_html("https://example.com/wc"))
    assert fallback == "<html><body>Fallback content</body></html>"
    assert page_empty_eval.content_called is True


def test_check_javascript_counts_serialized_open_shadow_dom_words_and_headings(monkeypatch):
    raw_html = "<html><body><x-app></x-app></body></html>"
    rendered_html = (
        "<html><body><x-app>"
        '<template shadowrootmode="open">'
        "<main><h1>Web Component Heading</h1><p>Rendered shadow DOM words for crawlers.</p></main>"
        "</template>"
        "</x-app></body></html>"
    )

    async def fake_render(url: str) -> str:
        return rendered_html

    monkeypatch.setattr(auditor, "render_html", fake_render)
    report, returned_html = asyncio.run(check_javascript("https://example.com/wc", raw_html))

    assert returned_html == rendered_html
    assert report.raw_word_count == 0
    assert report.rendered_word_count == 9
    assert report.rendered_primary_word_count == 9
    assert report.raw_primary_heading_count == 0
    assert report.rendered_primary_heading_count == 1
    assert report.primary_heading_parity is False
    assert report.js_reliant is True


def test_check_javascript_excludes_computed_hidden_marker_in_light_and_shadow_dom(monkeypatch):
    from app.dom_snapshot import COMPUTED_HIDDEN_ATTR

    raw_html = (
        "<html><body><main><h1>Docs</h1><p>Visible raw content.</p></main></body></html>"
    )
    rendered_html = (
        "<html><body><main>"
        "<h1>Docs</h1>"
        "<p>Visible raw content.</p>"
        f'<div class="tab-inactive" {COMPUTED_HIDDEN_ATTR}="true">'
        "<h2>Hidden Tab Heading</h2><p>Stylesheet hidden tab words.</p>"
        "</div>"
        '<my-widget><template shadowrootmode="open">'
        "<p>Visible shadow words.</p>"
        f'<div class="s-hidden" {COMPUTED_HIDDEN_ATTR}="true"><p>Hidden shadow words.</p></div>'
        "</template></my-widget>"
        "</main></body></html>"
    )

    async def fake_render(url: str) -> str:
        return rendered_html

    monkeypatch.setattr(auditor, "render_html", fake_render)
    report, _ = asyncio.run(check_javascript("https://example.com/docs", raw_html))

    assert "getComputedStyle" in auditor._SERIALIZE_DOM_WITH_SHADOW_JS
    assert COMPUTED_HIDDEN_ATTR in auditor._SERIALIZE_DOM_WITH_SHADOW_JS
    # Visible rendered primary words: Docs(1) + Visible raw content(3) + Visible shadow words(3) = 7
    assert report.rendered_primary_word_count == 7
    assert report.rendered_primary_heading_count == 1
    assert report.primary_heading_parity is True


def test_playwright_serialization_marks_stylesheet_hidden_light_and_shadow_dom():
    import shutil
    from playwright.async_api import async_playwright
    from app.dom_snapshot import COMPUTED_HIDDEN_ATTR, build_dom_snapshot

    chrome_path = shutil.which("google-chrome") or shutil.which("chromium") or shutil.which("chromium-browser")
    if not chrome_path:
        pytest.skip("No local Chrome/Chromium binary available for live Playwright serialization test")

    html = """<!doctype html>
    <html>
      <head>
        <style>
          .css-none { display: none; }
          .css-vis-hidden { visibility: hidden; }
          .sr-only {
            position: absolute; width: 1px; height: 1px; padding: 0; margin: -1px;
            overflow: hidden; clip: rect(0, 0, 0, 0); white-space: nowrap; border: 0;
          }
        </style>
      </head>
      <body>
        <main>
          <h1>Rendered Page</h1>
          <p>Visible primary copy.</p>
          <span class="sr-only">Accessible helper label</span>
          <div class="css-none"><p>Hidden stylesheet tab text.</p></div>
          <div class="css-vis-hidden"><p>Visibility hidden box text.</p></div>
          <x-panel id="panel"></x-panel>
        </main>
        <script>
          const host = document.getElementById("panel");
          const shadow = host.attachShadow({ mode: "open" });
          shadow.innerHTML = `
            <style>.sh-none { display: none; } .sh-vis { visibility: hidden; }</style>
            <p>Visible shadow copy.</p>
            <div class="sh-none"><p>Hidden shadow display none.</p></div>
            <div class="sh-vis"><p>Hidden shadow visibility hidden.</p></div>
          `;
        </script>
      </body>
    </html>
    """

    async def _run() -> tuple[str, int, int, str]:
        async with async_playwright() as p:
            browser = await p.chromium.launch(
                executable_path=chrome_path,
                headless=True,
                args=["--no-sandbox"],
            )
            try:
                page = await browser.new_page()
                await page.set_content(html, wait_until="load")
                serialized = await page.evaluate(auditor._SERIALIZE_DOM_WITH_SHADOW_JS)
                leftover_light = await page.evaluate(
                    f'document.querySelectorAll("[{COMPUTED_HIDDEN_ATTR}]").length'
                )
                leftover_shadow = await page.evaluate(
                    f'document.getElementById("panel").shadowRoot.querySelectorAll("[{COMPUTED_HIDDEN_ATTR}]").length'
                )
                # Also exercise fallback serializeNode path when getHTML is absent
                fallback_script = (
                    "() => { const orig = Element.prototype.getHTML; "
                    "try { delete Element.prototype.getHTML; return ("
                    + auditor._SERIALIZE_DOM_WITH_SHADOW_JS
                    + ")(); } finally { Element.prototype.getHTML = orig; } }"
                )
                fallback_serialized = await page.evaluate(fallback_script)
                return serialized, leftover_light, leftover_shadow, fallback_serialized
            finally:
                await browser.close()

    serialized, leftover_light, leftover_shadow, fallback_serialized = asyncio.run(_run())

    assert leftover_light == 0
    assert leftover_shadow == 0
    for output in (serialized, fallback_serialized):
        assert COMPUTED_HIDDEN_ATTR in output
        snap = build_dom_snapshot(output)
        # Rendered Page(2) + Visible primary copy(3) + Accessible helper label(3) + Visible shadow copy(3) = 11
        assert snap.primary_word_count == 11
        assert snap.hidden_primary_element_count == 4
        assert snap.hidden_primary_word_count == 16
        assert "Accessible helper label" in snap.primary_text
        assert "Visible shadow copy." in snap.primary_text
        assert "Hidden stylesheet tab text" not in snap.primary_text
        assert "Visibility hidden box text" not in snap.primary_text
        assert "Hidden shadow display none" not in snap.primary_text
        assert "Hidden shadow visibility hidden" not in snap.primary_text


def test_decode_response_text_skips_lossy_decoding_for_binary_media_types():
    pdf_bytes = b"%PDF-1.7\n\xff\xfe\xfd\x00binary payload"
    pdf_response = httpx.Response(
        200,
        content=pdf_bytes,
        headers={"Content-Type": "application/pdf"},
    )
    text, byte_length, truncated = auditor._decode_response_text(pdf_response)
    assert text == ""
    assert byte_length == len(pdf_bytes)
    assert truncated is False

    png_bytes = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\xff\xfe"
    png_response = httpx.Response(
        200,
        content=png_bytes,
        headers={"Content-Type": "image/png"},
    )
    png_text, png_len, png_truncated = auditor._decode_response_text(png_response)
    assert png_text == ""
    assert png_len == len(png_bytes)
    assert png_truncated is False

    json_response = httpx.Response(
        200,
        content=b'{"status": "ok"}',
        headers={"Content-Type": "application/json; charset=utf-8"},
    )
    json_text, json_len, json_truncated = auditor._decode_response_text(json_response)
    assert json_text == '{"status": "ok"}'
    assert json_len == 16
    assert json_truncated is False


def test_run_audit_skips_html_and_browser_checks_for_pdf_and_json_targets(monkeypatch):
    async def allow_all(url: str) -> None:
        return None

    render_called = False

    async def fail_if_render_called(url: str) -> str:
        nonlocal render_called
        render_called = True
        raise AssertionError("render_html must not be called for non-HTML responses")

    def fail_if_snapshot_called(*args, **kwargs):
        raise AssertionError("build_dom_snapshot must not be called for non-HTML responses")

    def fail_if_metadata_called(*args, **kwargs):
        raise AssertionError("_analyze_page_metadata_with_profiles must not be called for non-HTML responses")

    pdf_bytes = b"%PDF-1.7\n\xff\xfe\xfd\x00" + b"0" * 64
    json_bytes = b'{"title": "API Response", "items": [1, 2, 3]}'

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url == "https://example.com/report.pdf":
            return httpx.Response(200, content=pdf_bytes, headers={"Content-Type": "application/pdf"})
        if url == "https://example.com/api/data.json":
            return httpx.Response(
                200,
                content=json_bytes,
                headers={"Content-Type": "application/json; charset=utf-8"},
            )
        if url == "https://example.com/robots.txt":
            return httpx.Response(200, text="User-agent: *\nAllow: /\n")
        return httpx.Response(404, text="Not Found")

    original_async_client = httpx.AsyncClient

    def mock_async_client(*args, **kwargs):
        kwargs["transport"] = httpx.MockTransport(handler)
        return original_async_client(*args, **kwargs)

    monkeypatch.setattr(auditor, "validate_public_url", allow_all)
    monkeypatch.setattr(auditor, "render_html", fail_if_render_called)
    monkeypatch.setattr(auditor, "build_dom_snapshot", fail_if_snapshot_called)
    monkeypatch.setattr(auditor, "_analyze_page_metadata_with_profiles", fail_if_metadata_called)
    monkeypatch.setattr(auditor.httpx, "AsyncClient", mock_async_client)

    pdf_report = asyncio.run(run_audit("https://example.com/report.pdf"))
    assert render_called is False
    assert pdf_report.crawl_access.content_type == "application/pdf"
    assert pdf_report.crawl_access.is_html is False
    assert pdf_report.crawl_access.passed is True
    assert pdf_report.javascript.rendering_available is False
    assert "application/pdf" in (pdf_report.javascript.error or "")
    assert pdf_report.content_structure.passed is False
    assert [f.code for f in pdf_report.content_structure.findings] == ["non_html_content_type"]
    assert "application/pdf" in pdf_report.content_structure.issues[0]
    assert pdf_report.schema_org.passed is False
    assert "application/pdf" in pdf_report.schema_org.issues[0]
    assert pdf_report.provenance.passed is False

    json_report = asyncio.run(run_audit("https://example.com/api/data.json"))
    assert render_called is False
    assert json_report.crawl_access.content_type == "application/json"
    assert json_report.crawl_access.is_html is False
    assert json_report.crawl_access.passed is True
    assert json_report.javascript.rendering_available is False
    assert "application/json" in (json_report.javascript.error or "")
    assert [f.code for f in json_report.content_structure.findings] == ["non_html_content_type"]
    assert "application/json" in json_report.content_structure.issues[0]
    assert json_report.schema_org.passed is False
    assert "application/json" in json_report.schema_org.issues[0]


def test_run_audit_falls_back_to_html_when_content_type_is_missing(monkeypatch):
    raw_html = (
        "<!doctype html><html><head><title>No Header HTML</title>"
        '<meta name="description" content="Fallback HTML parsing test."></head>'
        "<body><main><h1>Fallback Heading</h1><p>"
        + " ".join(f"fallback{i}" for i in range(55))
        + "</p></main></body></html>"
    )

    async def allow_all(url: str) -> None:
        return None

    async def fake_render(url: str) -> str:
        return raw_html

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url == "https://example.com/no-ct":
            return httpx.Response(200, content=raw_html.encode("utf-8"))
        if url == "https://example.com/robots.txt":
            return httpx.Response(200, text="User-agent: *\nAllow: /\n")
        return httpx.Response(404, text="Not Found")

    original_async_client = httpx.AsyncClient

    def mock_async_client(*args, **kwargs):
        kwargs["transport"] = httpx.MockTransport(handler)
        return original_async_client(*args, **kwargs)

    monkeypatch.setattr(auditor, "validate_public_url", allow_all)
    monkeypatch.setattr(auditor, "render_html", fake_render)
    monkeypatch.setattr(auditor.httpx, "AsyncClient", mock_async_client)

    report = asyncio.run(run_audit("https://example.com/no-ct"))
    assert report.crawl_access.content_type is None
    assert report.crawl_access.is_html is True
    assert report.content_structure.passed is True
    assert report.content_structure.h1_count == 1
    assert report.javascript.rendering_available is True
    assert report.javascript.rendered_primary_heading_count == 1


def test_run_audit_standard_mode_zero_same_as_requests_and_deep_mode_probes_same_as(monkeypatch):
    raw_html = """
    <html lang="en">
      <head>
        <title>Unified Entity Graph</title>
        <meta name="description" content="Entity grounding audit test." />
        <link rel="canonical" href="https://example.com/article" />
        <script type="application/ld+json">
        {
          "@context": "https://schema.org",
          "@type": "Article",
          "headline": "Unified Entity Graph",
          "author": {"@id": "https://example.com/#ada"},
          "datePublished": "2025-05-01",
          "about": {
            "@type": "Thing",
            "name": "Knowledge Graph",
            "sameAs": "https://www.wikidata.org/wiki/Q33002955"
          }
        }
        </script>
        <script type="application/ld+json">
        {
          "@context": "https://schema.org",
          "@type": "Person",
          "@id": "https://example.com/#ada",
          "name": "Ada Lovelace",
          "url": "https://example.com/authors/ada",
          "sameAs": "https://en.wikipedia.org/wiki/Broken_Ada"
        }
        </script>
      </head>
      <body>
        <main>
          <h1>Unified Entity Graph</h1>
          <p>Deterministic entity disambiguation and knowledge-graph grounding verification.</p>
        </main>
      </body>
    </html>
    """
    requested_urls: list[str] = []

    async def allow_all(url: str) -> None:
        return None

    async def fake_render(url: str) -> str:
        return raw_html

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        requested_urls.append(url)
        if url == "https://example.com/article":
            return httpx.Response(200, headers={"content-type": "text/html"}, text=raw_html)
        if url == "https://example.com/robots.txt":
            return httpx.Response(200, text="User-agent: *\nAllow: /\n")
        if url == "https://example.com/authors/ada":
            return httpx.Response(200)
        if url == "https://www.wikidata.org/wiki/Q33002955":
            return httpx.Response(200)
        if url == "https://en.wikipedia.org/wiki/Broken_Ada":
            return httpx.Response(404)
        return httpx.Response(404, text="Not Found")

    original_async_client = httpx.AsyncClient

    def mock_async_client(*args, **kwargs):
        kwargs["transport"] = httpx.MockTransport(handler)
        return original_async_client(*args, **kwargs)

    monkeypatch.setattr(auditor, "validate_public_url", allow_all)
    monkeypatch.setattr(auditor, "render_html", fake_render)
    monkeypatch.setattr(auditor.httpx, "AsyncClient", mock_async_client)

    standard_report = asyncio.run(run_audit("https://example.com/article", depth="standard"))
    assert standard_report.schema_org.passed is True
    assert standard_report.provenance.authors == ["Ada Lovelace"]
    assert standard_report.provenance.grounded_authors == ["Ada Lovelace"]
    assert "wikidata" in standard_report.provenance.same_as_authorities
    assert "wikipedia" in standard_report.provenance.same_as_authorities
    assert len(standard_report.provenance.topic_entities) == 1
    assert standard_report.provenance.topic_entities[0].name == "Knowledge Graph"
    # Standard mode makes zero outbound requests to sameAs domains
    assert not any("wikidata.org" in u or "wikipedia.org" in u for u in requested_urls)

    requested_urls.clear()
    deep_report = asyncio.run(run_audit("https://example.com/article", depth="deep"))
    assert any("wikidata.org" in u for u in requested_urls)
    assert any("wikipedia.org" in u for u in requested_urls)
    assert any(
        f.code == "same_as_unreachable" and f.target == "https://en.wikipedia.org/wiki/Broken_Ada"
        for f in deep_report.provenance.findings
    )


def test_check_javascript_with_snapshot_reports_static_spa_and_hydration_on_playwright_error(monkeypatch):
    raw_html = """
    <html>
      <head><title>Next App</title></head>
      <body>
        <div id="__next"></div>
        <script id="__NEXT_DATA__" type="application/json">{"props":{"pageProps":{}}}</script>
        <script>self.__next_f.push([1,"chunk"])</script>
      </body>
    </html>
    """

    async def fail_playwright(url: str) -> str:
        raise PlaywrightError("Browser executable missing")

    monkeypatch.setattr(auditor, "render_html", fail_playwright)

    report, rendered_html, rendered_snapshot = asyncio.run(
        auditor._check_javascript_with_snapshot("https://example.com/app", raw_html)
    )

    assert rendered_html is None
    assert rendered_snapshot is None
    assert report.rendering_available is False
    assert report.js_reliant is None
    assert report.hydration_detected is True
    assert report.hydration_frameworks == ["nextjs"]
    assert report.hydration_markers == ["__NEXT_DATA__", "self.__next_f"]
    assert report.empty_spa_shell_detected is True
    assert report.spa_shell_ids == ["__next"]
    finding_map = {f.code: f for f in report.findings}
    assert "static_empty_spa_shell" in finding_map
    assert finding_map["static_empty_spa_shell"].severity == "warning"
    assert "static_hydration_payload_detected" in finding_map
    assert finding_map["static_hydration_payload_detected"].severity == "warning"


def test_check_javascript_with_snapshot_treats_hydrated_ssr_as_info_on_runtime_error(monkeypatch):
    ssr_words = " ".join(f"word{i}" for i in range(40))
    raw_html = f"""
    <html>
      <head><title>Nuxt SSR Page</title></head>
      <body>
        <div id="__nuxt">
          <main><h1>Server Rendered Docs</h1><p>{ssr_words}</p></main>
        </div>
        <script>window.__NUXT__ = {{ serverRendered: true }};</script>
      </body>
    </html>
    """

    async def fail_runtime(url: str) -> str:
        raise RuntimeError("The browser timed out while rendering the page")

    monkeypatch.setattr(auditor, "render_html", fail_runtime)

    report, rendered_html, rendered_snapshot = asyncio.run(
        auditor._check_javascript_with_snapshot("https://example.com/ssr", raw_html)
    )

    assert rendered_html is None
    assert rendered_snapshot is None
    assert report.rendering_available is False
    assert report.js_reliant is None
    assert report.hydration_detected is True
    assert report.hydration_frameworks == ["nuxt"]
    assert report.hydration_markers == ["__NUXT__"]
    assert report.empty_spa_shell_detected is False
    assert report.spa_shell_ids == []
    assert len(report.findings) == 1
    assert report.findings[0].code == "static_hydration_payload_detected"
    assert report.findings[0].severity == "info"


def test_run_audit_surfaces_static_hydration_and_spa_shell_in_serverless_fallback(monkeypatch):
    raw_html = """
    <html>
      <head><title>SPA Shell</title></head>
      <body>
        <div id="root"></div>
        <script>window.__remixContext = {"state":{}};</script>
      </body>
    </html>
    """

    async def allow_all(url: str) -> None:
        return None

    async def fail_render(url: str) -> str:
        raise PlaywrightError("Browser binary missing")

    def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url) == "https://example.com/spa":
            return httpx.Response(200, text=raw_html, headers={"Content-Type": "text/html"})
        return httpx.Response(404, text="Not Found")

    original_async_client = httpx.AsyncClient

    def mock_async_client(*args, **kwargs):
        kwargs["transport"] = httpx.MockTransport(handler)
        return original_async_client(*args, **kwargs)

    monkeypatch.setattr(auditor, "validate_public_url", allow_all)
    monkeypatch.setattr(auditor, "render_html", fail_render)
    monkeypatch.setattr(auditor.httpx, "AsyncClient", mock_async_client)

    report = asyncio.run(run_audit("https://example.com/spa"))

    assert report.javascript.rendering_available is False
    assert report.javascript.js_reliant is None
    assert report.javascript.hydration_detected is True
    assert report.javascript.hydration_frameworks == ["remix"]
    assert report.javascript.hydration_markers == ["__remixContext"]
    assert report.javascript.empty_spa_shell_detected is True
    assert report.javascript.spa_shell_ids == ["root"]
    codes = {f.code for f in report.javascript.findings}
    assert codes == {"static_empty_spa_shell", "static_hydration_payload_detected"}











