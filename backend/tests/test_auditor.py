import asyncio
import httpx
from fastapi.testclient import TestClient
from playwright.async_api import Error as PlaywrightError

from app import auditor
from app.auditor import (
    _body_word_count,
    check_discovery,
    check_javascript,
    check_robots,
    extract_feeds,
    extract_provenance,
    extract_schema,
    parse_sitemap_xml,
    run_audit,
)
from app.main import app


def test_body_word_count_ignores_head():
    assert _body_word_count("<head><title>ignore me</title></head><body>Count these three</body>") == 3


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


def test_javascript_check_reports_unavailable_browser(monkeypatch):
    async def unavailable_browser(url: str) -> str:
        raise PlaywrightError("Executable doesn't exist")

    monkeypatch.setattr(auditor, "render_html", unavailable_browser)

    report = asyncio.run(check_javascript("https://example.com", "<body>Raw content</body>"))

    assert report.rendering_available is False
    assert report.error == (
        "Browser rendering is unavailable in this deployment; "
        "JavaScript reliance could not be evaluated."
    )
    assert report.raw_word_count == 2
    assert report.rendered_word_count is None
    assert report.raw_to_rendered_ratio is None
    assert report.js_reliant is None


def test_javascript_check_compares_rendered_content(monkeypatch):
    async def rendered_page(url: str) -> str:
        return "<body>one two three four five six</body>"

    monkeypatch.setattr(auditor, "render_html", rendered_page)

    report = asyncio.run(check_javascript("https://example.com", "<body>one</body>"))

    assert report.rendering_available is True
    assert report.error is None
    assert report.raw_to_rendered_ratio == 0.167
    assert report.js_reliant is True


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

    # 1. Valid declared urlset + RSS feed (at most one sitemap fetch even with two directives)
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
    assert report.discovery.passed is True
    assert len(report.discovery.feeds) == 1
    assert report.discovery.feeds[0].url == "https://example.com/feed.xml"
    assert "https://example.com/second.xml" not in requested
    assert "https://example.com/feed.xml" not in requested

    # 2. Fallback to /sitemap.xml returning valid sitemapindex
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
    assert "https://example.com/part1.xml" not in requested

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
    }

    client = TestClient(app)
    response = client.post("/api/audit", json={"url": "https://example.com/article"})
    assert response.status_code == 200
    payload = response.json()
    for key in ("requested_url", "final_url", "robots", "llms", "javascript", "schema", "provenance", "discovery"):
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
