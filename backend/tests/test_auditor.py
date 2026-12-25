import asyncio
from types import SimpleNamespace

import httpx
from fastapi.testclient import TestClient
from playwright.async_api import Error as PlaywrightError

from app import auditor
from app.auditor import (
    KEY_ENTITIES,
    _body_word_count,
    check_discovery,
    check_javascript,
    check_robots,
    extract_provenance,
    extract_schema,
    parse_sitemap_xml,
    run_audit,
)
from app.main import app
from app.models import AgentRule, LLMsFileReport, RobotsReport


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
        "Product",
        "FAQPage",
        "HowTo",
        "Person",
        "SoftwareApplication",
        "BreadcrumbList",
    }
    assert set(KEY_ENTITIES) == expected_entities

    html = '''
      <script type="application/ld+json">
      {
        "@context": "https://schema.org",
        "@graph": [
          {"@type": "Article", "headline": "GEO Guide", "author": {"@type": "Person", "name": "Ada"}, "datePublished": "2026-01-01"},
          {"@type": "FAQPage", "mainEntity": [{"@type": "Question", "name": "What is GEO?"}]},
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
    assert report.passed is True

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
          {"@context": "https://schema.org", "@type": "Product", "name": "Widget", "offers": {"@type": "Offer", "price": "10"}}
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

    report = asyncio.run(check_javascript("https://example.com", raw_html))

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

    report = asyncio.run(check_javascript("https://example.com", only_non_visible))

    assert report.rendering_available is True
    assert report.error is None
    assert report.raw_word_count == 0
    assert report.rendered_word_count == 0
    assert report.raw_to_rendered_ratio == 1.0
    assert report.js_reliant is False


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
