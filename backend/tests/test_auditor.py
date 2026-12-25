import asyncio
import httpx
from fastapi.testclient import TestClient
from playwright.async_api import Error as PlaywrightError

from app import auditor
from app.auditor import (
    AI_AGENT_CATEGORIES,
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
from app.models import PageDirective


def _mock_client(handler) -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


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
    ]
    assert bot_specific.search_passed is True
    assert bot_specific.training_passed is False
    assert bot_specific.passed is True

    assert search_bot_block.page_directives == [
        PageDirective(source="x-robots-tag", directive="noindex", target="OAI-SearchBot"),
    ]
    assert search_bot_block.search_passed is False
    assert search_bot_block.training_passed is True
    assert search_bot_block.passed is False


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
    assert all(rule.status == "unknown" for rule in r500.agents)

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
