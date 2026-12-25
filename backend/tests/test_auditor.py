import asyncio
import httpx
from fastapi.testclient import TestClient
from playwright.async_api import Error as PlaywrightError

from app import auditor
from app.auditor import (
    _body_word_count,
    check_discovery,
    check_javascript,
    check_llms_file,
    extract_provenance,
    extract_schema,
    parse_sitemap_xml,
    run_audit,
)
from app.main import app
from app.models import LLMsReport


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


def _run_llms_check(url: str, handler) -> auditor.LLMsFileReport:
    async def _run():
        transport = httpx.MockTransport(handler)
        async with httpx.AsyncClient(transport=transport) as client:
            return await check_llms_file(client, url)

    return asyncio.run(_run())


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


def test_check_llms_full_txt_requires_only_non_html_and_h1():
    body = "# Full Documentation Dump\n\nComplete plain text documentation without links or H2 headings.\n"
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
