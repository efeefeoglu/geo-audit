import asyncio
import httpx
from playwright.async_api import Error as PlaywrightError

from app import auditor
from app.auditor import _body_word_count, check_javascript, check_llms_file, extract_schema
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

