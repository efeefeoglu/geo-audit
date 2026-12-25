import asyncio
from playwright.async_api import Error as PlaywrightError

from app import auditor
from app.auditor import _body_word_count, check_javascript, extract_schema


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


def test_run_audit_returns_content_structure_when_rendering_unavailable(monkeypatch):
    semantic_html = """
    <html>
      <body>
        <main>
          <h1>Structured Page</h1>
          <h2>Overview</h2>
          <p>This page has clear semantic landmarks and readable content.</p>
          <ul><li>Item one</li><li>Item two</li></ul>
        </main>
      </body>
    </html>
    """

    class DummyResponse:
        def __init__(self, url: str):
            self.url = url

    async def fake_validate_public_url(url: str) -> None:
        return None

    async def fake_get_text(client, url: str):
        if url.endswith("robots.txt"):
            return DummyResponse(url), "User-agent: *\nAllow: /\n"
        if url.endswith("llms.txt"):
            return DummyResponse(url), "# Example\n"
        if url.endswith("llms-full.txt"):
            return DummyResponse(url), "# Example Full\n"
        return DummyResponse(url), semantic_html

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
