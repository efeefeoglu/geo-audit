import asyncio
from types import SimpleNamespace
from playwright.async_api import Error as PlaywrightError

from app import auditor
from app.auditor import KEY_ENTITIES, _body_word_count, check_javascript, extract_schema, run_audit
from app.models import AgentRule, LLMsFileReport, RobotsReport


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

    async def fake_get_text(client, url: str):
        return SimpleNamespace(url=url), raw_html

    async def fake_robots(client, root: str) -> RobotsReport:
        return RobotsReport(
            url=f"{root}robots.txt",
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
