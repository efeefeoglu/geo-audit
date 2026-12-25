import asyncio
from playwright.async_api import Error as PlaywrightError

from app import auditor
from app.auditor import _body_word_count, check_javascript, extract_schema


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
