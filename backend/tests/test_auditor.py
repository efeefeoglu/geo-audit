import asyncio
import httpx
from playwright.async_api import Error as PlaywrightError

from app import auditor
from app.auditor import (
    AI_AGENT_CATEGORIES,
    _body_word_count,
    check_javascript,
    check_robots,
    extract_schema,
    run_audit,
)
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
