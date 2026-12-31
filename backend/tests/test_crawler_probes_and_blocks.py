import asyncio

import httpx
import pytest
from fastapi.testclient import TestClient

from app import auditor
from app.ai_policy import AI_AGENT_CATEGORIES, build_ai_policy_report
from app.auditor import AI_AGENTS, _run_crawler_probes, check_robots, run_audit
from app.config import Settings
from app.main import app
from app.models import CrawlAccessReport, TDMRepFileReport


def _mock_client(handler):
    return httpx.AsyncClient(
        transport=httpx.MockTransport(handler),
        follow_redirects=False,
        headers={"User-Agent": auditor.settings.user_agent},
    )


def test_expanded_ai_agent_categories_and_robots_ai_policy_parsing():
    expected_new_agents = {
        "Googlebot": "search",
        "Bingbot": "search",
        "Applebot": "search",
        "DuckAssistBot": "search",
        "MistralAI-User": "search",
        "Meta-ExternalFetcher": "search",
        "Google-CloudVertexBot": "search",
        "Bytespider": "training",
        "cohere-ai": "training",
    }

    for agent, category in expected_new_agents.items():
        assert AI_AGENT_CATEGORIES[agent] == category
        assert agent in AI_AGENTS

    robots_txt = (
        "User-agent: Googlebot\n"
        "Disallow: /private\n\n"
        "User-agent: DuckAssistBot\n"
        "Disallow: /\n\n"
        "User-agent: Bytespider\n"
        "Disallow: /\n\n"
        "User-agent: cohere-ai\n"
        "Disallow: /\n\n"
        "User-agent: *\n"
        "Allow: /\n"
    )

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text=robots_txt)

    async def _run():
        async with _mock_client(handler) as client:
            return await check_robots(client, "https://example.com/guide")

    robots_report = asyncio.run(_run())
    by_agent = {rule.agent: rule for rule in robots_report.agents}

    assert by_agent["Googlebot"].status == "allowed"
    assert by_agent["Bingbot"].status == "allowed"
    assert by_agent["Applebot"].status == "allowed"
    assert by_agent["MistralAI-User"].status == "allowed"
    assert by_agent["Meta-ExternalFetcher"].status == "allowed"
    assert by_agent["Google-CloudVertexBot"].status == "allowed"
    assert by_agent["DuckAssistBot"].status == "blocked"
    assert by_agent["Bytespider"].status == "blocked"
    assert by_agent["cohere-ai"].status == "blocked"
    assert robots_report.search_passed is False
    assert robots_report.training_passed is False

    ai_policy = build_ai_policy_report(
        final_url="https://example.com/guide",
        response_headers={},
        html="",
        robots_text=robots_txt,
        robots_report=robots_report,
        tdmrep_file=TDMRepFileReport(url="https://example.com/.well-known/tdmrep.json", found=False),
    )
    policy_by_agent = {entry.agent: entry for entry in ai_policy.effective_policies}
    assert set(expected_new_agents).issubset(policy_by_agent.keys())
    assert policy_by_agent["DuckAssistBot"].crawl == "blocked"
    assert policy_by_agent["Bytespider"].crawl == "blocked"
    assert policy_by_agent["Googlebot"].crawl == "allowed"


@pytest.mark.parametrize(
    ("status_code", "headers", "expected_provider"),
    [
        (401, {}, "unknown"),
        (402, {"server": "nginx"}, "nginx"),
        (403, {"x-vercel-id": "iad1::12345"}, "vercel"),
        (429, {"x-fastly-request-id": "fastly-999"}, "fastly"),
    ],
)
def test_generic_401_402_403_429_completes_api_audit_with_domain_checks(
    monkeypatch,
    status_code: int,
    headers: dict[str, str],
    expected_provider: str,
):
    async def allow_url(url: str) -> None:
        return None

    async def fake_render(url: str) -> str:
        return "<body>Blocked</body>"

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url == "https://blocked.example/article":
            return httpx.Response(status_code, headers=headers, text="Access denied")
        if url == "https://blocked.example/robots.txt":
            return httpx.Response(
                200,
                text="User-agent: *\nAllow: /\nSitemap: https://blocked.example/sitemap.xml\n",
            )
        if url == "https://blocked.example/llms.txt":
            return httpx.Response(200, headers={"content-type": "text/markdown"}, text="# Blocked Example\n\n> Summary\n")
        if url == "https://blocked.example/sitemap.xml":
            return httpx.Response(
                200,
                headers={"content-type": "application/xml"},
                text=(
                    '<?xml version="1.0" encoding="UTF-8"?>'
                    '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
                    "<url><loc>https://blocked.example/article</loc></url>"
                    "</urlset>"
                ),
            )
        if url == "https://blocked.example/.well-known/tdmrep.json":
            return httpx.Response(
                200,
                headers={"content-type": "application/json"},
                text='[{"location": "/", "tdm-reservation": 1}]',
            )
        return httpx.Response(404, text="Not found")

    real_async_client = httpx.AsyncClient

    def patched_async_client(*args, **kwargs):
        kwargs["transport"] = httpx.MockTransport(handler)
        return real_async_client(*args, **kwargs)

    monkeypatch.setattr(auditor, "validate_public_url", allow_url)
    monkeypatch.setattr(auditor, "render_html", fake_render)
    monkeypatch.setattr(auditor.httpx, "AsyncClient", patched_async_client)

    client = TestClient(app)
    resp = client.post("/api/audit", json={"url": "https://blocked.example/article"})
    assert resp.status_code == 200
    payload = resp.json()

    crawl_access = payload["crawl_access"]
    assert crawl_access["final_status_code"] == status_code
    assert crawl_access["waf_detected"] is True
    assert crawl_access["passed"] is False
    assert len(crawl_access["waf_barriers"]) == 1
    assert crawl_access["waf_barriers"][0]["provider"] == expected_provider
    assert crawl_access["waf_barriers"][0]["signal_type"] == "status_code"
    assert crawl_access["waf_barriers"][0]["status_code"] == status_code

    assert payload["robots"]["found"] is True
    assert payload["llms"]["files"][0]["found"] is True
    assert payload["discovery"]["sitemap_found"] is True
    assert payload["ai_policy"]["tdm_reservation"] == "reserved"


def test_probe_detects_gptbot_403_block_and_flags_parity_without_failing_search_agents(monkeypatch):
    page_html = (
        "<html><head><title>Article</title></head>"
        "<body><main><h1>Article</h1><p>Full public content for crawlers.</p></main></body></html>"
    )

    async def allow_url(url: str) -> None:
        return None

    async def fake_render(url: str) -> str:
        return page_html

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        ua = request.headers.get("user-agent", "")
        if url == "https://parity.example/article":
            if "GPTBot" in ua:
                return httpx.Response(403, headers={"server": "nginx"}, text="Forbidden for GPTBot")
            return httpx.Response(200, headers={"content-type": "text/html"}, text=page_html)
        if url == "https://parity.example/robots.txt":
            return httpx.Response(200, text="User-agent: *\nAllow: /\n")
        return httpx.Response(404, text="Not found")

    real_async_client = httpx.AsyncClient

    def patched_async_client(*args, **kwargs):
        kwargs["transport"] = httpx.MockTransport(handler)
        return real_async_client(*args, **kwargs)

    monkeypatch.setattr(auditor, "validate_public_url", allow_url)
    monkeypatch.setattr(auditor, "render_html", fake_render)
    monkeypatch.setattr(auditor.httpx, "AsyncClient", patched_async_client)

    report = asyncio.run(run_audit("https://parity.example/article"))

    assert report.crawl_access.final_status_code == 200
    assert report.crawl_access.probe_parity_passed is False
    assert report.crawl_access.passed is False

    probes_by_agent = {probe.agent: probe for probe in report.crawl_access.crawler_probes}
    assert set(probes_by_agent) == {
        "Googlebot",
        "Bingbot",
        "Applebot",
        "OAI-SearchBot",
        "ChatGPT-User",
        "PerplexityBot",
        "Perplexity-User",
        "Claude-SearchBot",
        "Claude-User",
        "ClaudeBot",
        "GPTBot",
    }

    gpt_probe = probes_by_agent["GPTBot"]
    assert gpt_probe.status_code == 403
    assert gpt_probe.accessible is False
    assert gpt_probe.waf_detected is True
    assert gpt_probe.status_parity is False
    assert gpt_probe.parity_passed is False

    assert probes_by_agent["Googlebot"].accessible is True
    assert probes_by_agent["Googlebot"].parity_passed is True
    assert probes_by_agent["OAI-SearchBot"].accessible is True
    assert probes_by_agent["OAI-SearchBot"].parity_passed is True

    # Per-agent live block on GPTBot (training) must not fail unaffected search agents
    robots_by_agent = {rule.agent: rule for rule in report.robots.agents}
    assert robots_by_agent["GPTBot"].live_status == "blocked"
    assert robots_by_agent["GPTBot"].live_status_code == 403
    assert robots_by_agent["Googlebot"].live_status == "allowed"
    assert robots_by_agent["Googlebot"].live_status_code == 200
    assert robots_by_agent["OAI-SearchBot"].live_status == "allowed"
    assert report.robots.search_passed is True
    assert report.robots.passed is True
    assert report.robots.training_passed is False


def test_baseline_waf_block_distinguishes_allowed_search_crawler_probes(monkeypatch):
    page_html = (
        "<html><head><title>Open to Search</title></head>"
        "<body><main><h1>Open to Search</h1><p>Accessible to Googlebot and OAI-SearchBot.</p></main></body></html>"
    )

    async def allow_url(url: str) -> None:
        return None

    async def fake_render(url: str) -> str:
        return page_html

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        ua = request.headers.get("user-agent", "")
        if url == "https://selective.example/docs":
            ua_lower = ua.lower()
            if any(
                token in ua_lower
                for token in (
                    "googlebot",
                    "bingbot",
                    "applebot",
                    "oai-searchbot",
                    "chatgpt-user",
                    "perplexitybot",
                    "perplexity-user",
                    "claude-searchbot",
                    "claude-user",
                )
            ):
                return httpx.Response(200, headers={"content-type": "text/html"}, text=page_html)
            return httpx.Response(
                403,
                headers={"cf-mitigated": "challenge", "server": "cloudflare"},
                text="<html><body>Challenge</body></html>",
            )
        if url == "https://selective.example/robots.txt":
            return httpx.Response(200, text="User-agent: *\nAllow: /\n")
        return httpx.Response(404, text="Not found")

    real_async_client = httpx.AsyncClient

    def patched_async_client(*args, **kwargs):
        kwargs["transport"] = httpx.MockTransport(handler)
        return real_async_client(*args, **kwargs)

    monkeypatch.setattr(auditor, "validate_public_url", allow_url)
    monkeypatch.setattr(auditor, "render_html", fake_render)
    monkeypatch.setattr(auditor.httpx, "AsyncClient", patched_async_client)

    report = asyncio.run(run_audit("https://selective.example/docs"))

    assert report.crawl_access.final_status_code == 403
    assert report.crawl_access.waf_detected is True
    assert report.crawl_access.passed is False
    assert report.crawl_access.probe_parity_passed is False

    probes_by_agent = {probe.agent: probe for probe in report.crawl_access.crawler_probes}
    assert probes_by_agent["Googlebot"].status_code == 200
    assert probes_by_agent["Googlebot"].accessible is True
    assert probes_by_agent["OAI-SearchBot"].status_code == 200
    assert probes_by_agent["OAI-SearchBot"].accessible is True
    assert probes_by_agent["GPTBot"].status_code == 403
    assert probes_by_agent["GPTBot"].accessible is False

    robots_by_agent = {rule.agent: rule for rule in report.robots.agents}
    assert robots_by_agent["Googlebot"].live_status == "allowed"
    assert robots_by_agent["OAI-SearchBot"].live_status == "allowed"
    assert robots_by_agent["GPTBot"].live_status == "blocked"
    assert robots_by_agent["ClaudeBot"].live_status == "blocked"
    assert report.robots.search_passed is True
    assert report.robots.passed is True
    assert report.robots.training_passed is False


def test_crawler_probe_detects_url_and_body_size_parity_mismatch(monkeypatch):
    full_html = "<html><body><main><h1>Article</h1>" + ("<p>Long content paragraph. </p>" * 30) + "</main></body></html>"
    tiny_stub = "<html><body>Stub</body></html>"

    async def allow_url(url: str) -> None:
        return None

    monkeypatch.setattr(auditor, "validate_public_url", allow_url)

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        ua = request.headers.get("user-agent", "")
        if url == "https://cloak.example/post":
            if "ClaudeBot" in ua:
                return httpx.Response(302, headers={"Location": "https://cloak.example/paywall"})
            if "GPTBot" in ua:
                return httpx.Response(200, text=tiny_stub)
            return httpx.Response(200, text=full_html)
        if url == "https://cloak.example/paywall":
            return httpx.Response(200, text=full_html)
        return httpx.Response(404, text="Not found")

    baseline_access = CrawlAccessReport(
        initial_url="https://cloak.example/post",
        final_url="https://cloak.example/post",
        final_status_code=200,
    )

    async def _run():
        async with _mock_client(handler) as client:
            return await _run_crawler_probes(
                client,
                "https://cloak.example/post",
                baseline_access,
                len(full_html.encode("utf-8")),
            )

    probes, parity_passed = asyncio.run(_run())
    by_agent = {probe.agent: probe for probe in probes}

    assert parity_passed is False
    assert by_agent["Googlebot"].parity_passed is True
    assert by_agent["ClaudeBot"].final_url == "https://cloak.example/paywall"
    assert by_agent["ClaudeBot"].url_parity is False
    assert by_agent["ClaudeBot"].parity_passed is False
    assert by_agent["GPTBot"].body_size_parity is False
    assert by_agent["GPTBot"].body_size_ratio is not None and by_agent["GPTBot"].body_size_ratio < 0.5
    assert by_agent["GPTBot"].parity_passed is False


def test_crawler_probe_enforces_ssrf_validation_on_redirect_hops(monkeypatch):
    fetched_urls: list[str] = []

    async def validate_no_loopback(url: str) -> None:
        if "127.0.0.1" in url or "localhost" in url:
            raise ValueError("Blocked private or loopback target URL")

    monkeypatch.setattr(auditor, "validate_public_url", validate_no_loopback)

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        fetched_urls.append(url)
        ua = request.headers.get("user-agent", "")
        if url == "https://ssrf-probe.example/page":
            if "GPTBot" in ua:
                return httpx.Response(302, headers={"Location": "http://127.0.0.1/secret"})
            return httpx.Response(200, text="<html><body>Safe public page</body></html>")
        return httpx.Response(200, text="Should never be reached")

    baseline_access = CrawlAccessReport(
        initial_url="https://ssrf-probe.example/page",
        final_url="https://ssrf-probe.example/page",
        final_status_code=200,
    )

    async def _run():
        async with _mock_client(handler) as client:
            return await _run_crawler_probes(
                client,
                "https://ssrf-probe.example/page",
                baseline_access,
                len(b"<html><body>Safe public page</body></html>"),
            )

    probes, parity_passed = asyncio.run(_run())
    by_agent = {probe.agent: probe for probe in probes}

    assert parity_passed is False
    assert "http://127.0.0.1/secret" not in fetched_urls
    assert by_agent["GPTBot"].accessible is False
    assert by_agent["GPTBot"].parity_passed is False
    assert by_agent["GPTBot"].error is not None and "private" in by_agent["GPTBot"].error.lower()
    assert by_agent["Googlebot"].accessible is True
    assert by_agent["Googlebot"].parity_passed is True


def test_crawler_probes_enforce_timeout_and_bounded_concurrency(monkeypatch):
    async def allow_url(url: str) -> None:
        return None

    monkeypatch.setattr(auditor, "validate_public_url", allow_url)

    active = 0
    max_active = 0

    async def slow_get_text(client, url: str, *, validate_redirects: bool = False, headers=None):
        nonlocal active, max_active
        active += 1
        max_active = max(max_active, active)
        try:
            ua = (headers or {}).get("User-Agent", "")
            if "GPTBot" in ua:
                await asyncio.sleep(0.25)
            else:
                await asyncio.sleep(0.01)
            body = "<html><body>OK</body></html>"
            response = httpx.Response(200, text=body, request=httpx.Request("GET", url))
            return response, body, len(body.encode("utf-8")), False
        finally:
            active -= 1

    monkeypatch.setattr(auditor, "_get_text", slow_get_text)

    cfg = Settings(
        crawler_probe_agents=("Googlebot", "OAI-SearchBot", "PerplexityBot", "ClaudeBot", "GPTBot"),
        crawler_probe_concurrency=2,
        crawler_probe_timeout_seconds=0.08,
    )
    baseline_access = CrawlAccessReport(
        initial_url="https://slow.example/page",
        final_url="https://slow.example/page",
        final_status_code=200,
    )

    async def _run():
        async with httpx.AsyncClient() as client:
            return await _run_crawler_probes(
                client,
                "https://slow.example/page",
                baseline_access,
                len(b"<html><body>OK</body></html>"),
                config=cfg,
            )

    probes, parity_passed = asyncio.run(_run())
    by_agent = {probe.agent: probe for probe in probes}

    assert max_active <= 2
    assert parity_passed is False
    assert by_agent["GPTBot"].timed_out is True
    assert by_agent["GPTBot"].accessible is False
    assert by_agent["GPTBot"].parity_passed is False
    assert by_agent["Googlebot"].timed_out is False
    assert by_agent["Googlebot"].accessible is True
    assert by_agent["Googlebot"].parity_passed is True


def test_default_crawler_probes_include_expanded_ai_search_and_user_fetchers_with_official_uas():
    required_agents = {
        "Googlebot",
        "Bingbot",
        "Applebot",
        "OAI-SearchBot",
        "ChatGPT-User",
        "PerplexityBot",
        "Perplexity-User",
        "Claude-SearchBot",
        "Claude-User",
        "ClaudeBot",
        "GPTBot",
    }
    cfg = Settings()
    assert required_agents.issubset(set(cfg.crawler_probe_agents))

    for agent in required_agents:
        assert agent in auditor.CRAWLER_PROBE_USER_AGENTS
        ua = auditor._crawler_probe_user_agent(agent)
        assert ua != agent
        assert agent.lower() in ua.lower()
        assert "+" in ua or "http" in ua.lower() or "@" in ua


@pytest.mark.parametrize(
    ("robots_status", "robots_headers", "robots_body", "expect_waf"),
    [
        (429, {"retry-after": "120"}, "Rate limit exceeded", True),
        (
            403,
            {"cf-mitigated": "challenge", "server": "cloudflare"},
            "<html><title>Just a moment...</title><body>cloudflare</body></html>",
            True,
        ),
        (
            200,
            {"content-type": "text/html"},
            "<html><head><title>Just a moment...</title></head>"
            "<body><script src='/cdn-cgi/challenge-platform/scripts/jsd/main.js'></script></body></html>",
            True,
        ),
    ],
)
def test_run_audit_never_marks_robots_passed_on_429_waf_403_or_html_interstitial(
    monkeypatch,
    robots_status: int,
    robots_headers: dict[str, str],
    robots_body: str,
    expect_waf: bool,
):
    page_html = (
        "<html><head><title>Article</title></head>"
        "<body><main><h1>Article</h1><p>Public article body for crawlers.</p></main></body></html>"
    )

    async def allow_url(url: str) -> None:
        return None

    async def fake_render(url: str) -> str:
        return page_html

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url == "https://hardened.example/article":
            return httpx.Response(200, headers={"content-type": "text/html"}, text=page_html)
        if url == "https://hardened.example/robots.txt":
            return httpx.Response(robots_status, headers=robots_headers, text=robots_body)
        return httpx.Response(404, text="Not found")

    real_async_client = httpx.AsyncClient

    def patched_async_client(*args, **kwargs):
        kwargs["transport"] = httpx.MockTransport(handler)
        return real_async_client(*args, **kwargs)

    monkeypatch.setattr(auditor, "validate_public_url", allow_url)
    monkeypatch.setattr(auditor, "render_html", fake_render)
    monkeypatch.setattr(auditor.httpx, "AsyncClient", patched_async_client)

    report = asyncio.run(run_audit("https://hardened.example/article"))

    assert report.robots.found is False
    assert report.robots.passed is False
    assert report.robots.search_passed is False
    assert report.robots.training_passed is False
    assert report.robots.error is not None
    assert report.robots.waf_detected is expect_waf
    if expect_waf:
        assert len(report.robots.waf_barriers) >= 1
    assert all(rule.status == "blocked" for rule in report.robots.agents)
