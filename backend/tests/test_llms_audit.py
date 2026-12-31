import asyncio

from fastapi.testclient import TestClient
import httpx

from app import auditor, llms_audit
from app.main import app


def _make_links_markdown(count: int) -> str:
    lines = ["# Docs\n", "\n", "> Site docs.\n", "\n", "## Guides\n", "\n"]
    for idx in range(count):
        lines.append(f"- [Page {idx}](https://example.com/pages/{idx}): Guide {idx}\n")
    return "".join(lines)


def _patch_audit_transport(monkeypatch, handler, *, rendered_html: str = "<html><body><main><h1>Docs</h1><p>Hello world</p></main></body></html>"):
    async def allow_all(url: str) -> None:
        return None

    async def fake_render_html(url: str) -> str:
        return rendered_html

    real_async_client = httpx.AsyncClient

    def mock_async_client(*args, **kwargs):
        kwargs["transport"] = httpx.MockTransport(handler)
        return real_async_client(*args, **kwargs)

    monkeypatch.setattr(auditor, "validate_public_url", allow_all)
    monkeypatch.setattr(auditor, "render_html", fake_render_html)
    monkeypatch.setattr(auditor.httpx, "AsyncClient", mock_async_client)


def test_api_audit_honors_llms_link_check_mode_for_html_and_non_html(monkeypatch):
    llms_body = _make_links_markdown(105)
    probed_page_urls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url == "https://example.com/":
            return httpx.Response(
                200,
                text="<html><body><main><h1>Docs</h1><p>Hello world</p></main></body></html>",
                headers={"Content-Type": "text/html"},
            )
        if url == "https://example.com/doc.md":
            return httpx.Response(
                200,
                text="# Markdown Doc\n\nDirect markdown response body with enough words.\n",
                headers={"Content-Type": "text/markdown"},
            )
        if url == "https://example.com/llms.txt":
            return httpx.Response(200, text=llms_body, headers={"Content-Type": "text/markdown"})
        if url.startswith("https://example.com/pages/"):
            probed_page_urls.append(url)
            return httpx.Response(200)
        return httpx.Response(404, text="Not Found")

    _patch_audit_transport(monkeypatch, handler)
    client = TestClient(app)

    for target_url in ("https://example.com/", "https://example.com/doc.md"):
        # syntax mode -> 0 link probes
        probed_page_urls.clear()
        syntax_resp = client.post(
            "/api/audit",
            json={"url": target_url, "llms_link_check_mode": "syntax"},
        )
        assert syntax_resp.status_code == 200
        syntax_file = next(
            f for f in syntax_resp.json()["llms"]["files"] if f["url"] == "https://example.com/llms.txt"
        )
        assert syntax_file["link_check_mode"] == "syntax"
        assert syntax_file["checked_link_count"] == 0
        assert probed_page_urls == []

        # sampled mode -> 20 link probes
        probed_page_urls.clear()
        sampled_resp = client.post(
            "/api/audit",
            json={"url": target_url, "llms_link_check_mode": "sampled"},
        )
        assert sampled_resp.status_code == 200
        sampled_file = next(
            f for f in sampled_resp.json()["llms"]["files"] if f["url"] == "https://example.com/llms.txt"
        )
        assert sampled_file["link_check_mode"] == "sampled"
        assert sampled_file["checked_link_count"] == auditor.settings.llms_max_links_to_check
        assert len(probed_page_urls) == auditor.settings.llms_max_links_to_check

        # full mode -> 100 link probes (settings.llms_full_max_links_to_check)
        probed_page_urls.clear()
        full_resp = client.post(
            "/api/audit",
            json={"url": target_url, "llms_link_check_mode": "full"},
        )
        assert full_resp.status_code == 200
        full_file = next(
            f for f in full_resp.json()["llms"]["files"] if f["url"] == "https://example.com/llms.txt"
        )
        assert full_file["link_check_mode"] == "full"
        assert full_file["checked_link_count"] == auditor.settings.llms_full_max_links_to_check
        assert len(probed_page_urls) == auditor.settings.llms_full_max_links_to_check


def test_discovery_finds_root_subpath_http_link_header_and_html_link_with_dedup(monkeypatch):
    html_body = (
        "<html><head>"
        '<link rel="llms-txt" href="/html-advertised/llms.txt" />'
        '<link rel="alternate" href="https://example.com/docs/llms.txt#dup" />'
        "</head><body><main><h1>Guide</h1><p>Nested docs page.</p></main></body></html>"
    )
    valid_llms = "# Docs\n\n> Summary.\n\n## Core\n\n- [Start](https://example.com/docs/start): Start here\n"

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url == "https://example.com/docs/guide":
            return httpx.Response(
                200,
                text=html_body,
                headers={
                    "Content-Type": "text/html",
                    "Link": '</header-advertised/llms.txt>; rel="llms-txt", </docs/llms.txt>; rel="alternate"',
                },
            )
        if url in {
            "https://example.com/llms.txt",
            "https://example.com/docs/llms.txt",
            "https://example.com/header-advertised/llms.txt",
            "https://example.com/html-advertised/llms.txt",
        }:
            return httpx.Response(200, text=valid_llms, headers={"Content-Type": "text/markdown"})
        if url == "https://example.com/docs/start":
            return httpx.Response(200)
        return httpx.Response(404, text="Not Found")

    _patch_audit_transport(monkeypatch, handler, rendered_html=html_body)
    result = asyncio.run(auditor.run_audit("https://example.com/docs/guide"))
    by_url = {f.url: f for f in result.llms.files}

    assert "https://example.com/llms.txt" in by_url
    assert by_url["https://example.com/llms.txt"].discovery_source == "root"

    assert "https://example.com/docs/llms.txt" in by_url
    # Explicitly advertised in HTTP Link header overrides implicit subpath attribution and deduplicates
    assert by_url["https://example.com/docs/llms.txt"].discovery_source == "http_link_header"

    assert "https://example.com/header-advertised/llms.txt" in by_url
    assert by_url["https://example.com/header-advertised/llms.txt"].discovery_source == "http_link_header"

    assert "https://example.com/html-advertised/llms.txt" in by_url
    assert by_url["https://example.com/html-advertised/llms.txt"].discovery_source == "html_link"

    # Unfound implicit subpath /docs/llms-full.txt is omitted
    assert "https://example.com/docs/llms-full.txt" not in by_url


def test_subpath_discovery_attribution_when_not_in_headers(monkeypatch):
    valid_llms = "# Subpath Docs\n\n> Nested docs.\n\n## API\n\n- [Ref](https://example.com/docs/ref): API ref\n"

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url == "https://example.com/docs/guide":
            return httpx.Response(
                200,
                text="<html><body><main><h1>Guide</h1><p>Content</p></main></body></html>",
                headers={"Content-Type": "text/html"},
            )
        if url == "https://example.com/docs/llms.txt":
            return httpx.Response(200, text=valid_llms, headers={"Content-Type": "text/markdown"})
        if url == "https://example.com/docs/ref":
            return httpx.Response(200)
        return httpx.Response(404, text="Not Found")

    _patch_audit_transport(monkeypatch, handler)
    result = asyncio.run(auditor.run_audit("https://example.com/docs/guide"))
    by_url = {f.url: f for f in result.llms.files}

    assert "https://example.com/docs/llms.txt" in by_url
    assert by_url["https://example.com/docs/llms.txt"].found is True
    assert by_url["https://example.com/docs/llms.txt"].discovery_source == "subpath"
    assert result.llms.passed is True


def test_optional_section_splits_required_and_optional_tokens_and_budget_tier(monkeypatch):
    monkeypatch.setattr(auditor.settings, "llms_txt_token_budget", 100)

    required_part = (
        "# Product Docs\n\n"
        "> Compact overview.\n\n"
        "## Core\n\n"
        "- [Start](https://example.com/start): Quick start\n"
    )
    optional_part = (
        "\n## Optional\n\n"
        + "".join(
            f"- [Extra {i}](https://example.com/extra/{i}): Supplementary reference material covering archive details.\n"
            for i in range(15)
        )
    )
    full_body = required_part + optional_part

    def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url) == "https://example.com/llms.txt":
            return httpx.Response(200, text=full_body, headers={"Content-Type": "text/markdown"})
        return httpx.Response(200)

    async def run() -> llms_audit.LLMsFileReport:
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            return await llms_audit.check_llms_file(
                client,
                "https://example.com/llms.txt",
                link_check_mode="syntax",
            )

    report = asyncio.run(run())
    assert report.found is True
    assert report.required_tokens is not None
    assert report.optional_tokens is not None
    assert report.optional_tokens > 100
    assert report.required_tokens < 100
    assert report.estimated_tokens > 100
    # Budget tier and exceeds_token_budget must classify against required_tokens, not total
    assert report.exceeds_token_budget is False
    assert report.token_budget_tier in {"compact", "standard"}
    assert report.token_count_truncated is False


def test_truncated_response_emits_lower_bound_warning_not_exact_count(monkeypatch):
    monkeypatch.setattr(auditor.settings, "max_response_bytes", 120)
    monkeypatch.setattr(auditor.settings, "llms_full_txt_token_budget", 10)
    body = "# Full Docs\n\n## Overview\n\n" + ("Detailed content for agents and crawlers. " * 20)

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text=body, headers={"Content-Type": "text/markdown"})

    async def run() -> llms_audit.LLMsFileReport:
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            return await auditor.check_llms_file(
                client,
                "https://example.com/llms-full.txt",
                link_check_mode="syntax",
            )

    report = asyncio.run(run())
    assert report.truncated is True
    assert report.token_count_truncated is True
    assert all("Exact token count" not in issue for issue in report.issues)
    assert any("At least" in issue and "truncation" in issue.lower() for issue in report.issues)


def test_parity_flags_h1_mismatch_missing_h2_and_smaller_full_file(monkeypatch):
    llms_txt = (
        "# Acme Platform\n\n"
        "> Complete index of platform guides and API documentation for developers.\n\n"
        "## Authentication\n\n"
        "- [Auth Guide](https://example.com/docs/auth.md): Bearer token setup and rotation details\n\n"
        "## Webhooks\n\n"
        "- [Webhooks Guide](https://example.com/docs/webhooks.md): Event delivery and signature verification\n"
    )
    # Intentionally mismatched H1, missing Webhooks H2, and fewer words/tokens than llms.txt
    llms_full_txt = (
        "# Different Title\n\n"
        "## Authentication\n\n"
        "Short auth summary text.\n"
    )

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url == "https://example.com/":
            return httpx.Response(
                200,
                text="<html><body><main><h1>Acme</h1><p>Home</p></main></body></html>",
                headers={"Content-Type": "text/html"},
            )
        if url == "https://example.com/llms.txt":
            return httpx.Response(200, text=llms_txt, headers={"Content-Type": "text/markdown"})
        if url == "https://example.com/llms-full.txt":
            return httpx.Response(200, text=llms_full_txt, headers={"Content-Type": "text/markdown"})
        return httpx.Response(200)

    _patch_audit_transport(monkeypatch, handler)
    result = asyncio.run(auditor.run_audit("https://example.com/", llms_link_check_mode="syntax"))
    parity = result.llms.parity

    assert parity is not None
    assert parity.passed is False
    assert parity.h1_title_match is False
    assert parity.llms_h1_title == "Acme Platform"
    assert parity.llms_full_h1_title == "Different Title"
    assert parity.missing_h2_headings == ["Webhooks"]
    assert parity.h2_overlap_ratio == 0.5
    assert parity.full_smaller_than_index is True
    assert parity.word_count_ratio is not None and parity.word_count_ratio < 1.0
    assert parity.token_count_ratio is not None and parity.token_count_ratio < 1.0
    assert parity.md_link_count == 2
    assert any("Webhooks" in issue for issue in parity.issues)
    assert any("smaller" in issue.lower() for issue in parity.issues)


def test_robots_cross_checks_flag_blocked_files_and_same_origin_links_without_extra_robots_fetch(monkeypatch):
    robots_requests = 0
    robots_body = (
        "User-agent: GPTBot\n"
        "Disallow: /llms.txt\n"
        "Disallow: /private/\n\n"
        "User-agent: ClaudeBot\n"
        "Disallow: /private/\n"
    )
    llms_body = (
        "# Example Docs\n\n"
        "> Documentation index.\n\n"
        "## Guides\n\n"
        "- [Public Guide](https://example.com/public/guide): Open page\n"
        "- [Private Guide](https://example.com/private/secret): Blocked by robots\n"
        "- [External Guide](https://other.example/private/secret): Different origin should not be flagged\n"
    )

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal robots_requests
        url = str(request.url)
        if url == "https://example.com/robots.txt":
            robots_requests += 1
            return httpx.Response(200, text=robots_body, headers={"Content-Type": "text/plain"})
        if url == "https://example.com/":
            return httpx.Response(
                200,
                text="<html><body><main><h1>Home</h1><p>Welcome</p></main></body></html>",
                headers={"Content-Type": "text/html"},
            )
        if url == "https://example.com/llms.txt":
            return httpx.Response(200, text=llms_body, headers={"Content-Type": "text/markdown"})
        return httpx.Response(200)

    _patch_audit_transport(monkeypatch, handler)
    result = asyncio.run(auditor.run_audit("https://example.com/", llms_link_check_mode="syntax"))

    # Zero extra robots.txt HTTP fetches
    assert robots_requests == 1

    llms_file = next(f for f in result.llms.files if f.url == "https://example.com/llms.txt")
    assert "GPTBot" in llms_file.robots_blocked_agents
    assert "ClaudeBot" not in llms_file.robots_blocked_agents
    assert any("robots.txt blocks" in issue and "GPTBot" in issue for issue in llms_file.issues)

    links_by_url = {lc.url: lc for lc in llms_file.link_checks}
    assert links_by_url["https://example.com/public/guide"].robots_blocked_agents == []
    assert "GPTBot" in links_by_url["https://example.com/private/secret"].robots_blocked_agents
    assert "ClaudeBot" in links_by_url["https://example.com/private/secret"].robots_blocked_agents
    # Cross-origin link must not be evaluated against example.com's robots.txt
    assert links_by_url["https://other.example/private/secret"].robots_blocked_agents == []
    assert any("same-origin linked URL" in issue for issue in llms_file.issues)


def test_cross_origin_link_header_candidate_respects_ssrf_validation(monkeypatch):
    fetched_urls: list[str] = []

    async def strict_validate(url: str) -> None:
        if "127.0.0.1" in url or "169.254.169.254" in url:
            raise ValueError("Private, loopback, or reserved network addresses are not allowed")

    def handler(request: httpx.Request) -> httpx.Response:
        fetched_urls.append(str(request.url))
        return httpx.Response(404, text="Not Found")

    async def run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            return await llms_audit.audit_llms(
                client,
                "https://example.com/docs/page",
                response_headers={"Link": '<http://127.0.0.1/llms.txt>; rel="llms-txt"'},
                validate_url=strict_validate,
            )

    report = asyncio.run(run())
    assert "http://127.0.0.1/llms.txt" not in fetched_urls
    blocked_entry = next(f for f in report.files if f.url == "http://127.0.0.1/llms.txt")
    assert blocked_entry.found is False
    assert blocked_entry.discovery_source == "http_link_header"
    assert "Private" in (blocked_entry.error or "")


def test_parity_passes_when_h1_h2_size_and_md_links_align(monkeypatch):
    llms_txt = (
        "# Acme Platform\n\n"
        "> Developer documentation index.\n\n"
        "## Authentication\n\n"
        "- [Authentication](https://example.com/docs/auth.md): Bearer tokens\n\n"
        "## Optional\n\n"
        "- [Legacy Notes](https://example.com/docs/legacy): Optional archive\n"
    )
    llms_full_txt = (
        "# Acme Platform\n\n"
        "## Authentication\n\n"
        "Complete authentication documentation covering OAuth2, bearer tokens, "
        "short-lived refresh flows, key rotation schedules, and error handling "
        "for https://example.com/docs/auth.md across all production API regions.\n\n"
        "Tokens must be sent in the Authorization header using the Bearer scheme, "
        "and revoked credentials immediately return HTTP 401 with structured error codes.\n"
    )

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url == "https://example.com/":
            return httpx.Response(
                200,
                text="<html><body><main><h1>Acme</h1><p>Home</p></main></body></html>",
                headers={"Content-Type": "text/html"},
            )
        if url == "https://example.com/llms.txt":
            return httpx.Response(200, text=llms_txt, headers={"Content-Type": "text/markdown"})
        if url == "https://example.com/llms-full.txt":
            return httpx.Response(200, text=llms_full_txt, headers={"Content-Type": "text/markdown"})
        return httpx.Response(200)

    _patch_audit_transport(monkeypatch, handler)
    result = asyncio.run(auditor.run_audit("https://example.com/", llms_link_check_mode="syntax"))
    parity = result.llms.parity

    assert parity is not None
    assert parity.passed is True
    assert parity.h1_title_match is True
    assert parity.missing_h2_headings == []
    assert parity.h2_overlap_ratio == 1.0
    assert parity.full_smaller_than_index is False
    assert parity.md_link_count == 1
    assert parity.covered_md_link_count == 1
    assert parity.md_link_coverage_ratio == 1.0
    assert parity.issues == []


def test_discovery_candidates_are_bounded_for_many_link_headers():
    link_header = ", ".join(
        f"</extra-{i}/llms.txt>; rel=\"llms-txt\"" for i in range(20)
    )
    candidates = llms_audit.discover_llms_candidates(
        "https://example.com/docs/guide",
        response_headers={"Link": link_header},
    )
    assert len(candidates) <= llms_audit.MAX_LLMS_DISCOVERY_CANDIDATES

