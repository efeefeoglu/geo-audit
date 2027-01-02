import asyncio
import json

import httpx
from fastapi.testclient import TestClient

from app import auditor
from app.ai_policy import (
    build_ai_policy_report,
    parse_content_signals_from_headers,
    parse_content_signals_from_robots,
    parse_tdm_from_headers,
    parse_tdm_from_html,
    parse_tdmrep_json,
    reconcile_agent_policies,
)
from app.auditor import (
    analyze_markdown_parity,
    check_markdown_delivery,
    extract_feeds,
    extract_markdown_alternates,
    fetch_tdmrep_file,
    run_audit,
    verify_markdown_alternates,
    verify_tdm_policy_urls,
)
from app.content_structure import analyze_content_structure
from app.dom_snapshot import build_dom_snapshot
from app.main import app
from app.models import (
    AgentRule,
    MarkdownAlternateLink,
    PageDirective,
    RobotsReport,
    TDMRepFileReport,
)


def _mock_client(handler) -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


def _make_robots_report(
    *,
    found: bool = True,
    search_passed: bool = True,
    training_passed: bool = True,
    blocked_agents: set[str] | None = None,
) -> RobotsReport:
    blocked = blocked_agents or set()
    agents = []
    for name, category in auditor.AI_AGENT_CATEGORIES.items():
        if name in blocked:
            status = "blocked"
        elif category == "training" and not training_passed and not blocked:
            status = "blocked"
        elif category == "search" and not search_passed and not blocked:
            status = "blocked"
        else:
            status = "allowed"
        agents.append(AgentRule(agent=name, status=status, category=category))
    return RobotsReport(
        url="https://example.com/robots.txt",
        found=found,
        passed=search_passed,
        agents=agents,
        evaluated_url="https://example.com/docs",
        search_passed=search_passed,
        training_passed=training_passed,
    )


def _missing_tdmrep(url: str = "https://example.com/.well-known/tdmrep.json") -> TDMRepFileReport:
    return TDMRepFileReport(url=url, found=False, valid=False, error="HTTP 404")


# ---------------------------------------------------------------------------
# Content-Signal parsing tests (robots.txt + HTTP headers + malformed values)
# ---------------------------------------------------------------------------


def test_parse_content_signals_from_robots_per_agent_scoping_and_merging():
    robots_txt = "\ufeff# Global policy\n" """
User-agent: *
Content-Signal: ai-train=no, search=yes # inline comment
Content-Signal: ai-input=yes
Allow: /

User-agent: GPTBot
User-agent: ClaudeBot
Content-Signal: ai-train = no, ai-input = no
Disallow: /
"""
    directives, malformed = parse_content_signals_from_robots(robots_txt)
    assert malformed == []
    by_agent = {d.user_agent: d for d in directives}
    assert set(by_agent.keys()) == {"*", "GPTBot", "ClaudeBot"}
    assert by_agent["*"].source == "robots.txt"
    assert by_agent["*"].signals == {"ai-train": "no", "search": "yes", "ai-input": "yes"}
    assert by_agent["GPTBot"].signals == {"ai-train": "no", "ai-input": "no"}
    assert by_agent["ClaudeBot"].signals == {"ai-train": "no", "ai-input": "no"}


def test_parse_content_signals_from_headers_and_malformed_values():
    headers = httpx.Headers(
        [
            ("Content-Signal", "ai-train=no, search=yes"),
            ("Content-Signal", "ai-input=maybe, badtoken, unknown=yes, ai-input=no"),
        ]
    )
    directives, malformed = parse_content_signals_from_headers(headers)
    assert len(directives) == 1
    assert directives[0].source == "http_header"
    assert directives[0].user_agent is None
    assert directives[0].signals == {"ai-train": "no", "search": "yes", "ai-input": "no"}
    assert malformed == ["ai-input=maybe", "badtoken", "unknown=yes"]


def test_parse_content_signals_from_robots_records_orphan_and_malformed():
    robots_txt = """
Content-Signal: ai-train=no
User-agent: *
Content-Signal: ai-train=invalid, search=yes,
"""
    directives, malformed = parse_content_signals_from_robots(robots_txt)
    assert len(directives) == 1
    assert directives[0].user_agent == "*"
    assert directives[0].signals == {"search": "yes"}
    assert any("Orphan Content-Signal" in item for item in malformed)
    assert "ai-train=invalid" in malformed
    assert any("Empty Content-Signal segment" in item for item in malformed)


# ---------------------------------------------------------------------------
# W3C TDM extraction, tdmrep.json matching, precedence, and conflicts
# ---------------------------------------------------------------------------


def test_parse_tdm_from_headers_and_html_meta():
    headers = httpx.Headers(
        {
            "TDM-Reservation": "1",
            "TDM-Policy": "https://example.com/policies/tdm.json",
        }
    )
    header_signal, header_issues = parse_tdm_from_headers(headers, base_url="https://example.com/post")
    assert header_issues == []
    assert header_signal is not None
    assert header_signal.source == "http_header"
    assert header_signal.reservation == "reserved"
    assert header_signal.policy_url == "https://example.com/policies/tdm.json"

    html = """
    <html>
      <head>
        <meta name="tdm-reservation" content="1" />
        <meta name="tdm-policy" content="/legal/tdm-policy.json" />
      </head>
      <body><p>Article</p></body>
    </html>
    """
    meta_signal, meta_issues = parse_tdm_from_html(html, base_url="https://example.com/blog/post")
    assert meta_issues == []
    assert meta_signal is not None
    assert meta_signal.source == "html_meta"
    assert meta_signal.reservation == "reserved"
    assert meta_signal.policy_url == "https://example.com/legal/tdm-policy.json"


def test_parse_tdm_rejects_invalid_values():
    bad_headers = {"TDM-Reservation": "2", "TDM-Policy": "javascript:alert(1)"}
    sig, issues = parse_tdm_from_headers(bad_headers, base_url="https://example.com/")
    assert sig is None
    assert len(issues) == 2

    bad_html = '<head><meta name="tdm-reservation" content="yes" /></head>'
    meta_sig, meta_issues = parse_tdm_from_html(bad_html, base_url="https://example.com/")
    assert meta_sig is None
    assert len(meta_issues) == 1


def test_parse_tdmrep_json_pattern_matching_and_first_match_wins():
    payload = json.dumps(
        [
            {
                "location": "/docs/*.pdf$",
                "tdm-reservation": 1,
                "tdm-policy": "https://example.com/pdf-policy.json",
            },
            {
                "location": "/docs/",
                "tdm-reservation": 0,
            },
            {
                "location": "/",
                "tdm-reservation": 1,
                "tdm-policy": "https://example.com/default-policy.json",
            },
        ]
    )
    pdf_report = parse_tdmrep_json(
        payload,
        "https://example.com/docs/guide.pdf",
        "https://example.com/.well-known/tdmrep.json",
    )
    assert pdf_report.found is True
    assert pdf_report.valid is True
    assert pdf_report.rule_count == 3
    assert pdf_report.matched_location == "/docs/*.pdf$"
    assert pdf_report.matched_reservation == "reserved"
    assert pdf_report.matched_policy_url == "https://example.com/pdf-policy.json"

    docs_report = parse_tdmrep_json(
        payload,
        "https://example.com/docs/guide.html",
        "https://example.com/.well-known/tdmrep.json",
    )
    assert docs_report.valid is True
    assert docs_report.matched_location == "/docs/"
    assert docs_report.matched_reservation == "not_reserved"
    assert docs_report.matched_policy_url is None

    invalid_json = parse_tdmrep_json(
        "{not-json",
        "https://example.com/docs/",
        "https://example.com/.well-known/tdmrep.json",
    )
    assert invalid_json.found is True
    assert invalid_json.valid is False
    assert invalid_json.error is not None

    invalid_rule = parse_tdmrep_json(
        json.dumps([{"location": "/", "tdm-reservation": True}]),
        "https://example.com/",
        "https://example.com/.well-known/tdmrep.json",
    )
    assert invalid_rule.found is True
    assert invalid_rule.valid is False
    assert "tdm-reservation" in (invalid_rule.error or "")


def test_w3c_tdm_precedence_http_header_over_meta_over_tdmrep_and_conflicts():
    tdmrep = TDMRepFileReport(
        url="https://example.com/.well-known/tdmrep.json",
        found=True,
        valid=True,
        rule_count=1,
        matched_location="/",
        matched_reservation="reserved",
        matched_policy_url="https://example.com/tdmrep-policy.json",
    )
    html_meta_not_reserved = '<head><meta name="tdm-reservation" content="0" /></head>'
    header_reserved = httpx.Headers(
        {
            "TDM-Reservation": "1",
            "TDM-Policy": "https://example.com/header-policy.json",
        }
    )

    # HTTP header (1) beats HTML meta (0) and tdmrep.json (1)
    report_header_wins = build_ai_policy_report(
        final_url="https://example.com/docs",
        response_headers=header_reserved,
        html=html_meta_not_reserved,
        robots_text="User-agent: *\nContent-Signal: ai-train=yes\nAllow: /\n",
        robots_report=_make_robots_report(found=True, training_passed=True),
        tdmrep_file=tdmrep,
    )
    assert report_header_wins.tdm_reservation == "reserved"
    assert report_header_wins.tdm_reservation_source == "http_header"
    assert report_header_wins.tdm_policy_url == "https://example.com/header-policy.json"
    assert report_header_wins.passed is False
    conflict_layers = [tuple(c.layers) for c in report_header_wins.conflicts]
    assert ("tdm:http_header", "tdm:html_meta") in conflict_layers
    assert ("tdm:html_meta", "tdm:tdmrep_json") in conflict_layers
    assert ("robots.txt", "tdm") in conflict_layers
    assert ("content_signal:robots.txt", "tdm") in conflict_layers

    # Without HTTP header, HTML meta (0) beats tdmrep.json (1)
    report_meta_wins = build_ai_policy_report(
        final_url="https://example.com/docs",
        response_headers={},
        html=html_meta_not_reserved,
        robots_text=None,
        robots_report=_make_robots_report(found=False),
        tdmrep_file=tdmrep,
    )
    assert report_meta_wins.tdm_reservation == "not_reserved"
    assert report_meta_wins.tdm_reservation_source == "html_meta"
    assert report_meta_wins.tdm_policy_url is None
    assert any(c.layers == ["tdm:html_meta", "tdm:tdmrep_json"] for c in report_meta_wins.conflicts)

    # Without HTTP header or HTML meta, tdmrep.json (1) wins
    report_tdmrep_wins = build_ai_policy_report(
        final_url="https://example.com/docs",
        response_headers={},
        html="<html><head></head><body>Hi</body></html>",
        robots_text="User-agent: GPTBot\nDisallow: /\n",
        robots_report=_make_robots_report(found=True, training_passed=False),
        tdmrep_file=tdmrep,
    )
    assert report_tdmrep_wins.tdm_reservation == "reserved"
    assert report_tdmrep_wins.tdm_reservation_source == "tdmrep_json"
    assert report_tdmrep_wins.tdm_policy_url == "https://example.com/tdmrep-policy.json"
    assert report_tdmrep_wins.conflicts == []
    assert report_tdmrep_wins.passed is True


def test_cross_layer_conflicts_between_robots_and_content_signal():
    report = build_ai_policy_report(
        final_url="https://example.com/docs",
        response_headers={"Content-Signal": "ai-train=yes, search=no"},
        html="",
        robots_text="User-agent: *\nContent-Signal: ai-train=no\nUser-agent: GPTBot\nDisallow: /\n",
        robots_report=_make_robots_report(found=True, search_passed=True, training_passed=False, blocked_agents={"GPTBot"}),
        tdmrep_file=_missing_tdmrep(),
    )
    assert report.passed is False
    layers = [tuple(c.layers) for c in report.conflicts]
    assert ("content_signal:http_header", "content_signal:robots.txt") in layers
    assert ("robots.txt", "content_signal:http_header") in layers


# ---------------------------------------------------------------------------
# Markdown delivery negotiation, Vary: Accept, HTML disguise, alternate links
# ---------------------------------------------------------------------------


def test_extract_markdown_alternates_does_not_affect_extract_feeds():
    html = """
    <html>
      <head>
        <link rel="alternate" type="application/rss+xml" title="Blog RSS" href="/rss.xml" />
        <link rel="alternate" type="application/atom+xml" title="Blog Atom" href="/atom.xml" />
        <link rel="alternate" type="text/markdown" title="Markdown version" href="/docs/guide.md" />
        <link rel="alternate" type="text/x-markdown; charset=utf-8" href="https://cdn.example.com/guide.md" />
        <link rel="alternate" type="text/markdown" href="/docs/guide.md" />
      </head>
      <body><h1>Guide</h1></body>
    </html>
    """
    md_links = extract_markdown_alternates(html, "https://example.com/docs/guide")
    assert len(md_links) == 2
    assert md_links[0].url == "https://example.com/docs/guide.md"
    assert md_links[0].type == "text/markdown"
    assert md_links[0].title == "Markdown version"
    assert md_links[1].url == "https://cdn.example.com/guide.md"
    assert md_links[1].type == "text/x-markdown"
    assert md_links[1].title is None

    feeds = extract_feeds(html, "https://example.com/docs/guide")
    assert [f.type for f in feeds] == ["application/rss+xml", "application/atom+xml"]


def test_check_markdown_delivery_valid_negotiation_and_vary_accept(monkeypatch):
    async def allow_url(url: str) -> None:
        return None

    monkeypatch.setattr(auditor, "validate_public_url", allow_url)

    captured_accept: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured_accept.append(request.headers.get("accept", ""))
        return httpx.Response(
            200,
            text="# Documentation\n\nClean **Markdown** response for agents.\n",
            headers={
                "Content-Type": "text/markdown; charset=utf-8",
                "Vary": "Accept-Encoding, Accept",
                "x-markdown-tokens": "11",
            },
        )

    html = '<head><link rel="alternate" type="text/markdown" href="/docs.md" title="MD" /></head>'

    async def _run():
        async with _mock_client(handler) as client:
            return await check_markdown_delivery(client, "https://example.com/docs", html)

    report = asyncio.run(_run())
    assert captured_accept == ["text/markdown"]
    assert report.status_code == 200
    assert report.content_type == "text/markdown"
    assert report.serves_markdown is True
    assert report.valid_markdown is True
    assert report.vary_accept is True
    assert report.markdown_tokens == 11
    assert report.actual_markdown_tokens == 11
    assert report.token_header_drift is False
    assert report.passed is True
    assert report.issues == []
    assert len(report.alternate_links) == 1
    assert report.alternate_links[0].url == "https://example.com/docs.md"


def test_check_markdown_delivery_flags_missing_vary_html_fallback_and_html_disguised_as_markdown(monkeypatch):
    async def allow_url(url: str) -> None:
        return None

    monkeypatch.setattr(auditor, "validate_public_url", allow_url)

    def missing_vary_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            text="# Docs\n\nParagraph text.\n",
            headers={"Content-Type": "text/markdown"},
        )

    def html_fallback_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            text="<!doctype html><html><body><h1>Docs</h1></body></html>",
            headers={"Content-Type": "text/html; charset=utf-8"},
        )

    def html_disguised_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            text="<!DOCTYPE html><html><body><h1>Not actually markdown</h1></body></html>",
            headers={"Content-Type": "text/markdown", "Vary": "Accept"},
        )

    async def _run_all():
        async with _mock_client(missing_vary_handler) as c1:
            r1 = await check_markdown_delivery(c1, "https://example.com/docs", "")
        async with _mock_client(html_fallback_handler) as c2:
            r2 = await check_markdown_delivery(c2, "https://example.com/docs", "")
        async with _mock_client(html_disguised_handler) as c3:
            r3 = await check_markdown_delivery(c3, "https://example.com/docs", "")
        return r1, r2, r3

    missing_vary, html_fallback, html_disguised = asyncio.run(_run_all())

    assert missing_vary.serves_markdown is True
    assert missing_vary.valid_markdown is True
    assert missing_vary.vary_accept is False
    assert missing_vary.passed is False
    assert any("Vary: Accept" in issue for issue in missing_vary.issues)

    assert html_fallback.serves_markdown is False
    assert html_fallback.valid_markdown is False
    assert html_fallback.passed is False
    assert html_fallback.error is None
    assert any("HTML fallback" in issue for issue in html_fallback.issues)

    assert html_disguised.serves_markdown is True
    assert html_disguised.valid_markdown is False
    assert html_disguised.passed is False
    assert any("disguised" in issue for issue in html_disguised.issues)


# ---------------------------------------------------------------------------
# SSRF protection on both new fetches + graceful 404/network degradation
# ---------------------------------------------------------------------------


def test_ssrf_blocks_private_redirect_on_tdmrep_and_markdown_probe(monkeypatch):
    async def check_public(url: str) -> None:
        if "127.0.0.1" in url or "169.254.169.254" in url:
            raise ValueError("Private, loopback, or reserved network addresses are not allowed")

    monkeypatch.setattr(auditor, "validate_public_url", check_public)

    def redirect_to_loopback(request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"Location": "http://127.0.0.1/secret"})

    def redirect_to_metadata(request: httpx.Request) -> httpx.Response:
        return httpx.Response(301, headers={"Location": "http://169.254.169.254/latest/meta-data/"})

    async def _run():
        async with _mock_client(redirect_to_loopback) as c1:
            tdmrep = await fetch_tdmrep_file(c1, "https://example.com/", "https://example.com/docs")
        async with _mock_client(redirect_to_metadata) as c2:
            md = await check_markdown_delivery(c2, "https://example.com/docs", "")
        return tdmrep, md

    tdmrep_report, md_report = asyncio.run(_run())
    assert tdmrep_report.found is False
    assert tdmrep_report.error == "Private, loopback, or reserved network addresses are not allowed"
    assert md_report.passed is False
    assert md_report.error == "Private, loopback, or reserved network addresses are not allowed"


def test_run_audit_graceful_404_and_network_errors_and_no_duplicate_robots_fetch(monkeypatch):
    robots_fetches = 0

    async def allow_url(url: str) -> None:
        return None

    async def fake_render(url: str) -> str:
        return "<html><body><main><h1>Docs</h1><p>Content</p></main></body></html>"

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal robots_fetches
        url = str(request.url)
        accept = request.headers.get("accept", "")
        if url == "https://example.com/docs":
            if accept == "text/markdown":
                raise httpx.ConnectError("Connection reset by peer", request=request)
            return httpx.Response(
                200,
                text=(
                    '<html><head><link rel="alternate" type="text/markdown" href="/docs.md" /></head>'
                    "<body><main><h1>Docs</h1><p>Content</p></main></body></html>"
                ),
                headers={"Content-Type": "text/html"},
            )
        if url == "https://example.com/robots.txt":
            robots_fetches += 1
            return httpx.Response(
                200,
                text="User-agent: *\nContent-Signal: search=yes, ai-train=no\nUser-agent: GPTBot\nDisallow: /\n",
            )
        if url == "https://example.com/.well-known/tdmrep.json":
            return httpx.Response(404, text="Not Found")
        return httpx.Response(404, text="Not Found")

    real_async_client = httpx.AsyncClient

    def patched_async_client(*args, **kwargs):
        kwargs["transport"] = httpx.MockTransport(handler)
        return real_async_client(*args, **kwargs)

    monkeypatch.setattr(auditor, "validate_public_url", allow_url)
    monkeypatch.setattr(auditor, "render_html", fake_render)
    monkeypatch.setattr(auditor.httpx, "AsyncClient", patched_async_client)

    report = asyncio.run(run_audit("https://example.com/docs"))
    assert robots_fetches == 1
    assert report.ai_policy.tdmrep_file.found is False
    assert report.ai_policy.tdmrep_file.error == "HTTP 404"
    assert len(report.ai_policy.content_signals) == 1
    assert report.ai_policy.content_signals[0].signals == {"search": "yes", "ai-train": "no"}
    assert report.markdown_delivery.passed is False
    assert report.markdown_delivery.error is not None
    assert "Connection reset" in report.markdown_delivery.error
    assert len(report.markdown_delivery.alternate_links) == 1


def test_api_audit_serializes_ai_policy_and_markdown_delivery(monkeypatch):
    page_html = """
    <html>
      <head>
        <title>Agent Docs</title>
        <meta name="tdm-reservation" content="1" />
        <meta name="tdm-policy" content="https://example.com/tdm-policy.json" />
        <link rel="alternate" type="text/markdown" title="Markdown" href="/docs/index.md" />
      </head>
      <body><main><h1>Agent Docs</h1><p>Structured docs for AI agents.</p></main></body>
    </html>
    """

    async def allow_url(url: str) -> None:
        return None

    async def fake_render(url: str) -> str:
        return page_html

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        accept = request.headers.get("accept", "")
        if url == "https://example.com/docs":
            if accept == "text/markdown":
                return httpx.Response(
                    200,
                    text="# Agent Docs\n\nStructured docs for AI agents.\n",
                    headers={
                        "Content-Type": "text/markdown; charset=utf-8",
                        "Vary": "Accept",
                        "x-markdown-tokens": "12",
                    },
                )
            return httpx.Response(
                200,
                text=page_html,
                headers={
                    "Content-Type": "text/html",
                    "Vary": "Accept",
                    "Content-Signal": "ai-train=no, search=yes, ai-input=yes",
                },
            )
        if url == "https://example.com/robots.txt":
            return httpx.Response(
                200,
                text=(
                    "User-agent: *\nAllow: /\n"
                    "User-agent: GPTBot\nDisallow: /\n"
                    "User-agent: ClaudeBot\nDisallow: /\n"
                ),
            )
        if url == "https://example.com/.well-known/tdmrep.json":
            return httpx.Response(
                200,
                text=json.dumps([{"location": "/docs", "tdm-reservation": 1}]),
                headers={"Content-Type": "application/json"},
            )
        return httpx.Response(404, text="Not Found")

    real_async_client = httpx.AsyncClient

    def patched_async_client(*args, **kwargs):
        kwargs["transport"] = httpx.MockTransport(handler)
        return real_async_client(*args, **kwargs)

    monkeypatch.setattr(auditor, "validate_public_url", allow_url)
    monkeypatch.setattr(auditor, "render_html", fake_render)
    monkeypatch.setattr(auditor.httpx, "AsyncClient", patched_async_client)

    client = TestClient(app)
    response = client.post("/api/audit", json={"url": "https://example.com/docs"})
    assert response.status_code == 200
    payload = response.json()

    assert "ai_policy" in payload
    assert "markdown_delivery" in payload

    ai_policy = payload["ai_policy"]
    assert ai_policy["tdm_reservation"] == "reserved"
    assert ai_policy["tdm_reservation_source"] == "html_meta"
    assert ai_policy["tdm_policy_url"] == "https://example.com/tdm-policy.json"
    assert ai_policy["tdmrep_file"]["found"] is True
    assert ai_policy["tdmrep_file"]["valid"] is True
    assert ai_policy["tdmrep_file"]["matched_location"] == "/docs"
    assert ai_policy["has_policy_declarations"] is True
    assert ai_policy["conflicts"] == []
    assert ai_policy["passed"] is True

    md = payload["markdown_delivery"]
    assert md["serves_markdown"] is True
    assert md["valid_markdown"] is True
    assert md["vary_accept"] is True
    assert md["html_vary_accept"] is True
    assert md["markdown_tokens"] == 12
    assert md["delivery_mode"] == "negotiated"
    assert md["negotiated_passed"] is True
    assert md["alternate_passed"] is False
    assert md["passed"] is True
    assert md["alternate_links"] == [
        {
            "url": "https://example.com/docs/index.md",
            "type": "text/markdown",
            "title": "Markdown",
            "source": "html_link",
        }
    ]
    assert ai_policy["deep_verification_performed"] is False
    assert ai_policy["policy_verifications"] == []
    assert len(ai_policy["effective_policies"]) == len(auditor.AI_AGENT_CATEGORIES)
    assert md["deep_verification_performed"] is False
    assert md["alternate_verifications"] == []
    assert md["parity"] is not None
    assert md["parity"]["passed"] is True
    assert md["parity"]["heading_overlap_ratio"] == 1.0


# ---------------------------------------------------------------------------
# Deterministic per-agent policy reconciliation & PageDirective conflicts
# ---------------------------------------------------------------------------


def test_reconcile_agent_policies_combines_all_standards_and_detects_page_directive_conflicts():
    robots = _make_robots_report(
        found=True,
        search_passed=True,
        training_passed=False,
        blocked_agents={"GPTBot"},
    )
    robots.page_directives = [
        PageDirective(source="x-robots-tag", directive="noindex", target="OAI-SearchBot"),
        PageDirective(source="meta", directive="nosnippet", target=None),
        PageDirective(source="meta", directive="noai", target="ClaudeBot"),
    ]
    report = build_ai_policy_report(
        final_url="https://example.com/article",
        response_headers={
            "Content-Signal": "search=yes, ai-input=yes",
            "TDM-Reservation": "0",
        },
        html="",
        robots_text=(
            "User-agent: *\nContent-Signal: ai-train=no, search=yes\n"
            "User-agent: GPTBot\nDisallow: /\nContent-Signal: ai-train=yes\n"
        ),
        robots_report=robots,
        tdmrep_file=_missing_tdmrep(),
    )

    by_agent = {p.agent: p for p in report.effective_policies}
    assert set(by_agent.keys()) == set(auditor.AI_AGENT_CATEGORIES.keys())

    # GPTBot: blocked in robots.txt -> crawl/search/ai_train/ai_input all blocked despite Content-Signal & TDM=0
    gpt = by_agent["GPTBot"]
    assert gpt.crawl == "blocked"
    assert gpt.search == "blocked"
    assert gpt.ai_train == "blocked"
    assert gpt.ai_input == "blocked"
    assert gpt.conflicts

    # OAI-SearchBot: allowed in robots.txt, but targeted x-robots-tag: noindex + global meta nosnippet
    oai = by_agent["OAI-SearchBot"]
    assert oai.crawl == "allowed"
    assert oai.search == "blocked"
    assert oai.ai_train == "blocked"
    assert oai.ai_input == "blocked"
    assert "page_directive:x-robots-tag" in oai.sources
    assert "page_directive:meta" in oai.sources
    assert oai.conflicts

    # PerplexityBot: allowed in robots.txt, not targeted by OAI-SearchBot noindex,
    # search=yes -> allowed, ai_input blocked by global meta nosnippet, ai_train blocked by robots.txt * ai-train=no
    perp = by_agent["PerplexityBot"]
    assert perp.crawl == "allowed"
    assert perp.search == "allowed"
    assert perp.ai_input == "blocked"
    assert perp.ai_train == "blocked"

    # ClaudeBot: targeted meta noai blocks search/ai_train/ai_input and conflicts with TDM=0 & Content-Signal
    claude = by_agent["ClaudeBot"]
    assert claude.crawl == "allowed"
    assert claude.ai_train == "blocked"
    assert claude.search == "blocked"
    assert claude.ai_input == "blocked"

    # Cross-standard PageDirective conflicts surfaced at report level
    conflict_layers = [tuple(c.layers) for c in report.conflicts]
    assert ("page_directive:x-robots-tag", "content_signal:http_header") in conflict_layers
    assert ("page_directive:meta", "content_signal:http_header") in conflict_layers
    assert ("page_directive:meta", "tdm") in conflict_layers
    assert report.passed is False


def test_reconcile_agent_policies_handles_unknown_robots_and_tdm_reservation():
    policies = reconcile_agent_policies(
        robots_report=None,
        content_signals=[],
        effective_tdm="reserved",
        tdm_reservation_source="tdmrep_json",
    )
    by_agent = {p.agent: p for p in policies}
    assert by_agent["GPTBot"].crawl == "unknown"
    assert by_agent["GPTBot"].search == "unknown"
    assert by_agent["GPTBot"].ai_input == "unknown"
    assert by_agent["GPTBot"].ai_train == "blocked"
    assert "tdm:tdmrep_json" in by_agent["GPTBot"].sources


# ---------------------------------------------------------------------------
# Markdown-to-HTML parity checks
# ---------------------------------------------------------------------------


def test_analyze_markdown_parity_detects_empty_disguised_truncated_and_heading_mismatch():
    html = """
    <html>
      <head><title>API Guide</title></head>
      <body>
        <main>
          <h1>API Guide</h1>
          <p>This guide explains authentication, pagination, rate limits, error handling, webhooks, and SDK setup in detail for production engineering teams building integrations.</p>
          <h2>Authentication</h2>
          <p>Pass your bearer token in the Authorization header for every API request over HTTPS.</p>
          <h2>Rate Limits</h2>
          <p>Standard workspaces receive one thousand requests per minute with retry headers on throttle responses.</p>
        </main>
      </body>
    </html>
    """
    snapshot = build_dom_snapshot(html)
    cs = analyze_content_structure(snapshot)

    good_md = (
        "# API Guide\n\n"
        "This guide explains authentication, pagination, rate limits, error handling, webhooks, and SDK setup in detail for production engineering teams building integrations.\n\n"
        "## Authentication\n\n"
        "Pass your bearer token in the Authorization header for every API request over HTTPS.\n\n"
        "## Rate Limits\n\n"
        "Standard workspaces receive one thousand requests per minute with retry headers on throttle responses.\n"
    )
    good = analyze_markdown_parity(
        good_md,
        cs,
        snapshot.primary_headings,
        source="negotiated",
        source_url="https://example.com/guide",
    )
    assert good.passed is True
    assert good.is_empty is False
    assert good.is_html_disguised is False
    assert good.severely_truncated is False
    assert good.word_count_ratio is not None and good.word_count_ratio >= 0.9
    assert good.heading_overlap_ratio == 1.0
    assert good.missing_headings == []
    assert good.issues == []

    empty = analyze_markdown_parity(
        "   \n\t  ",
        cs,
        snapshot.primary_headings,
        source="negotiated",
        source_url="https://example.com/guide",
    )
    assert empty.passed is False
    assert empty.is_empty is True
    assert empty.markdown_word_count == 0
    assert any("empty" in issue.lower() for issue in empty.issues)

    disguised = analyze_markdown_parity(
        "<!doctype html><html><body><h1>API Guide</h1></body></html>",
        cs,
        snapshot.primary_headings,
        source="negotiated",
        source_url="https://example.com/guide",
    )
    assert disguised.passed is False
    assert disguised.is_html_disguised is True
    assert any("disguised" in issue.lower() for issue in disguised.issues)

    stub = analyze_markdown_parity(
        "# API Guide\n\nComing soon.\n",
        cs,
        snapshot.primary_headings,
        source="negotiated",
        source_url="https://example.com/guide",
    )
    assert stub.passed is False
    assert stub.severely_truncated is True
    assert stub.word_count_ratio is not None and stub.word_count_ratio < 0.35
    assert stub.heading_overlap_ratio is not None and stub.heading_overlap_ratio < 0.5
    assert "Authentication" in stub.missing_headings
    assert any("truncated" in issue.lower() for issue in stub.issues)
    assert any("heading overlap" in issue.lower() for issue in stub.issues)


# ---------------------------------------------------------------------------
# Deep verification: TDM-Policy & Markdown alternates, caps, SSRF, default skip
# ---------------------------------------------------------------------------


def test_verify_tdm_policy_and_alternates_enforces_caps_and_ssrf_and_isolates_errors(monkeypatch):
    async def check_public(url: str) -> None:
        if "127.0.0.1" in url or "169.254.169.254" in url or "localhost" in url:
            raise ValueError("Private, loopback, or reserved network addresses are not allowed")

    monkeypatch.setattr(auditor, "validate_public_url", check_public)

    fetched_urls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        fetched_urls.append(url)
        if url == "https://policy.example.com/ok.json":
            return httpx.Response(
                200,
                text='{"@context": "http://www.w3.org/ns/odrl.jsonld", "uid": "https://policy.example.com/ok.json"}',
                headers={"Content-Type": "application/odrl+json"},
            )
        if url == "https://policy.example.com/redirect-ssrf":
            return httpx.Response(302, headers={"Location": "http://169.254.169.254/latest/meta-data/"})
        if url == "https://policy.example.com/missing.json":
            return httpx.Response(404, text="Not Found")
        if url == "https://cdn.example.com/doc1.md":
            return httpx.Response(
                200,
                text="# Guide\n\nComplete guide content matching the HTML page words closely.\n",
                headers={"Content-Type": "text/markdown; charset=utf-8"},
            )
        if url == "https://cdn.example.com/doc2.md":
            return httpx.Response(301, headers={"Location": "http://127.0.0.1/internal.md"})
        if url == "https://cdn.example.com/doc3.md":
            return httpx.Response(
                200,
                text="<!doctype html><html><body><h1>Oops</h1></body></html>",
                headers={"Content-Type": "text/markdown"},
            )
        return httpx.Response(200, text="# Should not be fetched due to cap")

    html = "<html><body><main><h1>Guide</h1><p>Complete guide content matching the HTML page words closely.</p></main></body></html>"
    snapshot = build_dom_snapshot(html)
    cs = analyze_content_structure(snapshot)

    policy_urls = [
        "https://policy.example.com/ok.json",
        "http://127.0.0.1/private-policy.json",
        "https://policy.example.com/redirect-ssrf",
        "https://policy.example.com/fourth-should-be-capped.json",
    ]
    alt_links = [
        MarkdownAlternateLink(url="https://cdn.example.com/doc1.md", type="text/markdown"),
        MarkdownAlternateLink(url="https://cdn.example.com/doc2.md", type="text/markdown"),
        MarkdownAlternateLink(url="https://cdn.example.com/doc3.md", type="text/markdown"),
        MarkdownAlternateLink(url="https://cdn.example.com/doc4-capped.md", type="text/markdown"),
    ]

    async def _run():
        async with _mock_client(handler) as client:
            pvs = await verify_tdm_policy_urls(client, policy_urls, max_urls=3)
            avs = await verify_markdown_alternates(
                client,
                alt_links,
                cs,
                snapshot.primary_headings,
                max_urls=3,
            )
            return pvs, avs

    pvs, avs = asyncio.run(_run())

    # Capped at 3 URLs each; 4th URL never fetched
    assert len(pvs) == 3
    assert len(avs) == 3
    assert "https://policy.example.com/fourth-should-be-capped.json" not in fetched_urls
    assert "https://cdn.example.com/doc4-capped.md" not in fetched_urls
    # Direct private URL rejected before any HTTP request
    assert "http://127.0.0.1/private-policy.json" not in fetched_urls

    assert pvs[0].reachable is True and pvs[0].passed is True and pvs[0].content_type == "application/odrl+json"
    assert pvs[1].reachable is False and pvs[1].passed is False and "Private, loopback" in (pvs[1].error or "")
    assert pvs[2].reachable is False and pvs[2].passed is False and "Private, loopback" in (pvs[2].error or "")

    assert avs[0].reachable is True and avs[0].passed is True and avs[0].parity is not None and avs[0].parity.passed is True
    assert avs[1].reachable is False and avs[1].passed is False and "Private, loopback" in (avs[1].error or "")
    assert avs[2].reachable is True and avs[2].passed is False and avs[2].parity is not None and avs[2].parity.is_html_disguised is True


def test_default_audit_skips_external_deep_fetches_and_deep_verification_enables_them(monkeypatch):
    page_html = """
    <html>
      <head>
        <title>Agent Handbook</title>
        <meta name="tdm-reservation" content="1" />
        <meta name="tdm-policy" content="https://policy.example.com/tdm.json" />
        <link rel="alternate" type="text/markdown" title="MD" href="https://docs.example.com/handbook.md" />
      </head>
      <body>
        <main>
          <h1>Agent Handbook</h1>
          <p>Structured documentation describing policy reconciliation and Markdown delivery parity for autonomous agents.</p>
          <h2>Policy Rules</h2>
          <p>Always honor robots.txt, page directives, Content-Signal, and W3C TDM declarations.</p>
        </main>
      </body>
    </html>
    """
    alt_md = (
        "# Agent Handbook\n\n"
        "Structured documentation describing policy reconciliation and Markdown delivery parity for autonomous agents.\n\n"
        "## Policy Rules\n\n"
        "Always honor robots.txt, page directives, Content-Signal, and W3C TDM declarations.\n"
    )
    requested_urls: list[str] = []

    async def allow_url(url: str) -> None:
        return None

    async def fake_render(url: str) -> str:
        return page_html

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        requested_urls.append(url)
        accept = request.headers.get("accept", "")
        if url == "https://example.com/handbook":
            if accept == "text/markdown":
                # HTML fallback on negotiation so alternate parity is exercised
                return httpx.Response(200, text=page_html, headers={"Content-Type": "text/html"})
            return httpx.Response(200, text=page_html, headers={"Content-Type": "text/html"})
        if url == "https://example.com/robots.txt":
            return httpx.Response(200, text="User-agent: *\nAllow: /\nUser-agent: GPTBot\nDisallow: /\n")
        if url == "https://policy.example.com/tdm.json":
            return httpx.Response(
                200,
                text='{"@context": "http://www.w3.org/ns/odrl.jsonld"}',
                headers={"Content-Type": "application/ld+json"},
            )
        if url == "https://docs.example.com/handbook.md":
            return httpx.Response(200, text=alt_md, headers={"Content-Type": "text/markdown"})
        return httpx.Response(404, text="Not Found")

    real_async_client = httpx.AsyncClient

    def patched_async_client(*args, **kwargs):
        kwargs["transport"] = httpx.MockTransport(handler)
        return real_async_client(*args, **kwargs)

    monkeypatch.setattr(auditor, "validate_public_url", allow_url)
    monkeypatch.setattr(auditor, "render_html", fake_render)
    monkeypatch.setattr(auditor.httpx, "AsyncClient", patched_async_client)

    client = TestClient(app)

    # 1. Default audit (include_deep_verification omitted / False) MUST NOT fetch external TDM-Policy or alternate URLs
    resp_default = client.post("/api/audit", json={"url": "https://example.com/handbook"})
    assert resp_default.status_code == 200
    data_default = resp_default.json()
    assert "https://policy.example.com/tdm.json" not in requested_urls
    assert "https://docs.example.com/handbook.md" not in requested_urls
    assert data_default["ai_policy"]["deep_verification_performed"] is False
    assert data_default["ai_policy"]["policy_verifications"] == []
    assert data_default["markdown_delivery"]["deep_verification_performed"] is False
    assert data_default["markdown_delivery"]["alternate_verifications"] == []

    # 2. Deep verification enabled fetches both TDM-Policy and alternate Markdown URLs and computes parity
    requested_urls.clear()
    resp_deep = client.post(
        "/api/audit",
        json={"url": "https://example.com/handbook", "include_deep_verification": True},
    )
    assert resp_deep.status_code == 200
    data_deep = resp_deep.json()
    assert "https://policy.example.com/tdm.json" in requested_urls
    assert "https://docs.example.com/handbook.md" in requested_urls

    ai_policy = data_deep["ai_policy"]
    assert ai_policy["deep_verification_performed"] is True
    assert len(ai_policy["policy_verifications"]) == 1
    assert ai_policy["policy_verifications"][0]["reachable"] is True
    assert ai_policy["policy_verifications"][0]["passed"] is True
    assert ai_policy["policy_verifications"][0]["content_type"] == "application/ld+json"

    md = data_deep["markdown_delivery"]
    assert md["deep_verification_performed"] is True
    assert len(md["alternate_verifications"]) == 1
    assert md["alternate_verifications"][0]["reachable"] is True
    assert md["alternate_verifications"][0]["passed"] is True
    assert md["negotiated_passed"] is False
    assert md["alternate_passed"] is True
    assert md["delivery_mode"] == "alternate"
    assert md["passed"] is True
    assert md["parity"] is not None
    assert md["parity"]["source"] == "alternate"
    assert md["parity"]["passed"] is True
    assert md["parity"]["heading_overlap_ratio"] == 1.0


def test_deep_verification_isolates_third_party_failures_and_flags_truncated_negotiated_markdown(monkeypatch):
    page_html = """
    <html>
      <head>
        <title>Engineering Spec</title>
        <meta name="tdm-reservation" content="1" />
        <meta name="tdm-policy" content="https://broken-policy.example.com/tdm.json" />
        <link rel="alternate" type="text/markdown" href="https://broken-cdn.example.com/spec.md" />
      </head>
      <body>
        <main>
          <h1>Engineering Spec</h1>
          <p>This specification details distributed consensus, replication topology, storage compaction, failover procedures, and observability metrics across multi-region clusters.</p>
          <h2>Consensus Protocol</h2>
          <p>Leader election uses randomized timeouts with quorum heartbeats to guarantee safety during network partitions.</p>
          <h2>Storage Engine</h2>
          <p>Write-ahead logging persists mutations before acknowledging clients, followed by background SSTable compaction.</p>
        </main>
      </body>
    </html>
    """

    async def allow_url(url: str) -> None:
        return None

    async def fake_render(url: str) -> str:
        return page_html

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        accept = request.headers.get("accept", "")
        if url == "https://example.com/spec":
            if accept == "text/markdown":
                # Severely truncated negotiated Markdown stub
                return httpx.Response(
                    200,
                    text="# Engineering Spec\n\nStub.\n",
                    headers={"Content-Type": "text/markdown", "Vary": "Accept"},
                )
            return httpx.Response(200, text=page_html, headers={"Content-Type": "text/html"})
        if url == "https://example.com/robots.txt":
            return httpx.Response(200, text="User-agent: *\nAllow: /\nUser-agent: GPTBot\nDisallow: /\n")
        if url == "https://broken-policy.example.com/tdm.json":
            return httpx.Response(503, text="Service Unavailable")
        if url == "https://broken-cdn.example.com/spec.md":
            raise httpx.ConnectError("Connection refused", request=request)
        return httpx.Response(404, text="Not Found")

    real_async_client = httpx.AsyncClient

    def patched_async_client(*args, **kwargs):
        kwargs["transport"] = httpx.MockTransport(handler)
        return real_async_client(*args, **kwargs)

    monkeypatch.setattr(auditor, "validate_public_url", allow_url)
    monkeypatch.setattr(auditor, "render_html", fake_render)
    monkeypatch.setattr(auditor.httpx, "AsyncClient", patched_async_client)

    report = asyncio.run(run_audit("https://example.com/spec", include_deep_verification=True))

    # Overall audit succeeds despite third-party failures
    assert report.final_url == "https://example.com/spec"
    assert report.ai_policy.deep_verification_performed is True
    assert len(report.ai_policy.policy_verifications) == 1
    assert report.ai_policy.policy_verifications[0].reachable is False
    assert report.ai_policy.policy_verifications[0].status_code == 503
    assert report.ai_policy.policy_verifications[0].error == "HTTP 503"
    assert report.ai_policy.passed is False

    # Negotiated Markdown stub is flagged by parity check
    assert report.markdown_delivery.serves_markdown is True
    assert report.markdown_delivery.parity is not None
    assert report.markdown_delivery.parity.severely_truncated is True
    assert report.markdown_delivery.parity.passed is False
    assert report.markdown_delivery.passed is False

    # Alternate Markdown failure is recorded per-item without failing audit
    assert len(report.markdown_delivery.alternate_verifications) == 1
    assert report.markdown_delivery.alternate_verifications[0].reachable is False
    assert "Connection refused" in (report.markdown_delivery.alternate_verifications[0].error or "")


# ---------------------------------------------------------------------------
# IETF Content-Usage, /ai.txt, per-agent conflicts, and unknown dimensions
# ---------------------------------------------------------------------------


def test_content_usage_headers_and_robots_directives_and_malformed():
    from app.ai_policy import (
        parse_content_usage_from_headers,
        parse_content_usage_from_robots,
    )

    headers = httpx.Headers(
        [
            ("Content-Usage", "bots=n, search=y"),
            ("Content-Usage", "train-genai=n, ai-output=y, invalid=maybe, baretoken"),
        ]
    )
    header_directives, header_malformed = parse_content_usage_from_headers(headers)
    assert len(header_directives) == 1
    assert header_directives[0].source == "http_header"
    assert header_directives[0].preferences == {
        "bots": "n",
        "search": "y",
        "train-genai": "n",
        "ai-output": "y",
    }
    assert header_malformed == ["invalid=maybe", "baretoken"]

    robots_txt = (
        "Content-Usage: train-ai=n\n"
        "User-agent: *\n"
        "Content-Usage: train-ai=n, search=y\n"
        "Content-Usage: /docs/ ai-output=y\n"
        "Content-Usage: /admin/ search=n\n"
        "User-agent: GPTBot\n"
        "Content-Usage: bots=n, bad=x\n"
    )
    robots_directives, robots_malformed = parse_content_usage_from_robots(
        robots_txt,
        target_url="https://example.com/docs/guide",
    )
    assert any("Orphan Content-Usage" in item for item in robots_malformed)
    assert "bad=x" in robots_malformed
    # /admin/ directive should not match /docs/guide
    assert all(d.path != "/admin/" for d in robots_directives)

    report = build_ai_policy_report(
        final_url="https://example.com/docs/guide",
        response_headers={"Content-Usage": "bots=n, search=y, ai-output=y"},
        html="",
        robots_text="User-agent: *\nAllow: /\nContent-Usage: train-ai=n, search=y\nUser-agent: GPTBot\nDisallow: /\n",
        robots_report=_make_robots_report(found=True, blocked_agents={"GPTBot"}),
        tdmrep_file=_missing_tdmrep(),
    )
    assert report.has_policy_declarations is True
    assert len(report.content_usage) == 2
    assert report.malformed_content_usage == []
    assert report.conflicts == []
    assert report.passed is True

    by_agent = {p.agent: p for p in report.effective_policies}
    assert by_agent["OAI-SearchBot"].search == "allowed"
    assert by_agent["OAI-SearchBot"].ai_train == "blocked"
    assert by_agent["OAI-SearchBot"].ai_input == "allowed"
    assert "content_usage:http_header" in by_agent["OAI-SearchBot"].sources


def test_ai_txt_parsing_and_effective_policies():
    from app.ai_policy import parse_ai_txt

    ai_txt_body = (
        "# Site AI policy\n"
        "User-agent: *\n"
        "Allow: /docs/\n"
        "Training: no\n"
        "Search: yes\n"
        "User-agent: GPTBot\n"
        "Disallow: /\n"
    )
    ai_txt_report = parse_ai_txt(
        ai_txt_body,
        target_url="https://example.com/docs/guide",
        url="https://example.com/ai.txt",
    )
    assert ai_txt_report.found is True
    assert ai_txt_report.valid is True
    assert ai_txt_report.matched_agents["OAI-SearchBot"] == "allowed"
    assert ai_txt_report.matched_agents["GPTBot"] == "blocked"
    assert ai_txt_report.usage_preferences["*"] == {"ai_train": "blocked", "search": "allowed"}

    report = build_ai_policy_report(
        final_url="https://example.com/docs/guide",
        response_headers={},
        html="",
        robots_text=None,
        robots_report=_make_robots_report(found=False),
        tdmrep_file=_missing_tdmrep(),
        ai_txt_file=ai_txt_report,
    )
    assert report.ai_txt is not None
    assert report.ai_txt.found is True
    assert report.ai_txt.valid is True
    assert report.has_policy_declarations is True
    assert report.passed is True

    by_agent = {p.agent: p for p in report.effective_policies}
    assert by_agent["OAI-SearchBot"].search == "allowed"
    assert by_agent["OAI-SearchBot"].ai_train == "blocked"
    assert by_agent["OAI-SearchBot"].ai_input == "unknown"
    assert "ai.txt" in by_agent["OAI-SearchBot"].sources
    assert by_agent["GPTBot"].ai_train == "blocked"
    assert by_agent["GPTBot"].search == "blocked"

    html_disguised = parse_ai_txt(
        "<!doctype html><html><body>Not found</body></html>",
        target_url="https://example.com/",
        url="https://example.com/ai.txt",
    )
    assert html_disguised.found is True
    assert html_disguised.valid is False
    assert "HTML" in (html_disguised.error or "")


def test_selective_bot_block_and_waf_barrier_do_not_raise_false_conflicts():
    from app.models import WafBarrier

    # 1. Blocking a single training crawler (GPTBot) must NOT conflict with wildcard
    # Content-Signal, Content-Usage, or W3C TDM declarations.
    selective_robots = _make_robots_report(
        found=True,
        search_passed=True,
        training_passed=False,
        blocked_agents={"GPTBot"},
    )
    selective_report = build_ai_policy_report(
        final_url="https://example.com/docs",
        response_headers={
            "Content-Signal": "search=yes, ai-train=yes",
            "Content-Usage": "search=y, train-ai=y",
            "TDM-Reservation": "0",
        },
        html="",
        robots_text="User-agent: *\nAllow: /\nUser-agent: GPTBot\nDisallow: /\n",
        robots_report=selective_robots,
        tdmrep_file=_missing_tdmrep(),
    )
    assert selective_report.conflicts == []
    assert selective_report.passed is True

    # 2. A WAF barrier (causing search_passed=False and training_passed=False even though
    # robots.txt allows all agents) must NOT raise false robots.txt conflicts.
    waf_robots = _make_robots_report(found=True, search_passed=True, training_passed=True)
    waf_robots = waf_robots.model_copy(
        update={
            "passed": False,
            "search_passed": False,
            "training_passed": False,
            "waf_detected": True,
            "waf_barriers": [
                WafBarrier(
                    provider="cloudflare",
                    signal_type="status_code",
                    signal="cf-mitigated",
                    status_code=403,
                )
            ],
        }
    )
    waf_report = build_ai_policy_report(
        final_url="https://example.com/docs",
        response_headers={
            "Content-Signal": "search=yes, ai-train=yes",
            "Content-Usage": "search=y, train-ai=y",
            "TDM-Reservation": "0",
        },
        html="",
        robots_text="User-agent: *\nAllow: /\n",
        robots_report=waf_robots,
        tdmrep_file=_missing_tdmrep(),
    )
    assert waf_report.conflicts == []
    assert waf_report.passed is True


def test_404_robots_without_usage_policy_marks_dimensions_unknown():
    robots_404 = _make_robots_report(found=False, search_passed=True, training_passed=True)
    report = build_ai_policy_report(
        final_url="https://example.com/docs",
        response_headers={},
        html="",
        robots_text=None,
        robots_report=robots_404,
        tdmrep_file=_missing_tdmrep(),
    )
    assert report.has_policy_declarations is False
    assert report.passed is True
    for policy in report.effective_policies:
        assert policy.crawl == "allowed"
        assert policy.search == "unknown"
        assert policy.ai_train == "unknown"
        assert policy.ai_input == "unknown"


def test_max_snippet_zero_blocks_ai_input_and_conflicts_with_permissive_signals():
    robots = _make_robots_report(found=True, search_passed=False, training_passed=True).model_copy(
        update={
            "page_directives": [
                PageDirective(source="x-robots-tag", directive="max-snippet", target=None, value="0"),
            ]
        }
    )
    report = build_ai_policy_report(
        final_url="https://example.com/docs",
        response_headers={"Content-Signal": "search=yes, ai-input=yes"},
        html="",
        robots_text="User-agent: *\nAllow: /\n",
        robots_report=robots,
        tdmrep_file=_missing_tdmrep(),
    )
    assert report.passed is False
    assert any("max-snippet:0" in conflict.message and "ai-input=yes" in conflict.message for conflict in report.conflicts)
    for policy in report.effective_policies:
        assert policy.ai_input == "blocked"
        assert "page_directive:x-robots-tag" in policy.sources


def test_unavailable_after_past_blocks_all_dimensions_and_future_does_not():
    from datetime import datetime, timezone

    fixed_now = datetime(2026, 6, 1, 12, 0, 0, tzinfo=timezone.utc)

    expired_robots = _make_robots_report(found=True, search_passed=False, training_passed=False).model_copy(
        update={
            "page_directives": [
                PageDirective(
                    source="x-robots-tag",
                    directive="unavailable_after",
                    target=None,
                    value="Mon, 25 Jun 2020 15:00:00 GMT",
                ),
            ]
        }
    )
    expired_report = build_ai_policy_report(
        final_url="https://example.com/docs",
        response_headers={
            "Content-Signal": "search=yes, ai-train=yes, ai-input=yes",
            "TDM-Reservation": "0",
        },
        html="",
        robots_text="User-agent: *\nAllow: /\n",
        robots_report=expired_robots,
        tdmrep_file=_missing_tdmrep(),
        now=fixed_now,
    )
    assert expired_report.passed is False
    assert any("unavailable_after" in conflict.message and "search=yes" in conflict.message for conflict in expired_report.conflicts)
    assert any("unavailable_after" in conflict.message and "ai-train=yes" in conflict.message for conflict in expired_report.conflicts)
    assert any("unavailable_after" in conflict.message and "ai-input=yes" in conflict.message for conflict in expired_report.conflicts)
    assert any("unavailable_after" in conflict.message and "TDM-Reservation: 0" in conflict.message for conflict in expired_report.conflicts)
    for policy in expired_report.effective_policies:
        assert policy.search == "blocked"
        assert policy.ai_train == "blocked"
        assert policy.ai_input == "blocked"

    non_blocking_robots = _make_robots_report(found=True, search_passed=True, training_passed=True).model_copy(
        update={
            "page_directives": [
                PageDirective(
                    source="meta",
                    directive="unavailable_after",
                    target=None,
                    value="2026-12-31T23:59:59Z",
                ),
                PageDirective(
                    source="meta",
                    directive="max-snippet",
                    target=None,
                    value="160",
                ),
                PageDirective(
                    source="meta",
                    directive="max-snippet",
                    target=None,
                    value="invalid",
                ),
                PageDirective(
                    source="meta",
                    directive="unavailable_after",
                    target=None,
                    value="not-a-date",
                ),
            ]
        }
    )
    non_blocking_report = build_ai_policy_report(
        final_url="https://example.com/docs",
        response_headers={"Content-Signal": "search=yes, ai-input=yes"},
        html="",
        robots_text="User-agent: *\nAllow: /\n",
        robots_report=non_blocking_robots,
        tdmrep_file=_missing_tdmrep(),
        now=fixed_now,
    )
    assert non_blocking_report.passed is True
    assert non_blocking_report.conflicts == []
    for policy in non_blocking_report.effective_policies:
        assert policy.search == "allowed"
        assert policy.ai_input == "allowed"


# ---------------------------------------------------------------------------
# Dual-mode Markdown delivery, RFC 8288 HTTP Link headers, HTTP 406, & HTML Vary parity
# ---------------------------------------------------------------------------


def test_extract_markdown_alternates_parses_http_link_headers_deduplicates_and_handles_malformed():
    html = """
    <html>
      <head>
        <link rel="alternate" type="text/markdown" href="/docs/guide.md" title="HTML Guide" />
      </head>
    </html>
    """
    headers = httpx.Headers(
        [
            ("Link", '</docs/guide.md>; rel="alternate"; type="text/markdown"; title="Dup Header"'),
            ("Link", '<guide-alt.md>; rel="alternate"; type="text/markdown; charset=utf-8"; title="Header Guide"'),
            ("Link", '<https://cdn.example.com/extra.md>; rel="alternate canonical"; type="text/x-markdown"'),
            ("Link", '</feed.xml>; rel="alternate"; type="application/rss+xml"'),
            ("Link", 'malformed-no-brackets; rel="alternate", <unterminated'),
        ]
    )

    links = extract_markdown_alternates(
        html,
        "https://example.com/docs/guide",
        response_headers=headers,
    )
    assert len(links) == 3
    assert links[0].url == "https://example.com/docs/guide.md"
    assert links[0].source == "html_link"
    assert links[0].title == "HTML Guide"

    assert links[1].url == "https://example.com/docs/guide-alt.md"
    assert links[1].type == "text/markdown"
    assert links[1].title == "Header Guide"
    assert links[1].source == "http_link_header"

    assert links[2].url == "https://cdn.example.com/extra.md"
    assert links[2].type == "text/x-markdown"
    assert links[2].title is None
    assert links[2].source == "http_link_header"


def test_check_markdown_delivery_handles_http_406_as_unsupported_negotiation(monkeypatch):
    async def allow_url(url: str) -> None:
        return None

    monkeypatch.setattr(auditor, "validate_public_url", allow_url)

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers.get("accept") == "text/markdown"
        return httpx.Response(
            406,
            text="Not Acceptable",
            headers={"Content-Type": "text/plain"},
        )

    async def _run():
        async with _mock_client(handler) as client:
            return await check_markdown_delivery(
                client,
                "https://example.com/docs",
                "",
                html_response_headers={"Content-Type": "text/html"},
            )

    report = asyncio.run(_run())
    assert report.status_code == 406
    assert report.serves_markdown is False
    assert report.valid_markdown is False
    assert report.html_vary_accept is False
    assert report.negotiated_passed is False
    assert report.alternate_passed is False
    assert report.delivery_mode == "none"
    assert report.passed is False
    assert report.error is None
    assert len(report.issues) >= 1
    assert any("406" in issue and "negotiation" in issue.lower() for issue in report.issues)


def test_check_markdown_delivery_fails_when_html_omits_vary_accept(monkeypatch):
    async def allow_url(url: str) -> None:
        return None

    monkeypatch.setattr(auditor, "validate_public_url", allow_url)

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            text="# Documentation\n\nValid negotiated Markdown content.\n",
            headers={
                "Content-Type": "text/markdown; charset=utf-8",
                "Vary": "Accept",
            },
        )

    async def _run():
        async with _mock_client(handler) as client:
            return await check_markdown_delivery(
                client,
                "https://example.com/docs",
                "",
                html_response_headers={"Content-Type": "text/html; charset=utf-8"},
            )

    report = asyncio.run(_run())
    assert report.serves_markdown is True
    assert report.valid_markdown is True
    assert report.vary_accept is True
    assert report.html_vary_accept is False
    assert report.negotiated_passed is False
    assert report.delivery_mode == "none"
    assert report.passed is False
    assert any("HTML" in issue and "Vary: Accept" in issue for issue in report.issues)


def test_api_audit_http_link_header_only_and_406_deep_alternate_passes(monkeypatch):
    page_html = """
    <html>
      <head><title>API Guide</title></head>
      <body>
        <main>
          <h1>API Guide</h1>
          <p>Complete API guide explaining authentication, pagination, rate limits, and webhook verification for clients.</p>
          <h2>Authentication</h2>
          <p>Pass a bearer token in the Authorization header on every request to authenticated endpoints.</p>
        </main>
      </body>
    </html>
    """
    alt_md = (
        "# API Guide\n\n"
        "Complete API guide explaining authentication, pagination, rate limits, and webhook verification for clients.\n\n"
        "## Authentication\n\n"
        "Pass a bearer token in the Authorization header on every request to authenticated endpoints.\n"
    )
    requested_urls: list[str] = []

    async def allow_url(url: str) -> None:
        return None

    async def fake_render(url: str) -> str:
        return page_html

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        requested_urls.append(url)
        accept = request.headers.get("accept", "")
        if url == "https://example.com/guide":
            if accept == "text/markdown":
                return httpx.Response(406, text="Not Acceptable", headers={"Content-Type": "text/plain"})
            return httpx.Response(
                200,
                text=page_html,
                headers={
                    "Content-Type": "text/html; charset=utf-8",
                    "Link": '</guide.md>; rel="alternate"; type="text/markdown"; title="Markdown Guide"',
                },
            )
        if url == "https://example.com/guide.md":
            return httpx.Response(200, text=alt_md, headers={"Content-Type": "text/markdown"})
        return httpx.Response(404, text="Not Found")

    real_async_client = httpx.AsyncClient

    def patched_async_client(*args, **kwargs):
        kwargs["transport"] = httpx.MockTransport(handler)
        return real_async_client(*args, **kwargs)

    monkeypatch.setattr(auditor, "validate_public_url", allow_url)
    monkeypatch.setattr(auditor, "render_html", fake_render)
    monkeypatch.setattr(auditor.httpx, "AsyncClient", patched_async_client)

    client = TestClient(app)

    # Standard audit exposes HTTP Link header alternate without fetching it
    resp_std = client.post("/api/audit", json={"url": "https://example.com/guide"})
    assert resp_std.status_code == 200
    std = resp_std.json()
    assert "https://example.com/guide.md" not in requested_urls
    expected_link = {
        "url": "https://example.com/guide.md",
        "type": "text/markdown",
        "title": "Markdown Guide",
        "source": "http_link_header",
    }
    assert std["discovery"]["markdown_alternates"] == [expected_link]
    assert std["markdown_delivery"]["alternate_links"] == [expected_link]
    assert std["markdown_delivery"]["status_code"] == 406
    assert std["markdown_delivery"]["serves_markdown"] is False
    assert std["markdown_delivery"]["error"] is None
    assert std["markdown_delivery"]["negotiated_passed"] is False
    assert std["markdown_delivery"]["alternate_passed"] is False
    assert std["markdown_delivery"]["delivery_mode"] == "none"
    assert std["markdown_delivery"]["passed"] is False

    # Deep audit verifies static alternate and passes in "alternate" mode
    requested_urls.clear()
    resp_deep = client.post(
        "/api/audit",
        json={"url": "https://example.com/guide", "include_deep_verification": True},
    )
    assert resp_deep.status_code == 200
    deep = resp_deep.json()
    assert "https://example.com/guide.md" in requested_urls
    md = deep["markdown_delivery"]
    assert md["status_code"] == 406
    assert md["error"] is None
    assert md["negotiated_passed"] is False
    assert md["alternate_passed"] is True
    assert md["delivery_mode"] == "alternate"
    assert md["passed"] is True


def test_api_audit_dual_mode_both_passes_and_ssrf_blocks_http_link_header_target(monkeypatch):
    page_html = """
    <html>
      <head><title>Dual Mode Docs</title></head>
      <body>
        <main>
          <h1>Dual Mode Docs</h1>
          <p>Documentation available via both HTTP content negotiation and a static Markdown alternate file.</p>
          <h2>Usage</h2>
          <p>Send Accept: text/markdown or fetch the linked Markdown alternate directly.</p>
        </main>
      </body>
    </html>
    """
    md_body = (
        "# Dual Mode Docs\n\n"
        "Documentation available via both HTTP content negotiation and a static Markdown alternate file.\n\n"
        "## Usage\n\n"
        "Send Accept: text/markdown or fetch the linked Markdown alternate directly.\n"
    )

    async def check_public(url: str) -> None:
        if "127.0.0.1" in url:
            raise ValueError("Private, loopback, or reserved network addresses are not allowed")

    async def fake_render(url: str) -> str:
        return page_html

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        accept = request.headers.get("accept", "")
        if url == "https://example.com/dual":
            if accept == "text/markdown":
                return httpx.Response(
                    200,
                    text=md_body,
                    headers={"Content-Type": "text/markdown", "Vary": "Accept"},
                )
            return httpx.Response(
                200,
                text=page_html,
                headers=[
                    ("Content-Type", "text/html"),
                    ("Vary", "Accept"),
                    ("Link", '</dual.md>; rel="alternate"; type="text/markdown"'),
                    ("Link", '<http://127.0.0.1/internal.md>; rel="alternate"; type="text/markdown"'),
                ],
            )
        if url == "https://example.com/dual.md":
            return httpx.Response(200, text=md_body, headers={"Content-Type": "text/markdown"})
        return httpx.Response(404, text="Not Found")

    real_async_client = httpx.AsyncClient

    def patched_async_client(*args, **kwargs):
        kwargs["transport"] = httpx.MockTransport(handler)
        return real_async_client(*args, **kwargs)

    monkeypatch.setattr(auditor, "validate_public_url", check_public)
    monkeypatch.setattr(auditor, "render_html", fake_render)
    monkeypatch.setattr(auditor.httpx, "AsyncClient", patched_async_client)

    client = TestClient(app)
    resp = client.post(
        "/api/audit",
        json={"url": "https://example.com/dual", "include_deep_verification": True},
    )
    assert resp.status_code == 200
    md = resp.json()["markdown_delivery"]
    assert md["vary_accept"] is True
    assert md["html_vary_accept"] is True
    assert md["negotiated_passed"] is True
    assert md["alternate_passed"] is True
    assert md["delivery_mode"] == "both"
    assert md["passed"] is True
    by_url = {av["url"]: av for av in md["alternate_verifications"]}
    assert by_url["https://example.com/dual.md"]["passed"] is True
    assert by_url["http://127.0.0.1/internal.md"]["passed"] is False
    assert "Private, loopback, or reserved" in (by_url["http://127.0.0.1/internal.md"]["error"] or "")


# ---------------------------------------------------------------------------
# RFC 8941 Content-Usage parsing, RFC 9309 group selection, longest-path
# specificity, and unified /ai.txt conflict detection
# ---------------------------------------------------------------------------


def test_parse_content_usage_value_rfc8941_quoted_parameters_and_errors():
    from app.ai_policy import parse_content_usage_value

    # Commas inside quoted-string parameters must not split dictionary members
    prefs, malformed = parse_content_usage_value('train-ai=n;note="a,b", search=y')
    assert prefs == {"train-ai": "n", "search": "y"}
    assert malformed == []

    # Escaped quotes and escaped backslashes inside quoted strings
    prefs_esc, malformed_esc = parse_content_usage_value(
        r'train-ai=n;note="a\"b,c", ai-output=y;path="dir\\"'
    )
    assert prefs_esc == {"train-ai": "n", "ai-output": "y"}
    assert malformed_esc == []

    # Multiple quoted parameters on a single member
    prefs_multi, malformed_multi = parse_content_usage_value(
        'train-ai=n;a="1,2";b="3,4", search=y'
    )
    assert prefs_multi == {"train-ai": "n", "search": "y"}
    assert malformed_multi == []

    # Unclosed quote reports malformed entry and does not accept broken member
    prefs_unclosed, malformed_unclosed = parse_content_usage_value('train-ai=n;note="a,b')
    assert prefs_unclosed == {}
    assert len(malformed_unclosed) == 1

    # Valid member before an unclosed-quote member still parses, broken member is malformed
    prefs_partial, malformed_partial = parse_content_usage_value(
        'search=y, train-ai=n;note="unclosed'
    )
    assert prefs_partial == {"search": "y"}
    assert malformed_partial == ['train-ai=n;note="unclosed']

    # Invalid tokens and quoted bare values still report malformed entries
    prefs_bad, malformed_bad = parse_content_usage_value('train-ai="n", badtoken, search=maybe')
    assert prefs_bad == {}
    assert malformed_bad == ['train-ai="n"', "badtoken", "search=maybe"]

    # End-to-end report with quoted parameter header passes without syntax errors
    report = build_ai_policy_report(
        final_url="https://example.com/docs",
        response_headers={"Content-Usage": 'train-ai=n;note="a,b", search=y'},
        html="",
        robots_text=None,
        robots_report=_make_robots_report(found=False),
        tdmrep_file=_missing_tdmrep(),
    )
    assert report.malformed_content_usage == []
    assert report.passed is True
    by_agent = {p.agent: p for p in report.effective_policies}
    assert by_agent["GPTBot"].ai_train == "blocked"
    assert by_agent["OAI-SearchBot"].search == "allowed"


def test_resolve_agent_content_usage_rfc9309_group_selection_no_wildcard_leakage():
    from app.ai_policy import (
        _resolve_agent_content_usage,
        parse_content_usage_from_robots,
    )

    robots_txt = (
        "User-agent: *\n"
        "Allow: /\n"
        "Content-Usage: train-ai=n\n"
        "User-agent: GPTBot\n"
        "Allow: /\n"
        "Content-Usage: bots=y\n"
    )
    directives, malformed = parse_content_usage_from_robots(
        robots_txt,
        target_url="https://example.com/docs/guide",
    )
    assert malformed == []

    gpt_resolved, gpt_conflicts = _resolve_agent_content_usage("GPTBot", directives)
    assert gpt_conflicts == []
    assert gpt_resolved["ai_train"] == ("y", "content_usage:robots.txt")
    assert gpt_resolved["search"] == ("y", "content_usage:robots.txt")
    assert gpt_resolved["ai_input"] == ("y", "content_usage:robots.txt")

    claude_resolved, claude_conflicts = _resolve_agent_content_usage("ClaudeBot", directives)
    assert claude_conflicts == []
    assert claude_resolved == {"ai_train": ("n", "content_usage:robots.txt")}

    report = build_ai_policy_report(
        final_url="https://example.com/docs/guide",
        response_headers={},
        html="",
        robots_text=robots_txt,
        robots_report=_make_robots_report(found=True),
        tdmrep_file=_missing_tdmrep(),
    )
    by_agent = {p.agent: p for p in report.effective_policies}
    assert by_agent["GPTBot"].ai_train == "allowed"
    assert by_agent["GPTBot"].search == "allowed"
    assert by_agent["GPTBot"].ai_input == "allowed"
    assert by_agent["ClaudeBot"].ai_train == "blocked"


def test_resolve_agent_content_usage_longest_path_specificity():
    from app.ai_policy import (
        _resolve_agent_content_usage,
        parse_content_usage_from_robots,
    )

    # Shorter path declared AFTER longer path: longer matching path must still win
    robots_txt = (
        "User-agent: *\n"
        "Allow: /\n"
        "Content-Usage: /docs/public train-ai=y\n"
        "Content-Usage: /docs train-ai=n\n"
    )
    public_directives, malformed = parse_content_usage_from_robots(
        robots_txt,
        target_url="https://example.com/docs/public/page",
    )
    assert malformed == []
    resolved_public, _ = _resolve_agent_content_usage("GPTBot", public_directives)
    assert resolved_public["ai_train"] == ("y", "content_usage:robots.txt")

    private_directives, _ = parse_content_usage_from_robots(
        robots_txt,
        target_url="https://example.com/docs/private/page",
    )
    resolved_private, _ = _resolve_agent_content_usage("GPTBot", private_directives)
    assert resolved_private["ai_train"] == ("n", "content_usage:robots.txt")

    # Longer path with broader 'bots=y' also overrides shorter path with 'train-ai=n'
    robots_bots_txt = (
        "User-agent: *\n"
        "Allow: /\n"
        "Content-Usage: /docs/public bots=y\n"
        "Content-Usage: /docs train-ai=n\n"
    )
    report = build_ai_policy_report(
        final_url="https://example.com/docs/public/page",
        response_headers={},
        html="",
        robots_text=robots_bots_txt,
        robots_report=_make_robots_report(found=True),
        tdmrep_file=_missing_tdmrep(),
    )
    by_agent = {p.agent: p for p in report.effective_policies}
    assert by_agent["GPTBot"].ai_train == "allowed"
    assert report.conflicts == []
    assert report.passed is True


def test_resolve_agent_content_signals_rfc9309_group_selection_no_wildcard_leakage():
    from app.ai_policy import _resolve_agent_content_signals

    robots_txt = (
        "User-agent: *\n"
        "Content-Signal: ai-train=no, search=yes, ai-input=no\n"
        "User-agent: GPTBot\n"
        "Content-Signal: ai-train=yes\n"
    )
    directives, malformed = parse_content_signals_from_robots(robots_txt)
    assert malformed == []

    # Exact GPTBot group supersedes '*' without inheriting search=yes or ai-input=no
    gpt_resolved, gpt_conflicts = _resolve_agent_content_signals("GPTBot", directives)
    assert gpt_conflicts == []
    assert gpt_resolved == {"ai-train": ("yes", "content_signal:robots.txt")}

    # Agents without an exact group still inherit '*'
    claude_resolved, claude_conflicts = _resolve_agent_content_signals("ClaudeBot", directives)
    assert claude_conflicts == []
    assert claude_resolved == {
        "ai-train": ("no", "content_signal:robots.txt"),
        "search": ("yes", "content_signal:robots.txt"),
        "ai-input": ("no", "content_signal:robots.txt"),
    }


def test_ai_txt_contradictions_surface_report_conflicts_and_fail_passed():
    from app.ai_policy import parse_ai_txt

    # 1. Specific agent: robots.txt allows GPTBot, but /ai.txt blocks GPTBot
    ai_txt_block_gpt = parse_ai_txt(
        "User-agent: GPTBot\nDisallow: /\n",
        target_url="https://example.com/docs",
        url="https://example.com/ai.txt",
    )
    r1 = build_ai_policy_report(
        final_url="https://example.com/docs",
        response_headers={},
        html="",
        robots_text="User-agent: *\nAllow: /\n",
        robots_report=_make_robots_report(found=True),
        tdmrep_file=_missing_tdmrep(),
        ai_txt_file=ai_txt_block_gpt,
    )
    assert r1.passed is False
    assert any(tuple(c.layers) == ("robots.txt", "ai.txt") and "GPTBot" in c.message for c in r1.conflicts)
    assert any("GPTBot" in issue for issue in r1.issues)
    r1_by_agent = {p.agent: p for p in r1.effective_policies}
    assert r1_by_agent["GPTBot"].conflicts

    # 2. Wildcard /ai.txt blocks all while robots.txt allows all -> deduplicated conflicts, passed=False
    ai_txt_block_all = parse_ai_txt(
        "User-agent: *\nDisallow: /\n",
        target_url="https://example.com/docs",
        url="https://example.com/ai.txt",
    )
    r2 = build_ai_policy_report(
        final_url="https://example.com/docs",
        response_headers={},
        html="",
        robots_text="User-agent: *\nAllow: /\n",
        robots_report=_make_robots_report(found=True),
        tdmrep_file=_missing_tdmrep(),
        ai_txt_file=ai_txt_block_all,
    )
    assert r2.passed is False
    assert any(tuple(c.layers) == ("robots.txt", "ai.txt") for c in r2.conflicts)
    # Deduplicated: should not flood issues with 22 per-agent copies
    assert len(r2.conflicts) <= 2

    # 3. /ai.txt contradicts Content-Signal and Content-Usage (wildcard)
    ai_txt_no_train = parse_ai_txt(
        "User-agent: *\nTraining: no\n",
        target_url="https://example.com/docs",
        url="https://example.com/ai.txt",
    )
    r3 = build_ai_policy_report(
        final_url="https://example.com/docs",
        response_headers={
            "Content-Signal": "ai-train=yes",
            "Content-Usage": "train-ai=y",
        },
        html="",
        robots_text=None,
        robots_report=_make_robots_report(found=False),
        tdmrep_file=_missing_tdmrep(),
        ai_txt_file=ai_txt_no_train,
    )
    assert r3.passed is False
    r3_layers = [tuple(c.layers) for c in r3.conflicts]
    assert ("content_signal:http_header", "ai.txt") in r3_layers
    assert ("content_usage:http_header", "ai.txt") in r3_layers
    assert len(r3.conflicts) == 2

    # 4. /ai.txt specific agent usage contradicts W3C TDM reservation
    ai_txt_gpt_allow_train = parse_ai_txt(
        "User-agent: GPTBot\nTraining: yes\n",
        target_url="https://example.com/docs",
        url="https://example.com/ai.txt",
    )
    r4 = build_ai_policy_report(
        final_url="https://example.com/docs",
        response_headers={"TDM-Reservation": "1"},
        html="",
        robots_text=None,
        robots_report=_make_robots_report(found=False),
        tdmrep_file=_missing_tdmrep(),
        ai_txt_file=ai_txt_gpt_allow_train,
    )
    assert r4.passed is False
    assert any(tuple(c.layers) == ("ai.txt", "tdm") and "GPTBot" in c.message for c in r4.conflicts)

    # 5. /ai.txt contradicts page directives (noindex)
    ai_txt_allow_search = parse_ai_txt(
        "User-agent: *\nSearch: yes\n",
        target_url="https://example.com/docs",
        url="https://example.com/ai.txt",
    )
    robots_with_noindex = _make_robots_report(found=False).model_copy(
        update={
            "page_directives": [
                PageDirective(source="meta", directive="noindex", target=None),
            ]
        }
    )
    r5 = build_ai_policy_report(
        final_url="https://example.com/docs",
        response_headers={},
        html="",
        robots_text=None,
        robots_report=robots_with_noindex,
        tdmrep_file=_missing_tdmrep(),
        ai_txt_file=ai_txt_allow_search,
    )
    assert r5.passed is False
    assert any(tuple(c.layers) == ("page_directive:meta", "ai.txt") for c in r5.conflicts)


# ---------------------------------------------------------------------------
# IETF aipref-vocab Content-Usage keys and RSL 1.0 discovery, parsing & conflicts
# ---------------------------------------------------------------------------


def test_ietf_aipref_vocab_content_usage_parsing_and_specificity():
    from app.ai_policy import _content_usage_prefs_to_dimensions, parse_content_usage_value

    # Current IETF aipref-vocab keys pass validation with zero malformed entries
    prefs, malformed = parse_content_usage_value("tdm=n, ai=n, genai=n, search=y")
    assert prefs == {"tdm": "n", "ai": "n", "genai": "n", "search": "y"}
    assert malformed == []

    # Broad tdm=n maps to ai_train and ai_input without setting search
    assert _content_usage_prefs_to_dimensions({"tdm": "n"}) == {
        "ai_train": "n",
        "ai_input": "n",
    }
    # ai=n maps to ai_train and ai_input
    assert _content_usage_prefs_to_dimensions({"ai": "n"}) == {
        "ai_train": "n",
        "ai_input": "n",
    }
    # genai=n, search=y maps search=y, ai_train=n, ai_input=n
    assert _content_usage_prefs_to_dimensions({"genai": "n", "search": "y"}) == {
        "search": "y",
        "ai_train": "n",
        "ai_input": "n",
    }
    # Specificity precedence: genai > ai > tdm > bots, and ai-output > genai
    assert _content_usage_prefs_to_dimensions({"tdm": "n", "ai": "y"}) == {
        "ai_train": "y",
        "ai_input": "y",
    }
    assert _content_usage_prefs_to_dimensions({"ai": "n", "genai": "y"}) == {
        "ai_train": "y",
        "ai_input": "y",
    }
    assert _content_usage_prefs_to_dimensions({"tdm": "n", "ai-output": "y"}) == {
        "ai_train": "n",
        "ai_input": "y",
    }
    # Legacy keys remain backward compatible
    assert _content_usage_prefs_to_dimensions({"bots": "n", "search": "y", "ai-output": "y"}) == {
        "search": "y",
        "ai_train": "n",
        "ai_input": "y",
    }

    # End-to-end AIPolicyReport with IETF keys passes without malformed errors
    report = build_ai_policy_report(
        final_url="https://example.com/article",
        response_headers={"Content-Usage": "genai=n, search=y"},
        html="",
        robots_text="User-agent: *\nAllow: /\n",
        robots_report=_make_robots_report(found=False),
        tdmrep_file=_missing_tdmrep(),
    )
    assert report.malformed_content_usage == []
    assert report.has_policy_declarations is True
    assert report.passed is True
    by_agent = {p.agent: p for p in report.effective_policies}
    assert by_agent["OAI-SearchBot"].search == "allowed"
    assert by_agent["OAI-SearchBot"].ai_train == "blocked"
    assert by_agent["OAI-SearchBot"].ai_input == "blocked"
    assert by_agent["GPTBot"].ai_train == "blocked"


def test_provenance_extracts_rsl_links_separately_from_generic_licenses():
    from app.provenance import extract_provenance, extract_rsl_links

    html = """
    <html lang="en">
      <head>
        <link rel="canonical" href="https://example.com/articles/post" />
        <link rel="license" href="https://creativecommons.org/licenses/by/4.0/" />
        <link rel="license" type="application/rsl+xml" href="/rsl/article.xml" />
      </head>
      <body><p>Body text</p></body>
    </html>
    """
    headers = httpx.Headers(
        [
            ("Link", '<https://example.com/legal/terms>; rel="license"'),
            ("Link", '</rsl/header.xml>; rel="license"; type="application/rsl+xml; charset=utf-8"'),
        ]
    )

    prov = extract_provenance(html, base_url="https://example.com/articles/post", headers=headers)
    assert prov.rsl_license_urls == [
        "https://example.com/rsl/article.xml",
        "https://example.com/rsl/header.xml",
    ]
    assert "https://creativecommons.org/licenses/by/4.0/" in prov.license_urls
    assert "https://example.com/legal/terms" in prov.license_urls
    assert "https://creativecommons.org/licenses/by/4.0/" not in prov.rsl_license_urls

    links = extract_rsl_links(html, headers, base_url="https://example.com/articles/post")
    assert links == [
        ("https://example.com/rsl/article.xml", "html_link"),
        ("https://example.com/rsl/header.xml", "http_link_header"),
    ]


def test_parse_rsl_xml_valid_matching_payments_and_safety_guards():
    from app.ai_policy import parse_rsl_xml

    rsl_xml = """<?xml version="1.0" encoding="UTF-8"?>
    <rsl xmlns="https://rslstandard.org/rsl">
      <content url="/articles/*" server="https://rsl.example.com">
        <license>
          <permits type="usage">search, ai-input</permits>
          <prohibits type="usage">ai-train</prohibits>
          <prohibits type="user">commercial</prohibits>
          <payment type="attribution">
            <standard>https://creativecommons.org/licenses/by/4.0/</standard>
          </payment>
          <payment type="crawl">
            <amount currency="USD">0.01</amount>
          </payment>
        </license>
      </content>
      <content url="/private/*">
        <license>
          <prohibits type="usage">all</prohibits>
        </license>
      </content>
    </rsl>
    """
    doc = parse_rsl_xml(
        rsl_xml,
        "https://example.com/articles/geo-audit",
        "https://example.com/.well-known/rsl.xml",
        source="well_known",
    )
    assert doc.found is True
    assert doc.valid is True
    assert doc.error is None
    assert doc.matched_rule_count == 1
    assert len(doc.content_rules) == 2
    assert doc.content_rules[0].matched is True
    assert doc.content_rules[0].server == "https://rsl.example.com"
    assert doc.content_rules[1].matched is False
    assert doc.permits == {"usage": ["search", "ai-input"]}
    assert doc.prohibits == {"usage": ["ai-train"], "user": ["commercial"]}
    assert len(doc.payments) == 2
    assert doc.payments[0].type == "attribution"
    assert doc.payments[0].standard == "https://creativecommons.org/licenses/by/4.0/"
    assert doc.payments[1].type == "crawl"
    assert doc.payments[1].amount == "0.01"
    assert doc.payments[1].currency == "USD"

    # XXE / DOCTYPE declaration is rejected before parsing
    xxe_xml = (
        '<?xml version="1.0"?>'
        '<!DOCTYPE rsl [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>'
        '<rsl><content url="/"><license><permits type="usage">&xxe;</permits></license></content></rsl>'
    )
    xxe_doc = parse_rsl_xml(xxe_xml, "https://example.com/", "https://example.com/rsl.xml", source="robots_txt")
    assert xxe_doc.valid is False
    assert xxe_doc.error is not None and "DOCTYPE" in xxe_doc.error

    # Malformed XML is rejected cleanly
    bad_doc = parse_rsl_xml("<rsl><content>", "https://example.com/", "https://example.com/rsl.xml", source="html_link")
    assert bad_doc.valid is False
    assert bad_doc.error is not None and "Malformed" in bad_doc.error

    # Oversized XML is rejected cleanly
    oversized = parse_rsl_xml(
        "<rsl>" + ("x" * 200) + "</rsl>",
        "https://example.com/",
        "https://example.com/rsl.xml",
        source="well_known",
        max_bytes=50,
    )
    assert oversized.valid is False
    assert oversized.error is not None and "size limit" in oversized.error

    # Wrong root element is rejected cleanly
    wrong_root = parse_rsl_xml(
        "<urlset><url><loc>https://example.com/</loc></url></urlset>",
        "https://example.com/",
        "https://example.com/rsl.xml",
        source="well_known",
    )
    assert wrong_root.valid is False
    assert wrong_root.error is not None and "Unexpected root" in wrong_root.error


def test_rsl_cross_layer_conflicts_and_missing_well_known_behavior():
    from app.ai_policy import parse_ai_txt, parse_rsl_xml
    from app.models import RSLDocumentReport

    # 1. Missing /.well-known/rsl.xml (404) is NOT a failure or policy declaration
    missing_wk = RSLDocumentReport(
        url="https://example.com/.well-known/rsl.xml",
        source="well_known",
        found=False,
        valid=False,
        error="HTTP 404",
    )
    clean_report = build_ai_policy_report(
        final_url="https://example.com/docs",
        response_headers={},
        html="",
        robots_text=None,
        robots_report=_make_robots_report(found=False),
        tdmrep_file=_missing_tdmrep(),
        rsl_documents=[missing_wk],
    )
    assert clean_report.passed is True
    assert clean_report.has_policy_declarations is False
    assert clean_report.rsl_discovered_urls == []
    assert clean_report.rsl_documents == []

    # 2. Unreachable declared RSL link records validation issue and fails passed
    broken_declared = RSLDocumentReport(
        url="https://example.com/rsl/broken.xml",
        source="html_link",
        found=False,
        valid=False,
        error="HTTP 404",
    )
    broken_report = build_ai_policy_report(
        final_url="https://example.com/docs",
        response_headers={},
        html="",
        robots_text=None,
        robots_report=_make_robots_report(found=False),
        tdmrep_file=_missing_tdmrep(),
        rsl_documents=[broken_declared],
    )
    assert broken_report.passed is False
    assert broken_report.rsl_discovered_urls == ["https://example.com/rsl/broken.xml"]
    assert any(f.code == "ai_policy_invalid_rsl" for f in broken_report.findings)

    # 3. Cross-layer conflicts: RSL prohibits ai-train while robots.txt, Content-Usage,
    # Content-Signal, ai.txt, and W3C TDM allow/do not reserve training
    rsl_prohibit_train = parse_rsl_xml(
        '<rsl><content url="/"><license><prohibits type="usage">ai-train</prohibits></license></content></rsl>',
        "https://example.com/docs",
        "https://example.com/.well-known/rsl.xml",
        source="well_known",
    )
    ai_txt_allow = parse_ai_txt("User-agent: *\nTraining: allow\n", "https://example.com/docs", "https://example.com/ai.txt")
    conflict_report = build_ai_policy_report(
        final_url="https://example.com/docs",
        response_headers={
            "Content-Usage": "tdm=y",
            "Content-Signal": "ai-train=yes",
            "TDM-Reservation": "0",
        },
        html="",
        robots_text="User-agent: *\nAllow: /\n",
        robots_report=_make_robots_report(found=True),
        tdmrep_file=_missing_tdmrep(),
        ai_txt_file=ai_txt_allow,
        rsl_documents=[rsl_prohibit_train],
    )
    assert conflict_report.passed is False
    assert conflict_report.has_policy_declarations is True
    assert conflict_report.rsl_prohibits == {"usage": ["ai-train"]}
    conflict_layer_pairs = {tuple(c.layers) for c in conflict_report.conflicts}
    assert ("robots.txt", "rsl") in conflict_layer_pairs
    assert ("content_usage:http_header", "rsl") in conflict_layer_pairs
    assert ("content_signal:http_header", "rsl") in conflict_layer_pairs
    assert ("ai.txt", "rsl") in conflict_layer_pairs
    assert ("tdm", "rsl") in conflict_layer_pairs

    by_agent = {p.agent: p for p in conflict_report.effective_policies}
    assert by_agent["GPTBot"].ai_train == "blocked"
    assert "rsl" in by_agent["GPTBot"].sources


def test_run_audit_discovers_rsl_across_all_channels_on_html_and_non_html_paths(monkeypatch):
    from app import auditor
    from app.auditor import run_audit

    rsl_robots_xml = (
        '<rsl xmlns="https://rslstandard.org/rsl">'
        '<content url="/"><license>'
        '<permits type="usage">search</permits>'
        '<prohibits type="usage">ai-train</prohibits>'
        '<payment type="attribution"><standard>https://creativecommons.org/licenses/by/4.0/</standard></payment>'
        '</license></content></rsl>'
    )
    rsl_html_xml = (
        '<rsl><content url="/docs/*"><license>'
        '<permits type="usage">ai-input</permits>'
        '</license></content></rsl>'
    )
    rsl_header_xml = (
        '<rsl><content url="/data.json"><license>'
        '<prohibits type="usage">ai-all</prohibits>'
        '</license></content></rsl>'
    )

    page_html = (
        '<html lang="en"><head>'
        '<title>RSL Test</title>'
        '<link rel="canonical" href="https://example.com/docs/guide" />'
        '<link rel="license" type="application/rsl+xml" href="/rsl/page.xml" />'
        '</head><body><main><h1>RSL Test</h1><p>Content with RSL.</p></main></body></html>'
    )

    validated_urls: list[str] = []

    async def track_validate_url(url: str) -> None:
        validated_urls.append(url)
        if "127.0.0.1" in url:
            raise ValueError("Blocked private address")

    async def fake_render(url: str) -> str:
        return page_html

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url == "https://example.com/docs/guide":
            return httpx.Response(
                200,
                text=page_html,
                headers={"Content-Type": "text/html; charset=utf-8", "Content-Usage": "search=y, tdm=n"},
            )
        if url == "https://example.com/data.json":
            return httpx.Response(
                200,
                text='{"hello": "world"}',
                headers={
                    "Content-Type": "application/json",
                    "Link": '</rsl/header.xml>; rel="license"; type="application/rsl+xml"',
                },
            )
        if url == "https://example.com/robots.txt":
            return httpx.Response(
                200,
                text=(
                    "License: https://example.com/rsl/robots.xml\n"
                    "User-agent: *\n"
                    "Allow: /\n"
                ),
            )
        if url == "https://example.com/rsl/robots.xml":
            return httpx.Response(200, text=rsl_robots_xml, headers={"Content-Type": "application/rsl+xml"})
        if url == "https://example.com/rsl/page.xml":
            return httpx.Response(200, text=rsl_html_xml, headers={"Content-Type": "application/rsl+xml"})
        if url == "https://example.com/rsl/header.xml":
            return httpx.Response(200, text=rsl_header_xml, headers={"Content-Type": "application/rsl+xml"})
        return httpx.Response(404, text="Not Found")

    real_async_client = httpx.AsyncClient

    def patched_async_client(*args, **kwargs):
        kwargs["transport"] = httpx.MockTransport(handler)
        return real_async_client(*args, **kwargs)

    monkeypatch.setattr(auditor, "validate_public_url", track_validate_url)
    monkeypatch.setattr(auditor, "render_html", fake_render)
    monkeypatch.setattr(auditor.httpx, "AsyncClient", patched_async_client)

    # HTML path
    html_report = asyncio.run(run_audit("https://example.com/docs/guide"))
    assert html_report.robots.licenses == ["https://example.com/rsl/robots.xml"]
    assert html_report.provenance.rsl_license_urls == ["https://example.com/rsl/page.xml"]
    assert html_report.ai_policy.malformed_content_usage == []
    assert html_report.ai_policy.rsl_discovered_urls == [
        "https://example.com/rsl/robots.xml",
        "https://example.com/rsl/page.xml",
    ]
    assert html_report.ai_policy.rsl_permits == {"usage": ["search", "ai-input"]}
    assert html_report.ai_policy.rsl_prohibits == {"usage": ["ai-train"]}
    assert len(html_report.ai_policy.rsl_payments) == 1
    assert html_report.ai_policy.rsl_payments[0].type == "attribution"
    assert "https://example.com/.well-known/rsl.xml" in validated_urls
    assert "https://example.com/rsl/robots.xml" in validated_urls
    assert "https://example.com/rsl/page.xml" in validated_urls

    # Non-HTML path
    non_html_report = asyncio.run(run_audit("https://example.com/data.json"))
    assert non_html_report.provenance.rsl_license_urls == ["https://example.com/rsl/header.xml"]
    assert non_html_report.ai_policy.rsl_discovered_urls == [
        "https://example.com/rsl/robots.xml",
        "https://example.com/rsl/header.xml",
    ]
    assert "ai-all" in non_html_report.ai_policy.rsl_prohibits.get("usage", [])
    assert "https://example.com/rsl/header.xml" in validated_urls






