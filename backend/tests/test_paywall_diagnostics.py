import asyncio

import httpx
import pytest
from fastapi.testclient import TestClient

from app import auditor
from app.auditor import (
    _extract_payment_headers,
    _parse_www_authenticate_schemes,
    extract_schema,
    run_audit,
)
from app.content_structure import analyze_content_structure
from app.main import app


def _patch_audit_transport(monkeypatch, handler, rendered_html: str | None = None):
    async def allow_url(url: str) -> None:
        return None

    async def fake_render(url: str) -> str:
        return rendered_html if rendered_html is not None else "<html><body><main><p>Rendered</p></main></body></html>"

    real_async_client = httpx.AsyncClient

    def patched_async_client(*args, **kwargs):
        kwargs["transport"] = httpx.MockTransport(handler)
        return real_async_client(*args, **kwargs)

    monkeypatch.setattr(auditor, "validate_public_url", allow_url)
    monkeypatch.setattr(auditor, "render_html", fake_render)
    monkeypatch.setattr(auditor.httpx, "AsyncClient", patched_async_client)


def test_parse_www_authenticate_schemes_handles_single_multiple_and_quoted_params():
    single = httpx.Headers([("WWW-Authenticate", 'Bearer realm="example.com", error="invalid_token"')])
    assert _parse_www_authenticate_schemes(single) == ["Bearer"]

    multi_same_header = httpx.Headers(
        [("WWW-Authenticate", 'Basic realm="Members, VIP", Bearer realm="api", Digest realm="sec", qop="auth, auth-int"')]
    )
    assert _parse_www_authenticate_schemes(multi_same_header) == ["Basic", "Bearer", "Digest"]

    multi_headers = httpx.Headers(
        [
            ("WWW-Authenticate", 'L402 macaroon="abc", invoice="lnbc1..."'),
            ("WWW-Authenticate", 'Bearer realm="paid"'),
            ("WWW-Authenticate", 'bearer realm="duplicate-case"'),
        ]
    )
    assert _parse_www_authenticate_schemes(multi_headers) == ["L402", "Bearer"]

    assert _parse_www_authenticate_schemes({}) == []


def test_extract_payment_headers_captures_deterministic_payment_headers():
    headers = httpx.Headers(
        [
            ("PAYMENT-REQUIRED", "eyJ4NDAyVmVyc2lvbiI6Mn0="),
            ("X-Payment-Required", "0.01 USDC"),
            ("X-Crawl-Price", "0.005 USD"),
            ("Content-Type", "application/json"),
        ]
    )
    extracted = _extract_payment_headers(headers)
    assert extracted == {
        "payment-required": "eyJ4NDAyVmVyc2lvbiI6Mn0=",
        "x-payment-required": "0.01 USDC",
        "x-crawl-price": "0.005 USD",
    }


def test_api_audit_http_401_with_www_authenticate_returns_200_and_gate_metadata(monkeypatch):
    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url == "https://members.example/article":
            return httpx.Response(
                401,
                headers={
                    "Content-Type": "text/html",
                    "WWW-Authenticate": 'Bearer realm="members", Basic realm="legacy"',
                },
                text=(
                    "<html><head><title>Sign In</title><meta name='description' content='Members only'></head>"
                    "<body><main><h1>Sign In Required</h1><p>"
                    + " ".join(f"preview{i}" for i in range(55))
                    + "</p></main></body></html>"
                ),
            )
        if url == "https://members.example/robots.txt":
            return httpx.Response(200, text="User-agent: *\nAllow: /\n")
        if url == "https://members.example/llms.txt":
            return httpx.Response(200, headers={"content-type": "text/markdown"}, text="# Members Example\n\n> Summary\n")
        return httpx.Response(404, text="Not found")

    _patch_audit_transport(monkeypatch, handler)

    client = TestClient(app)
    resp = client.post("/api/audit", json={"url": "https://members.example/article"})
    assert resp.status_code == 200
    payload = resp.json()

    crawl_access = payload["crawl_access"]
    assert crawl_access["final_status_code"] == 401
    assert crawl_access["passed"] is False
    assert crawl_access["access_gate_detected"] is True
    assert crawl_access["access_gate_type"] == "auth_required"
    assert crawl_access["www_authenticate_schemes"] == ["Bearer", "Basic"]
    assert crawl_access["payment_headers"] == {}

    assert payload["robots"]["found"] is True
    assert payload["llms"]["files"][0]["found"] is True

    cs = payload["content_structure"]
    finding_codes = {f["code"] for f in cs["findings"]}
    assert "paywall_truncated_teaser" in finding_codes
    assert cs["score_breakdown"]["chunkability"] == 15


def test_api_audit_http_402_with_payment_required_returns_200_and_gate_metadata(monkeypatch):
    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url == "https://paywall.example/premium":
            return httpx.Response(
                402,
                headers={
                    "Content-Type": "application/json",
                    "PAYMENT-REQUIRED": "x402-v2-token",
                    "WWW-Authenticate": 'L402 macaroon="mac123", invoice="lnbc100"',
                },
                text='{"error": "Payment Required"}',
            )
        if url == "https://paywall.example/robots.txt":
            return httpx.Response(200, text="User-agent: *\nAllow: /\n")
        if url == "https://paywall.example/llms.txt":
            return httpx.Response(200, headers={"content-type": "text/markdown"}, text="# Paywall Example\n\n> Paid API\n")
        return httpx.Response(404, text="Not found")

    _patch_audit_transport(monkeypatch, handler)

    client = TestClient(app)
    resp = client.post("/api/audit", json={"url": "https://paywall.example/premium"})
    assert resp.status_code == 200
    payload = resp.json()

    crawl_access = payload["crawl_access"]
    assert crawl_access["final_status_code"] == 402
    assert crawl_access["passed"] is False
    assert crawl_access["access_gate_detected"] is True
    assert crawl_access["access_gate_type"] == "payment_required"
    assert crawl_access["www_authenticate_schemes"] == ["L402"]
    assert crawl_access["payment_headers"] == {"payment-required": "x402-v2-token"}

    assert payload["robots"]["found"] is True
    assert payload["llms"]["files"][0]["found"] is True


def test_schema_valid_paywall_markup_reports_dom_match_count():
    html = """
    <html>
      <head>
        <title>Metered Story</title>
        <script type="application/ld+json">
        {
          "@context": "https://schema.org",
          "@type": "NewsArticle",
          "headline": "Metered Story",
          "author": {"@type": "Person", "name": "Jane Reporter"},
          "datePublished": "2026-05-01",
          "isAccessibleForFree": false,
          "hasPart": {
            "@type": "WebPageElement",
            "isAccessibleForFree": false,
            "cssSelector": ".paywall-section"
          }
        }
        </script>
      </head>
      <body>
        <main>
          <h1>Metered Story</h1>
          <p class="teaser">Free intro paragraph.</p>
          <div class="paywall-section"><p>Locked section one.</p></div>
          <div class="paywall-section"><p>Locked section two.</p></div>
        </main>
      </body>
    </html>
    """
    report = extract_schema(html, base_url="https://news.example/story")

    assert report.is_accessible_for_free is False
    assert report.paywall_declared is True
    assert report.paywall_has_part_count == 1
    assert report.missing_paywall_selectors == []
    assert report.invalid_paywall_selectors == []
    assert len(report.paywall_selector_checks) == 1
    check = report.paywall_selector_checks[0]
    assert check.css_selector == ".paywall-section"
    assert check.is_accessible_for_free is False
    assert check.valid_syntax is True
    assert check.matched_node_count == 2
    assert check.owner_entity_type == "NewsArticle"
    assert check.error is None
    assert not any("paywall" in issue.lower() or "cssselector" in issue.lower() for issue in report.issues)


def test_schema_paywall_markup_with_id_ref_and_string_false_resolves():
    html = """
    <html>
      <head>
        <title>Graph Paywall</title>
        <script type="application/ld+json">
        {
          "@context": "https://schema.org",
          "@graph": [
            {
              "@type": "Article",
              "@id": "https://news.example/graph#article",
              "headline": "Graph Paywall",
              "author": {"@type": "Person", "name": "Sam Writer"},
              "datePublished": "2026-05-01",
              "isAccessibleForFree": "False",
              "hasPart": {"@id": "https://news.example/graph#locked"}
            },
            {
              "@type": "WebPageElement",
              "@id": "https://news.example/graph#locked",
              "isAccessibleForFree": "False",
              "cssSelector": "#subscriber-only"
            }
          ]
        }
        </script>
      </head>
      <body>
        <article><div id="subscriber-only">Locked content</div></article>
      </body>
    </html>
    """
    report = extract_schema(html, base_url="https://news.example/graph")

    assert report.is_accessible_for_free is False
    assert report.paywall_declared is True
    assert report.paywall_has_part_count == 1
    assert len(report.paywall_selector_checks) == 1
    assert report.paywall_selector_checks[0].css_selector == "#subscriber-only"
    assert report.paywall_selector_checks[0].matched_node_count == 1
    assert report.missing_paywall_selectors == []
    assert report.invalid_paywall_selectors == []


def test_schema_paywall_zero_matching_nodes_records_issue():
    html = """
    <html>
      <head>
        <title>Broken Selector Story</title>
        <script type="application/ld+json">
        {
          "@context": "https://schema.org",
          "@type": "NewsArticle",
          "headline": "Broken Selector Story",
          "author": {"@type": "Person", "name": "Jane Reporter"},
          "datePublished": "2026-05-01",
          "isAccessibleForFree": false,
          "hasPart": {
            "@type": "WebPageElement",
            "isAccessibleForFree": false,
            "cssSelector": ".nonexistent-paywall"
          }
        }
        </script>
      </head>
      <body>
        <main><h1>Broken Selector Story</h1><p>Teaser text only.</p></main>
      </body>
    </html>
    """
    report = extract_schema(html, base_url="https://news.example/broken")

    assert report.is_accessible_for_free is False
    assert report.paywall_declared is True
    assert report.missing_paywall_selectors == [".nonexistent-paywall"]
    assert report.invalid_paywall_selectors == []
    assert len(report.paywall_selector_checks) == 1
    assert report.paywall_selector_checks[0].valid_syntax is True
    assert report.paywall_selector_checks[0].matched_node_count == 0
    assert any(".nonexistent-paywall" in issue and "0 DOM elements" in issue for issue in report.issues)


def test_schema_paywall_invalid_css_selector_syntax_handled_safely():
    html = """
    <html>
      <head>
        <title>Invalid Selector Story</title>
        <script type="application/ld+json">
        {
          "@context": "https://schema.org",
          "@type": "NewsArticle",
          "headline": "Invalid Selector Story",
          "author": {"@type": "Person", "name": "Jane Reporter"},
          "datePublished": "2026-05-01",
          "isAccessibleForFree": false,
          "hasPart": {
            "@type": "WebPageElement",
            "isAccessibleForFree": false,
            "cssSelector": "div[data-paywall="
          }
        }
        </script>
      </head>
      <body>
        <main><h1>Invalid Selector Story</h1><p>Teaser text.</p></main>
      </body>
    </html>
    """
    report = extract_schema(html, base_url="https://news.example/invalid-selector")

    assert report.is_accessible_for_free is False
    assert report.paywall_declared is True
    assert report.invalid_paywall_selectors == ["div[data-paywall="]
    assert len(report.paywall_selector_checks) == 1
    check = report.paywall_selector_checks[0]
    assert check.valid_syntax is False
    assert check.matched_node_count == 0
    assert check.error is not None
    assert any("Invalid paywall cssSelector" in issue for issue in report.issues)


def test_schema_is_accessible_for_free_false_without_has_part_flags_issue():
    html = """
    <html>
      <head>
        <title>Missing HasPart Story</title>
        <script type="application/ld+json">
        {
          "@context": "https://schema.org",
          "@type": "NewsArticle",
          "headline": "Missing HasPart Story",
          "author": {"@type": "Person", "name": "Jane Reporter"},
          "datePublished": "2026-05-01",
          "isAccessibleForFree": false
        }
        </script>
      </head>
      <body>
        <main><h1>Missing HasPart Story</h1><p>Short preview.</p></main>
      </body>
    </html>
    """
    report = extract_schema(html, base_url="https://news.example/missing-haspart")

    assert report.is_accessible_for_free is False
    assert report.paywall_declared is True
    assert report.paywall_has_part_count == 0
    assert any("isAccessibleForFree=false without a valid hasPart WebPageElement" in issue for issue in report.issues)


def test_content_structure_gated_short_teaser_emits_warning_and_withholds_heading_credit():
    teaser_body = " ".join(f"teaser{i}" for i in range(55))
    teaser_html = f"""
    <html>
      <head>
        <title>Short Teaser</title>
        <meta name="description" content="A short metered preview.">
      </head>
      <body>
        <main>
          <h1>Short Teaser</h1>
          <p>{teaser_body}</p>
        </main>
      </body>
    </html>
    """
    open_report = analyze_content_structure(teaser_html, is_gated=False)
    gated_report = analyze_content_structure(teaser_html, is_gated=True)

    assert open_report.score_breakdown["chunkability"] == 30
    assert not any(f.code == "paywall_truncated_teaser" for f in open_report.findings)

    assert gated_report.score_breakdown["chunkability"] == 15
    assert gated_report.chunkability_score == open_report.chunkability_score - 15
    teaser_findings = [f for f in gated_report.findings if f.code == "paywall_truncated_teaser"]
    assert len(teaser_findings) == 1
    assert teaser_findings[0].severity == "warning"
    assert any("truncated teaser" in issue.lower() for issue in gated_report.issues)


def test_content_structure_gated_long_page_does_not_emit_teaser_warning():
    long_body = " ".join(f"word{i}" for i in range(180))
    long_html = f"""
    <html>
      <head>
        <title>Full Article</title>
        <meta name="description" content="Full article with paywall markup on bonus box.">
      </head>
      <body>
        <main>
          <h1>Full Article</h1>
          <h2>Section One</h2>
          <p>{long_body}</p>
          <h2>Section Two</h2>
          <p>{long_body}</p>
        </main>
      </body>
    </html>
    """
    report = analyze_content_structure(long_html, is_gated=True)
    assert report.main_content_word_count >= 300
    assert not any(f.code == "paywall_truncated_teaser" for f in report.findings)


def test_run_audit_soft_paywall_teaser_applies_schema_gating_to_content_structure(monkeypatch):
    teaser_preview = " ".join(f"preview{i}" for i in range(55))
    soft_paywall_html = f"""
    <html>
      <head>
        <title>Soft Paywall Teaser</title>
        <meta name="description" content="Preview of metered article.">
        <script type="application/ld+json">
        {{
          "@context": "https://schema.org",
          "@type": "NewsArticle",
          "headline": "Soft Paywall Teaser",
          "author": {{"@type": "Person", "name": "Alex Editor"}},
          "datePublished": "2026-06-01",
          "isAccessibleForFree": false,
          "hasPart": {{
            "@type": "WebPageElement",
            "isAccessibleForFree": false,
            "cssSelector": ".locked-body"
          }}
        }}
        </script>
      </head>
      <body>
        <main>
          <h1>Soft Paywall Teaser</h1>
          <p>{teaser_preview}</p>
          <div class="locked-body"><p>Subscribe to continue reading.</p></div>
        </main>
      </body>
    </html>
    """

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url == "https://softpaywall.example/story":
            return httpx.Response(200, headers={"content-type": "text/html"}, text=soft_paywall_html)
        if url == "https://softpaywall.example/robots.txt":
            return httpx.Response(200, text="User-agent: *\nAllow: /\n")
        return httpx.Response(404, text="Not found")

    _patch_audit_transport(monkeypatch, handler, rendered_html=soft_paywall_html)

    report = asyncio.run(run_audit("https://softpaywall.example/story"))

    assert report.crawl_access.final_status_code == 200
    assert report.crawl_access.access_gate_detected is False
    assert report.schema_org.is_accessible_for_free is False
    assert report.schema_org.paywall_declared is True
    assert report.schema_org.paywall_selector_checks[0].matched_node_count == 1

    finding_codes = {f.code for f in report.content_structure.findings}
    assert "paywall_truncated_teaser" in finding_codes
    assert report.content_structure.score_breakdown["chunkability"] == 15
