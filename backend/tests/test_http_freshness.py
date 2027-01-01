import asyncio
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from fastapi.testclient import TestClient

from app import auditor
from app.discovery import check_discovery, has_vary_accept
from app.http_freshness import (
    build_http_freshness_report,
    compare_freshness_timestamps,
    extract_backoff_headers,
    parse_cache_control,
    parse_etag,
    parse_expires,
    parse_rate_limit_headers,
    parse_retry_after,
    parse_vary,
    probe_conditional_revalidation,
)
from app.main import app


def _mock_client(handler):
    return httpx.AsyncClient(
        transport=httpx.MockTransport(handler),
        follow_redirects=False,
        headers={"User-Agent": auditor.settings.user_agent},
    )


def test_parse_cache_control_directives_and_multi_headers():
    headers = httpx.Headers(
        [
            ("Cache-Control", "public, max-age=3600, s-maxage=7200, stale-while-revalidate=60"),
            ("Cache-Control", 'must-revalidate, no-cache="Set-Cookie"'),
        ]
    )
    cc = parse_cache_control(headers)
    assert cc.public is True
    assert cc.private is False
    assert cc.max_age == 3600
    assert cc.s_maxage == 7200
    assert cc.stale_while_revalidate == 60
    assert cc.must_revalidate is True
    assert cc.no_cache is True
    assert cc.no_store is False
    assert cc.raw is not None and "max-age=3600" in cc.raw

    private_cc = parse_cache_control({"Cache-Control": "private, no-store, max-age=invalid"})
    assert private_cc.private is True
    assert private_cc.no_store is True
    assert private_cc.max_age is None


def test_parse_etag_expires_age_and_vary_warnings():
    strong_etag, strong_weak = parse_etag({"ETag": '"v1-abc"'})
    assert strong_etag == '"v1-abc"'
    assert strong_weak is False

    weak_etag, is_weak = parse_etag({"ETag": 'W/"v2-def"'})
    assert weak_etag == 'W/"v2-def"'
    assert is_weak is True

    exp_raw, exp_utc = parse_expires({"Expires": "Wed, 21 Oct 2026 07:28:00 GMT"})
    assert exp_raw == "Wed, 21 Oct 2026 07:28:00 GMT"
    assert exp_utc == "2026-10-21T07:28:00Z"

    zero_raw, zero_utc = parse_expires({"Expires": "0"})
    assert zero_raw == "0"
    assert zero_utc is None

    vary_headers = httpx.Headers(
        [
            ("Vary", "Accept-Encoding, Accept"),
            ("Vary", "User-Agent, accept"),
        ]
    )
    tokens, vary_accept, vary_ua, vary_star = parse_vary(vary_headers)
    assert tokens == ["Accept-Encoding", "Accept", "User-Agent"]
    assert vary_accept is True
    assert vary_ua is True
    assert vary_star is False
    # Existing has_vary_accept helper remains preserved
    assert has_vary_accept(vary_headers) is True

    report_ua = build_http_freshness_report(
        status_code=200,
        response_headers={
            "Cache-Control": "public, max-age=600",
            "ETag": 'W/"abc"',
            "Age": "45",
            "Vary": "Accept, User-Agent",
        },
    )
    assert report_ua.age_seconds == 45
    assert report_ua.etag_weak is True
    assert report_ua.vary_accept is True
    assert report_ua.vary_user_agent is True
    assert report_ua.vary_wildcard is False
    assert report_ua.passed is False
    assert any(f.code == "vary_user_agent" and f.severity == "warning" for f in report_ua.findings)

    report_star = build_http_freshness_report(
        status_code=200,
        response_headers={"Vary": "*"},
    )
    assert report_star.vary_wildcard is True
    assert report_star.passed is False
    assert any(f.code == "vary_wildcard" and f.severity == "warning" for f in report_star.findings)


def test_conditional_probe_304_vs_200_skip_timeout_and_ssrf():
    seen_headers: list[dict[str, str]] = []

    def handler_304(request: httpx.Request) -> httpx.Response:
        seen_headers.append(dict(request.headers))
        return httpx.Response(304)

    def handler_200(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="<html>Full body</html>")

    def handler_timeout(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("probe timed out", request=request)

    async def allow_url(url: str) -> None:
        return None

    async def block_ssrf(url: str) -> None:
        raise ValueError("Blocked private IP")

    async def _run():
        base_headers = {
            "ETag": '"etag-123"',
            "Last-Modified": "Mon, 02 Jun 2025 12:00:00 GMT",
        }
        async with _mock_client(handler_304) as c304:
            probe_304 = await probe_conditional_revalidation(
                c304,
                "https://example.com/page",
                initial_status_code=200,
                response_headers=base_headers,
                validate_url=allow_url,
            )
            probe_skip_status = await probe_conditional_revalidation(
                c304,
                "https://example.com/page",
                initial_status_code=503,
                response_headers=base_headers,
                validate_url=allow_url,
            )
            probe_skip_validators = await probe_conditional_revalidation(
                c304,
                "https://example.com/page",
                initial_status_code=200,
                response_headers={"Cache-Control": "public, max-age=60"},
                validate_url=allow_url,
            )
            probe_ssrf = await probe_conditional_revalidation(
                c304,
                "http://127.0.0.1/internal",
                initial_status_code=200,
                response_headers=base_headers,
                validate_url=block_ssrf,
            )
        async with _mock_client(handler_200) as c200:
            probe_200 = await probe_conditional_revalidation(
                c200,
                "https://example.com/page",
                initial_status_code=200,
                response_headers=base_headers,
                validate_url=allow_url,
            )
        async with _mock_client(handler_timeout) as ctimeout:
            probe_timeout = await probe_conditional_revalidation(
                ctimeout,
                "https://example.com/page",
                initial_status_code=200,
                response_headers=base_headers,
                validate_url=allow_url,
            )
        return probe_304, probe_200, probe_skip_status, probe_skip_validators, probe_ssrf, probe_timeout

    probe_304, probe_200, probe_skip_status, probe_skip_validators, probe_ssrf, probe_timeout = asyncio.run(_run())

    assert probe_304.attempted is True
    assert probe_304.status_code == 304
    assert probe_304.revalidation_supported is True
    assert probe_304.sent_if_none_match == '"etag-123"'
    assert probe_304.sent_if_modified_since == "Mon, 02 Jun 2025 12:00:00 GMT"
    assert len(seen_headers) == 1
    assert seen_headers[0]["if-none-match"] == '"etag-123"'
    assert seen_headers[0]["if-modified-since"] == "Mon, 02 Jun 2025 12:00:00 GMT"

    assert probe_200.attempted is True
    assert probe_200.status_code == 200
    assert probe_200.revalidation_supported is False

    assert probe_skip_status.attempted is False
    assert probe_skip_status.revalidation_supported is None

    assert probe_skip_validators.attempted is False
    assert probe_skip_validators.revalidation_supported is None

    assert probe_ssrf.attempted is False
    assert probe_ssrf.error == "Blocked private IP"

    assert probe_timeout.attempted is True
    assert probe_timeout.timed_out is True
    assert probe_timeout.revalidation_supported is None
    assert probe_timeout.error is not None


def test_compare_freshness_timestamps_drift_detection_and_threshold():
    # Within 24h default threshold
    pairs_ok, drift_ok, max_ok, findings_ok = compare_freshness_timestamps(
        http_last_modified="2025-06-02T12:00:00Z",
        structured_modified_date="2025-06-02T06:00:00Z",
        sitemap_lastmod="2025-06-02T18:00:00Z",
        drift_threshold_hours=24.0,
    )
    assert len(pairs_ok) == 3
    assert drift_ok is False
    assert max_ok == 12.0
    assert findings_ok == []

    # Exceeding 24h threshold
    pairs_bad, drift_bad, max_bad, findings_bad = compare_freshness_timestamps(
        http_last_modified="2025-06-05T12:00:00Z",
        structured_modified_date="2025-06-01T12:00:00Z",
        sitemap_lastmod="2025-06-05T10:00:00Z",
        drift_threshold_hours=24.0,
    )
    assert drift_bad is True
    assert max_bad == 96.0
    assert len(findings_bad) == 2
    assert all(f.code == "freshness_timestamp_drift" and f.severity == "warning" for f in findings_bad)
    assert any(
        "http_last_modified" in f.message and "structured_modified_date" in f.message and "96.0" in f.message
        for f in findings_bad
    )
    assert any(
        "structured_modified_date" in f.message and "sitemap_lastmod" in f.message
        for f in findings_bad
    )


def test_discovery_captures_target_lastmod_regardless_of_element_order():
    sitemap_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
        "<url>"
        "<loc>https://example.com/other</loc>"
        "<lastmod>2025-06-10T00:00:00Z</lastmod>"
        "</url>"
        "<url>"
        "<lastmod>2025-06-01T08:30:00Z</lastmod>"
        "<loc>https://example.com/article</loc>"
        "</url>"
        "</urlset>"
    )

    def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url) == "https://example.com/sitemap.xml":
            return httpx.Response(200, headers={"content-type": "application/xml"}, text=sitemap_xml)
        return httpx.Response(404)

    async def _run():
        async with _mock_client(handler) as client:
            return await check_discovery(
                client,
                "https://example.com/",
                "https://example.com/article",
                "<html></html>",
                ["https://example.com/sitemap.xml"],
                validate_url=lambda _u: asyncio.sleep(0),
            )

    report = asyncio.run(_run())
    assert report.final_url_in_sitemap is True
    assert report.latest_lastmod == "2025-06-10T00:00:00Z"
    assert report.target_lastmod == "2025-06-01T08:30:00Z"


def test_backoff_header_parsing_delta_http_date_and_ratelimit_variants():
    now = datetime(2025, 6, 1, 12, 0, 0, tzinfo=timezone.utc)

    raw_int, secs_int = parse_retry_after({"Retry-After": "120"}, now=now)
    assert raw_int == "120"
    assert secs_int == 120

    future_dt = now + timedelta(seconds=95)
    http_date = future_dt.strftime("%a, %d %b %Y %H:%M:%S GMT")
    raw_date, secs_date = parse_retry_after({"Retry-After": http_date}, now=now)
    assert raw_date == http_date
    assert secs_date == 95

    rl_headers, rl_info = parse_rate_limit_headers(
        {
            "RateLimit": 'limit=100, remaining=0, reset=45',
            "RateLimit-Policy": "100;w=60",
            "X-RateLimit-Limit": "100",
            "X-RateLimit-Remaining": "0",
            "X-RateLimit-Reset": str(int(now.timestamp()) + 45),
        },
        now=now,
    )
    assert rl_info is not None
    assert rl_info.limit == 100
    assert rl_info.remaining == 0
    assert rl_info.reset_seconds == 45
    assert rl_info.policy == "100;w=60"
    assert "ratelimit" in rl_headers and "x-ratelimit-reset" in rl_headers

    # Non-backoff status (200) does not populate backoff fields
    ra_raw, ra_secs, rlh, rli = extract_backoff_headers(
        {"Retry-After": "60", "X-RateLimit-Remaining": "5"},
        status_code=200,
    )
    assert ra_raw is None
    assert ra_secs is None
    assert rlh == {}
    assert rli is None


def test_api_audit_generic_503_and_429_return_200_with_backoff_diagnostics(monkeypatch):
    async def allow_url(url: str) -> None:
        return None

    async def fake_render(url: str) -> str:
        return "<html><body>Unavailable</body></html>"

    def make_handler(status_code: int, headers: dict[str, str]):
        def handler(request: httpx.Request) -> httpx.Response:
            url = str(request.url)
            if url == "https://backoff.example/page":
                return httpx.Response(status_code, headers=headers, text="Temporarily unavailable")
            if url == "https://backoff.example/robots.txt":
                return httpx.Response(200, text="User-agent: *\nAllow: /\n")
            return httpx.Response(404, text="Not found")

        return handler

    real_async_client = httpx.AsyncClient
    monkeypatch.setattr(auditor, "validate_public_url", allow_url)
    monkeypatch.setattr(auditor, "render_html", fake_render)

    # 1. Generic HTTP 503 without WAF markers -> HTTP 200 with structured backoff diagnostics
    def patched_503(*args, **kwargs):
        kwargs["transport"] = httpx.MockTransport(
            make_handler(
                503,
                {
                    "Retry-After": "90",
                    "RateLimit-Limit": "60",
                    "RateLimit-Remaining": "0",
                    "RateLimit-Reset": "30",
                    "Server": "nginx",
                },
            )
        )
        return real_async_client(*args, **kwargs)

    monkeypatch.setattr(auditor.httpx, "AsyncClient", patched_503)
    client = TestClient(app)
    resp_503 = client.post("/api/audit", json={"url": "https://backoff.example/page"})
    assert resp_503.status_code == 200
    payload_503 = resp_503.json()
    ca_503 = payload_503["crawl_access"]
    assert ca_503["passed"] is False
    assert ca_503["final_status_code"] == 503
    assert ca_503["retry_after_raw"] == "90"
    assert ca_503["retry_after_seconds"] == 90
    assert ca_503["rate_limit_headers"]["ratelimit-limit"] == "60"
    assert ca_503["rate_limit"]["limit"] == 60
    assert ca_503["rate_limit"]["remaining"] == 0
    assert ca_503["rate_limit"]["reset_seconds"] == 30
    assert any(b["signal"] == "http-503:service-unavailable" for b in ca_503["waf_barriers"])
    assert payload_503["http_freshness"]["conditional_probe"]["attempted"] is False

    # 2. HTTP 429 -> preserves rate-limited barrier + populates Retry-After and X-RateLimit-*
    def patched_429(*args, **kwargs):
        kwargs["transport"] = httpx.MockTransport(
            make_handler(
                429,
                {
                    "Retry-After": "45",
                    "X-RateLimit-Limit": "100",
                    "X-RateLimit-Remaining": "0",
                    "X-RateLimit-Reset": "45",
                },
            )
        )
        return real_async_client(*args, **kwargs)

    monkeypatch.setattr(auditor.httpx, "AsyncClient", patched_429)
    resp_429 = client.post("/api/audit", json={"url": "https://backoff.example/page"})
    assert resp_429.status_code == 200
    ca_429 = resp_429.json()["crawl_access"]
    assert ca_429["passed"] is False
    assert ca_429["final_status_code"] == 429
    assert ca_429["retry_after_raw"] == "45"
    assert ca_429["retry_after_seconds"] == 45
    assert ca_429["rate_limit"]["limit"] == 100
    assert ca_429["rate_limit"]["remaining"] == 0
    assert ca_429["rate_limit"]["reset_seconds"] == 45
    assert any(b["signal"] == "http-429:rate-limited" for b in ca_429["waf_barriers"])


def test_api_audit_http_freshness_304_probe_and_multisource_drift(monkeypatch):
    page_html = """
    <html lang="en">
      <head>
        <title>Freshness Test</title>
        <link rel="canonical" href="https://fresh.example/guide" />
        <script type="application/ld+json">
          {
            "@context": "https://schema.org",
            "@type": "Article",
            "headline": "Freshness Test",
            "datePublished": "2025-05-01T00:00:00Z",
            "dateModified": "2025-06-01T00:00:00Z"
          }
        </script>
      </head>
      <body><main><h1>Freshness Test</h1><p>Testing HTTP freshness, conditional 304 revalidation, and timestamp drift.</p></main></body>
    </html>
    """
    sitemap_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
        "<url>"
        "<loc>https://fresh.example/guide</loc>"
        "<lastmod>2025-06-03T12:00:00Z</lastmod>"
        "</url>"
        "</urlset>"
    )
    conditional_requests: list[dict[str, str]] = []

    async def allow_url(url: str) -> None:
        return None

    async def fake_render(url: str) -> str:
        return page_html

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url == "https://fresh.example/guide":
            if request.headers.get("if-none-match") or request.headers.get("if-modified-since"):
                conditional_requests.append(dict(request.headers))
                return httpx.Response(304)
            return httpx.Response(
                200,
                text=page_html,
                headers={
                    "Content-Type": "text/html; charset=utf-8",
                    "Cache-Control": "public, max-age=1800, stale-while-revalidate=120",
                    "ETag": '"guide-v42"',
                    "Last-Modified": "Thu, 05 Jun 2025 00:00:00 GMT",
                    "Expires": "Fri, 06 Jun 2025 00:00:00 GMT",
                    "Age": "120",
                    "Vary": "Accept-Encoding, Accept",
                },
            )
        if url == "https://fresh.example/robots.txt":
            return httpx.Response(200, text="User-agent: *\nAllow: /\nSitemap: https://fresh.example/sitemap.xml\n")
        if url == "https://fresh.example/sitemap.xml":
            return httpx.Response(200, headers={"content-type": "application/xml"}, text=sitemap_xml)
        return httpx.Response(404, text="Not found")

    real_async_client = httpx.AsyncClient

    def patched_async_client(*args, **kwargs):
        kwargs["transport"] = httpx.MockTransport(handler)
        return real_async_client(*args, **kwargs)

    monkeypatch.setattr(auditor, "validate_public_url", allow_url)
    monkeypatch.setattr(auditor, "render_html", fake_render)
    monkeypatch.setattr(auditor.httpx, "AsyncClient", patched_async_client)

    client = TestClient(app)
    resp = client.post("/api/audit", json={"url": "https://fresh.example/guide"})
    assert resp.status_code == 200
    payload = resp.json()

    # Exactly 1 conditional GET probe sent
    assert len(conditional_requests) == 1
    assert conditional_requests[0]["if-none-match"] == '"guide-v42"'
    assert conditional_requests[0]["if-modified-since"] == "Thu, 05 Jun 2025 00:00:00 GMT"

    freshness = payload["http_freshness"]
    assert freshness["status_code"] == 200
    assert freshness["cache_control"]["public"] is True
    assert freshness["cache_control"]["max_age"] == 1800
    assert freshness["cache_control"]["stale_while_revalidate"] == 120
    assert freshness["etag"] == '"guide-v42"'
    assert freshness["etag_weak"] is False
    assert freshness["expires_utc"] == "2025-06-06T00:00:00Z"
    assert freshness["age_seconds"] == 120
    assert freshness["vary_accept"] is True
    assert freshness["vary_user_agent"] is False
    assert freshness["vary_wildcard"] is False
    assert freshness["revalidation_supported"] is True
    assert freshness["conditional_probe"]["status_code"] == 304
    assert freshness["last_modified"] == "2025-06-05T00:00:00Z"
    assert freshness["structured_modified_date"] == "2025-06-01T00:00:00Z"
    assert freshness["sitemap_lastmod"] == "2025-06-03T12:00:00Z"
    assert freshness["drift_detected"] is True
    assert freshness["max_drift_hours"] == 96.0
    assert any(f["code"] == "freshness_timestamp_drift" for f in freshness["findings"])
    assert payload["discovery"]["target_lastmod"] == "2025-06-03T12:00:00Z"
