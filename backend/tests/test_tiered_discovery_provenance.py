import asyncio
import gzip
import io
import json
import time
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone

import httpx
from fastapi.testclient import TestClient

from app import auditor, discovery
from app.config import Settings
from app.discovery import check_discovery, scan_sitemap_stream, validate_feed_payload
from app.main import app
from app.provenance import analyze_provenance, verify_provenance_deep


def test_scan_sitemap_stream_uses_iterparse_and_handles_gzip_and_caps(monkeypatch):
    iterparse_calls = 0
    real_iterparse = ET.iterparse

    def spy_iterparse(*args, **kwargs):
        nonlocal iterparse_calls
        iterparse_calls += 1
        return real_iterparse(*args, **kwargs)

    monkeypatch.setattr(discovery.ET, "iterparse", spy_iterparse)

    entries = "\n".join(
        f"<url><loc>https://example.com/posts/{i}</loc><lastmod>2025-05-01</lastmod></url>"
        for i in range(250)
    )
    xml_bytes = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        f'<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">{entries}</urlset>'
    ).encode("utf-8")
    gz_bytes = gzip.compress(xml_bytes)

    res = scan_sitemap_stream(
        io.BytesIO(gz_bytes),
        target_normalized_url="https://example.com/posts/199",
        is_gzip=True,
    )
    assert iterparse_calls == 1
    assert res.valid is True
    assert res.sitemap_type == "urlset"
    assert res.url_count == 250
    assert res.matched_target is True
    assert res.latest_lastmod == "2025-05-01"
    assert res.error is None


def test_scan_sitemap_stream_rejects_gzip_zip_bomb_and_unsafe_xml():
    # Zip bomb: small compressed payload expanding past strict decompressed cap
    repeated_urls = "<url><loc>https://example.com/p</loc></url>" * 4000
    huge_xml = (
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
        f"{repeated_urls}</urlset>"
    ).encode("utf-8")
    gz_bomb = gzip.compress(huge_xml)
    assert len(gz_bomb) < 10_000
    assert len(huge_xml) > 100_000

    bomb_res = scan_sitemap_stream(
        io.BytesIO(gz_bomb),
        max_decompressed_bytes=4096,
        is_gzip=True,
    )
    assert bomb_res.valid is False
    assert bomb_res.error_code == "sitemap_decompressed_size_exceeded"
    assert bomb_res.error is not None and "decompressed size" in bomb_res.error.lower()

    # Unsafe DTD / ENTITY inside gzipped sitemap rejected before parsing
    unsafe_gz = gzip.compress(
        b'<?xml version="1.0"?><!DOCTYPE urlset [<!ENTITY xxe "boom">]>'
        b'<urlset><url><loc>https://example.com/</loc></url></urlset>'
    )
    unsafe_res = scan_sitemap_stream(io.BytesIO(unsafe_gz), is_gzip=True)
    assert unsafe_res.valid is False
    assert unsafe_res.error_code == "sitemap_unsafe_xml"


def test_validate_feed_payload_rss_atom_json_and_errors():
    ok_rss, code, err = validate_feed_payload(
        '<?xml version="1.0"?><rss version="2.0"><channel><title>Blog</title>'
        "<item><title>Post 1</title><link>https://example.com/post-1</link></item>"
        "</channel></rss>",
        "application/rss+xml",
    )
    assert (ok_rss, code, err) == (True, None, None)

    ok_atom, code, err = validate_feed_payload(
        '<?xml version="1.0"?><feed xmlns="http://www.w3.org/2005/Atom"><title>Atom</title>'
        "<entry><title>Entry 1</title><id>tag:example.com,2025:1</id></entry></feed>",
        "application/atom+xml",
    )
    assert (ok_atom, code, err) == (True, None, None)

    ok_json, code, err = validate_feed_payload(
        json.dumps(
            {
                "version": "https://jsonfeed.org/version/1.1",
                "title": "Feed",
                "items": [{"id": "1", "title": "Item 1"}],
            }
        ),
        "application/feed+json",
    )
    assert (ok_json, code, err) == (True, None, None)

    empty_rss, code, err = validate_feed_payload(
        "<rss><channel/></rss>",
        "application/rss+xml",
    )
    assert empty_rss is False
    assert code == "feed_invalid_payload"

    empty_atom, code, err = validate_feed_payload(
        "<feed/>",
        "application/atom+xml",
    )
    assert empty_atom is False
    assert code == "feed_invalid_payload"

    empty_json, code, err = validate_feed_payload(
        json.dumps({"version": "https://jsonfeed.org/version/1.1", "title": "Feed", "items": []}),
        "application/feed+json",
    )
    assert empty_json is False
    assert code == "feed_invalid_payload"

    bad_xml, code, err = validate_feed_payload("<rss><channel><unclosed>", "application/rss+xml")
    assert bad_xml is False
    assert code == "feed_invalid_payload"

    wrong_root, code, err = validate_feed_payload("<html><body>Not a feed</body></html>", "application/rss+xml")
    assert wrong_root is False
    assert code == "feed_invalid_payload"

    unsafe_feed, code, err = validate_feed_payload(
        '<!DOCTYPE rss [<!ENTITY x "y">]><rss version="2.0"></rss>',
        "application/rss+xml",
    )
    assert unsafe_feed is False
    assert code == "feed_unsafe_xml"

    bad_json, code, err = validate_feed_payload(
        json.dumps({"title": "Missing version and items"}),
        "application/feed+json",
    )
    assert bad_json is False
    assert code == "feed_invalid_payload"


def test_standard_mode_provenance_findings_structured_codes():
    future_ts = (datetime.now(timezone.utc) + timedelta(hours=72)).strftime("%Y-%m-%dT%H:%M:%SZ")
    html = f"""
    <html lang="en-US">
      <head>
        <link rel="canonical" href="https://other.example/article" />
        <meta property="og:locale" content="bad_locale!!!" />
        <link rel="alternate" hreflang="es" href="https://example.com/es/article" />
        <meta name="author" content="Admin" />
        <meta property="article:published_time" content="{future_ts}" />
        <meta property="article:modified_time" content="2024-01-01T00:00:00Z" />
      </head>
    </html>
    """
    report, profiles = analyze_provenance(
        html,
        base_url="https://example.com/en/article",
        headers={"Content-Language": "de-DE"},
    )
    codes = {f.code for f in report.findings}
    assert profiles == []
    assert report.passed is False
    assert "canonical_cross_origin_mismatch" in codes
    assert "locale_mismatch" in codes
    assert "og_locale_invalid" in codes
    assert "hreflang_missing_self" in codes
    assert "author_generic_placeholder" in codes
    assert "author_ungrounded" in codes
    assert "dates_inverted" in codes
    assert "date_in_future" in codes


def test_deep_discovery_nested_gzipped_sitemapindex_and_feed_payload_validation():
    async def allow_public(url: str) -> None:
        if "127.0.0.1" in url:
            raise ValueError("Private, loopback, or reserved network addresses are not allowed")

    root_index = (
        '<sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
        "<sitemap><loc>https://example.com/sitemaps/news-index.xml.gz</loc></sitemap>"
        "</sitemapindex>"
    )
    nested_index_gz = gzip.compress(
        (
            '<sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
            "<sitemap><loc>https://example.com/sitemaps/news-2025.xml.gz</loc></sitemap>"
            "</sitemapindex>"
        ).encode("utf-8")
    )
    leaf_urlset_gz = gzip.compress(
        (
            '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
            "<url><loc>https://example.com/news/global-launch</loc><lastmod>2025-11-10</lastmod></url>"
            "</urlset>"
        ).encode("utf-8")
    )

    page_html = """
    <html>
      <head>
        <link rel="alternate" type="application/rss+xml" title="Valid RSS" href="/rss.xml" />
        <link rel="alternate" type="application/feed+json" title="Broken JSON" href="/feed.json" />
        <link rel="alternate" type="application/atom+xml" title="Bad Media" href="/atom.xml" />
      </head>
      <body></body>
    </html>
    """

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url == "https://example.com/sitemap.xml":
            return httpx.Response(200, text=root_index)
        if url == "https://example.com/sitemaps/news-index.xml.gz":
            return httpx.Response(200, content=nested_index_gz, headers={"Content-Type": "application/gzip"})
        if url == "https://example.com/sitemaps/news-2025.xml.gz":
            return httpx.Response(200, content=leaf_urlset_gz, headers={"Content-Type": "application/gzip"})
        if url == "https://example.com/rss.xml":
            return httpx.Response(
                200,
                text='<rss version="2.0"><channel><title>News</title><item><title>Launch</title></item></channel></rss>',
                headers={"Content-Type": "application/rss+xml"},
            )
        if url == "https://example.com/feed.json":
            return httpx.Response(
                200,
                text='{"version": "1.1"}',
                headers={"Content-Type": "application/feed+json"},
            )
        if url == "https://example.com/atom.xml":
            return httpx.Response(
                200,
                text='<feed xmlns="http://www.w3.org/2005/Atom"><title>Atom</title></feed>',
                headers={"Content-Type": "text/html"},
            )
        return httpx.Response(404)

    async def _run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            standard_rep = await check_discovery(
                client,
                "https://example.com/",
                "https://example.com/news/global-launch",
                page_html,
                [],
                depth="standard",
                validate_url=allow_public,
            )
            deep_rep = await check_discovery(
                client,
                "https://example.com/",
                "https://example.com/news/global-launch",
                page_html,
                [],
                depth="deep",
                deadline=time.monotonic() + 5.0,
                validate_url=allow_public,
            )
            return standard_rep, deep_rep

    standard_rep, deep_rep = asyncio.run(_run())

    # Standard mode stops at 1 level of sitemapindex (cannot resolve nested index)
    assert standard_rep.final_url_in_sitemap is None
    assert standard_rep.sitemaps_checked == 2
    assert any(f.code == "feed_unexpected_media_type" for f in standard_rep.findings)
    assert not any(f.code == "feed_invalid_payload" for f in standard_rep.findings)

    # Deep mode traverses root -> nested gzipped index -> leaf gzipped urlset & validates feed bodies
    assert deep_rep.final_url_in_sitemap is True
    assert deep_rep.sitemaps_checked == 3
    assert deep_rep.latest_lastmod == "2025-11-10"
    assert deep_rep.passed is True
    deep_codes = {f.code for f in deep_rep.findings}
    assert "feed_invalid_payload" in deep_codes
    assert "feed_unexpected_media_type" in deep_codes


def test_deep_provenance_reciprocal_hreflang_and_author_profiles():
    fetched_urls: list[str] = []

    async def validate_public(url: str) -> None:
        if "127.0.0.1" in url:
            raise ValueError("Private, loopback, or reserved network addresses are not allowed")

    html = """
    <html lang="en">
      <head>
        <link rel="canonical" href="https://example.com/en/article" />
        <link rel="alternate" hreflang="en" href="https://example.com/en/article" />
        <link rel="alternate" hreflang="fr" href="https://example.com/fr/article" />
        <link rel="alternate" hreflang="de" href="https://example.com/de/article" />
        <link rel="alternate" hreflang="es" href="https://example.com/es/redirect-private" />
        <time datetime="2025-05-01">May 1</time>
        <script type="application/ld+json">
          {
            "@context": "https://schema.org",
            "@type": "Article",
            "author": [
              {"@type": "Person", "name": "Ada", "url": "https://example.com/authors/ada"},
              {"@type": "Person", "name": "Grace", "url": "https://example.com/authors/missing"},
              {"@type": "Person", "name": "Internal", "url": "https://example.com/authors/ssrf"}
            ],
            "datePublished": "2025-05-01"
          }
        </script>
      </head>
    </html>
    """
    base_report, author_profiles = analyze_provenance(html, base_url="https://example.com/en/article")

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        fetched_urls.append(url)
        if url == "https://example.com/fr/article":
            # Valid reciprocal return link
            return httpx.Response(
                200,
                text='<html lang="fr"><head><link rel="alternate" hreflang="en" href="https://example.com/en/article" /></head></html>',
            )
        if url == "https://example.com/de/article":
            # Reachable, but missing reciprocal return link
            return httpx.Response(
                200,
                text='<html lang="de"><head><link rel="alternate" hreflang="de" href="https://example.com/de/article" /></head></html>',
            )
        if url == "https://example.com/es/redirect-private":
            return httpx.Response(302, headers={"Location": "http://127.0.0.1/secret"})
        if url == "https://example.com/authors/ada":
            return httpx.Response(200)
        if url == "https://example.com/authors/missing":
            return httpx.Response(404)
        if url == "https://example.com/authors/ssrf":
            return httpx.Response(302, headers={"Location": "http://127.0.0.1/admin"})
        return httpx.Response(404)

    async def _run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            return await verify_provenance_deep(
                client,
                base_report,
                "https://example.com/en/article",
                author_profiles,
                deadline=time.monotonic() + 5.0,
                validate_url=validate_public,
            )

    deep_report = asyncio.run(_run())
    findings_by_code = {(f.code, f.target) for f in deep_report.findings}

    # FR had reciprocal link -> no finding for FR
    assert all(f.target != "https://example.com/fr/article" for f in deep_report.findings)
    # DE missing reciprocal link
    assert ("hreflang_missing_reciprocal", "https://example.com/de/article") in findings_by_code
    # ES private redirect blocked by SSRF guard
    assert ("hreflang_target_ssrf_blocked", "https://example.com/es/redirect-private") in findings_by_code
    # Ada profile reachable -> no finding
    assert all(f.target != "https://example.com/authors/ada" for f in deep_report.findings)
    # Grace profile 404
    assert ("author_profile_unreachable", "https://example.com/authors/missing") in findings_by_code
    # Internal author redirect blocked by SSRF guard
    assert ("author_profile_ssrf_blocked", "https://example.com/authors/ssrf") in findings_by_code
    assert all("127.0.0.1" not in u for u in fetched_urls)


def test_deep_mode_budget_expiration_returns_partial_results_without_crashing():
    async def allow_all(url: str) -> None:
        return None

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="<urlset><url><loc>https://example.com/</loc></url></urlset>")

    expired_deadline = time.monotonic() - 0.5
    html = (
        '<html lang="en"><head>'
        '<link rel="canonical" href="https://example.com/en" />'
        '<link rel="alternate" hreflang="en" href="https://example.com/en" />'
        '<link rel="alternate" hreflang="fr" href="https://example.com/fr" />'
        '<link rel="alternate" type="application/rss+xml" href="/rss.xml" />'
        '<meta name="author" content="Ada" /><time datetime="2025-05-01"></time>'
        "</head></html>"
    )
    base_prov, profiles = analyze_provenance(html, base_url="https://example.com/en")

    async def _run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            disc = await check_discovery(
                client,
                "https://example.com/",
                "https://example.com/en",
                html,
                [],
                depth="deep",
                deadline=expired_deadline,
                validate_url=allow_all,
            )
            prov = await verify_provenance_deep(
                client,
                base_prov,
                "https://example.com/en",
                profiles,
                deadline=expired_deadline,
                validate_url=allow_all,
            )
            return disc, prov

    disc, prov = asyncio.run(_run())
    assert any(f.code == "discovery_budget_exceeded" for f in disc.findings)
    assert any(f.code == "provenance_deep_budget_exceeded" for f in prov.findings)


def test_api_audit_accepts_default_standard_and_deep_depth_modes(monkeypatch):
    async def allow_url(url: str) -> None:
        return None

    async def fake_render(url: str) -> str:
        return page_html

    page_html = """
    <html lang="en">
      <head>
        <title>News</title>
        <link rel="canonical" href="https://example.com/en/story" />
        <link rel="alternate" hreflang="en" href="https://example.com/en/story" />
        <link rel="alternate" hreflang="es" href="https://example.com/es/story" />
        <link rel="alternate" type="application/rss+xml" title="RSS" href="/rss.xml" />
        <meta name="author" content="Ada Lovelace" />
        <time datetime="2025-05-01">May 1</time>
      </head>
      <body><main><h1>News Story</h1><p>Content here.</p></main></body>
    </html>
    """
    leaf_gz = gzip.compress(
        b'<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
        b"<url><loc>https://example.com/en/story</loc></url></urlset>"
    )
    nested_index = (
        '<sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
        "<sitemap><loc>https://example.com/sitemaps/leaf.xml.gz</loc></sitemap>"
        "</sitemapindex>"
    )
    root_index = (
        '<sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
        "<sitemap><loc>https://example.com/sitemaps/sub-index.xml</loc></sitemap>"
        "</sitemapindex>"
    )

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url == "https://example.com/en/story":
            return httpx.Response(200, text=page_html, headers={"Content-Type": "text/html"})
        if url == "https://example.com/es/story":
            # Missing reciprocal link back to /en/story
            return httpx.Response(200, text='<html lang="es"><head></head></html>')
        if url == "https://example.com/robots.txt":
            return httpx.Response(200, text="User-agent: *\nAllow: /\nSitemap: https://example.com/sitemap.xml\n")
        if url == "https://example.com/sitemap.xml":
            return httpx.Response(200, text=root_index)
        if url == "https://example.com/sitemaps/sub-index.xml":
            return httpx.Response(200, text=nested_index)
        if url == "https://example.com/sitemaps/leaf.xml.gz":
            return httpx.Response(200, content=leaf_gz, headers={"Content-Type": "application/gzip"})
        if url == "https://example.com/rss.xml":
            return httpx.Response(
                200,
                text='<rss version="2.0"><channel><title>Feed</title><item><title>Story</title></item></channel></rss>',
                headers={"Content-Type": "application/rss+xml"},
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

    # 1. Default (omitted depth -> standard)
    resp_default = client.post("/api/audit", json={"url": "https://example.com/en/story"})
    assert resp_default.status_code == 200
    data_default = resp_default.json()
    assert data_default["discovery"]["final_url_in_sitemap"] is None
    assert not any(f["code"] == "hreflang_missing_reciprocal" for f in data_default["provenance"]["findings"])

    # 2. Deep mode traverses nested gzipped sitemap & checks reciprocal hreflang
    resp_deep = client.post("/api/audit", json={"url": "https://example.com/en/story", "depth": "deep"})
    assert resp_deep.status_code == 200
    data_deep = resp_deep.json()
    assert data_deep["discovery"]["final_url_in_sitemap"] is True
    assert data_deep["discovery"]["sitemaps_checked"] == 3
    assert any(f["code"] == "hreflang_missing_reciprocal" for f in data_deep["provenance"]["findings"])

    # 3. Invalid depth rejected by Pydantic validation
    resp_invalid = client.post("/api/audit", json={"url": "https://example.com/en/story", "depth": "ultra"})
    assert resp_invalid.status_code == 422


def test_http_links_parser_rfc8288_and_malformed_bounds():
    from app.http_links import MAX_LINK_ENTRIES, parse_link_header_value, parse_link_headers

    headers = httpx.Headers(
        [
            ("Link", '</en/post>; rel="canonical"'),
            (
                "Link",
                '<https://example.com/rss.xml?a=1,2;b=3>; rel="alternate"; type="application/rss+xml; charset=utf-8"; title="News, \\"Daily\\"; Feed", '
                '</es/post>; rel=alternate; hreflang="es-ES", '
                '<javascript:alert(1)>; rel="license"',
            ),
        ]
    )
    parsed = parse_link_headers(headers, base_url="https://example.com/en/post")
    assert len(parsed) == 3
    assert parsed[0].url == "https://example.com/en/post"
    assert "canonical" in parsed[0].rel
    assert parsed[1].url == "https://example.com/rss.xml?a=1,2;b=3"
    assert parsed[1].type == "application/rss+xml; charset=utf-8"
    assert parsed[1].title == 'News, "Daily"; Feed'
    assert parsed[2].url == "https://example.com/es/post"
    assert parsed[2].hreflang == "es-ES"

    # Mapping[str, str] case-insensitive lookup
    dict_parsed = parse_link_headers(
        {"LINK": '</license>; rel="license"'},
        base_url="https://example.com/page",
    )
    assert len(dict_parsed) == 1
    assert dict_parsed[0].url == "https://example.com/license"
    assert "license" in dict_parsed[0].rel

    # Malformed and oversized headers must not raise and remain bounded
    malformed = parse_link_header_value(
        'not-a-link, <https://example.com/ok>; rel="canonical"; title="unterminated, <https://example.com/never',
        base_url="https://example.com/",
    )
    assert len(malformed) == 1
    assert malformed[0].url == "https://example.com/ok"

    huge = ", ".join(f'<https://example.com/p/{i}>; rel="alternate"' for i in range(500))
    bounded = parse_link_header_value(huge, base_url="https://example.com/")
    assert len(bounded) <= MAX_LINK_ENTRIES


def test_provenance_http_link_canonical_hreflang_and_deep_reciprocal():
    html = """
    <html lang="en">
      <head>
        <meta name="author" content="Ada Lovelace" />
        <meta property="article:published_time" content="2025-05-01" />
      </head>
      <body><p>Header-only canonical and hreflang.</p></body>
    </html>
    """
    headers = httpx.Headers(
        [
            ("Link", '</en/article>; rel="canonical"'),
            ("Link", '</en/article>; rel="alternate"; hreflang="en"'),
            ("Link", '</es/article>; rel="alternate"; hreflang="es"'),
        ]
    )
    report, profiles = analyze_provenance(
        html,
        base_url="https://example.com/en/article",
        headers=headers,
    )
    assert report.passed is True
    assert report.canonical_url == "https://example.com/en/article"
    assert report.canonical_status == "match"
    assert not any(f.code == "canonical_missing" for f in report.findings)
    assert {(h.hreflang, h.url) for h in report.hreflang_links} == {
        ("en", "https://example.com/en/article"),
        ("es", "https://example.com/es/article"),
    }

    async def allow_public(url: str) -> None:
        return None

    def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url) == "https://example.com/es/article":
            # Reciprocal hreflang declared ONLY in HTTP Link header
            return httpx.Response(
                200,
                text='<html lang="es"><head></head><body>Hola</body></html>',
                headers={
                    "Content-Type": "text/html",
                    "Link": '<https://example.com/en/article>; rel="alternate"; hreflang="en"',
                },
            )
        return httpx.Response(404)

    async def _run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            return await verify_provenance_deep(
                client,
                report,
                "https://example.com/en/article",
                profiles,
                validate_url=allow_public,
            )

    deep_report = asyncio.run(_run())
    assert not any(f.code == "hreflang_missing_reciprocal" for f in deep_report.findings)


def test_provenance_duplicate_and_conflicting_canonicals():
    # 1. Duplicate conflicting HTML canonicals
    dup_html = """
    <html lang="en">
      <head>
        <link rel="canonical" href="https://example.com/article-a" />
        <link rel="canonical" href="https://example.com/article-b" />
        <meta name="author" content="Jane Doe" />
        <meta property="article:published_time" content="2025-05-01" />
      </head>
    </html>
    """
    rep_dup, _ = analyze_provenance(dup_html, base_url="https://example.com/article-a")
    assert rep_dup.passed is False
    assert any(f.code == "canonical_conflict" and f.severity == "error" for f in rep_dup.findings)
    assert any("conflicting canonical" in issue.lower() for issue in rep_dup.issues)

    # 2. Mismatch between HTML canonical and HTTP Link canonical
    mismatch_html = """
    <html lang="en">
      <head>
        <link rel="canonical" href="https://example.com/article-a" />
        <meta name="author" content="Jane Doe" />
        <meta property="article:published_time" content="2025-05-01" />
      </head>
    </html>
    """
    rep_mismatch, _ = analyze_provenance(
        mismatch_html,
        base_url="https://example.com/article-a",
        headers={"Link": '<https://example.com/article-other>; rel="canonical"'},
    )
    assert rep_mismatch.passed is False
    assert any(f.code == "canonical_conflict" and f.severity == "error" for f in rep_mismatch.findings)

    # 3. Trailing-slash-equivalent HTML and HTTP Link canonicals should NOT conflict
    rep_equiv, _ = analyze_provenance(
        mismatch_html,
        base_url="https://example.com/article-a",
        headers={"Link": '<https://example.com/article-a/>; rel="canonical"'},
    )
    assert rep_equiv.passed is True
    assert not any(f.code == "canonical_conflict" for f in rep_equiv.findings)


def test_provenance_license_extraction_all_sources():
    html = """
    <html lang="en">
      <head>
        <link rel="canonical" href="https://example.com/licensed-work" />
        <link rel="license" href="https://creativecommons.org/licenses/by/4.0/" />
        <meta name="author" content="Jane Doe" />
        <meta property="article:published_time" content="2025-05-01" />
        <script type="application/ld+json">
          {
            "@context": "https://schema.org",
            "@type": "Article",
            "headline": "Licensed Work",
            "author": {"@type": "Person", "name": "Jane Doe"},
            "datePublished": "2025-05-01",
            "license": {"@type": "CreativeWork", "url": "https://example.com/licenses/jsonld"},
            "acquireLicensePage": "https://example.com/licensing/acquire"
          }
        </script>
      </head>
      <body>
        <a rel="license" href="/terms/content-license">Content License</a>
      </body>
    </html>
    """
    headers = {"Link": '<https://example.com/licenses/http-header>; rel="license"'}
    report, _ = analyze_provenance(
        html,
        base_url="https://example.com/licensed-work",
        headers=headers,
    )
    assert set(report.license_urls) == {
        "https://creativecommons.org/licenses/by/4.0/",
        "https://example.com/terms/content-license",
        "https://example.com/licenses/jsonld",
        "https://example.com/licenses/http-header",
    }
    assert report.acquire_license_urls == ["https://example.com/licensing/acquire"]


def test_discovery_http_link_feeds_and_markdown_alternates():
    sitemap_xml = (
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
        f'<url><loc>https://example.com/docs/intro</loc><lastmod>{datetime.now(timezone.utc).strftime("%Y-%m-%d")}</lastmod></url>'
        "</urlset>"
    )
    headers = httpx.Headers(
        [
            ("Link", '</feeds/main.xml>; rel="alternate"; type="application/rss+xml"; title="Header RSS"'),
            ("Link", '</docs/intro.md>; rel="alternate"; type="text/markdown"; title="Markdown Docs"'),
        ]
    )

    async def allow_public(url: str) -> None:
        return None

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url == "https://example.com/sitemap.xml":
            return httpx.Response(200, text=sitemap_xml)
        if url == "https://example.com/feeds/main.xml":
            return httpx.Response(
                200,
                text='<rss version="2.0"><channel><title>Header RSS</title><item><title>Post</title></item></channel></rss>',
                headers={"Content-Type": "application/rss+xml"},
            )
        return httpx.Response(404)

    async def _run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            return await check_discovery(
                client,
                "https://example.com/",
                "https://example.com/docs/intro",
                "<html><body>No head links</body></html>",
                [],
                response_headers=headers,
                depth="deep",
                validate_url=allow_public,
            )

    report = asyncio.run(_run())
    assert len(report.feeds) == 1
    assert report.feeds[0].url == "https://example.com/feeds/main.xml"
    assert report.feeds[0].title == "Header RSS"
    assert report.feeds[0].reachable is True
    assert len(report.markdown_alternates) == 1
    assert report.markdown_alternates[0].url == "https://example.com/docs/intro.md"
    assert report.markdown_alternates[0].title == "Markdown Docs"


def test_sitemap_lastmod_validation_future_missing_invalid_stale_and_valid():
    future_date = (datetime.now(timezone.utc) + timedelta(days=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
    fresh_date = datetime.now(timezone.utc).strftime("%Y-%m-%d")

    sitemap_future_and_invalid = (
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
        f"<url><loc>https://example.com/a</loc><lastmod>{future_date}</lastmod></url>"
        "<url><loc>https://example.com/b</loc><lastmod>not-a-date</lastmod></url>"
        "</urlset>"
    )
    sitemap_missing = (
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
        "<url><loc>https://example.com/a</loc></url>"
        "</urlset>"
    )
    sitemap_stale = (
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
        "<url><loc>https://example.com/a</loc><lastmod>2020-01-01</lastmod></url>"
        "</urlset>"
    )
    sitemap_valid = (
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
        f"<url><loc>https://example.com/a</loc><lastmod>{fresh_date}</lastmod></url>"
        "</urlset>"
    )

    async def allow_public(url: str) -> None:
        return None

    async def _run_sitemap(xml_body: str):
        def handler(request: httpx.Request) -> httpx.Response:
            if str(request.url) == "https://example.com/sitemap.xml":
                return httpx.Response(200, text=xml_body)
            return httpx.Response(404)

        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            return await check_discovery(
                client,
                "https://example.com/",
                "https://example.com/a",
                "<html><head></head></html>",
                [],
                validate_url=allow_public,
            )

    rep_future = asyncio.run(_run_sitemap(sitemap_future_and_invalid))
    assert rep_future.passed is True
    assert rep_future.future_lastmod_count == 1
    assert rep_future.lastmod_coverage == 0.5
    future_codes = {f.code for f in rep_future.findings}
    assert "sitemap_lastmod_in_future" in future_codes
    assert "sitemap_lastmod_invalid" in future_codes
    assert "sitemap_lastmod_partial" in future_codes

    rep_missing = asyncio.run(_run_sitemap(sitemap_missing))
    assert rep_missing.passed is True
    assert rep_missing.lastmod_coverage == 0.0
    assert any(f.code == "sitemap_lastmod_missing" for f in rep_missing.findings)

    rep_stale = asyncio.run(_run_sitemap(sitemap_stale))
    assert rep_stale.passed is True
    assert rep_stale.lastmod_coverage == 1.0
    assert any(f.code == "sitemap_lastmod_stale" for f in rep_stale.findings)

    rep_valid = asyncio.run(_run_sitemap(sitemap_valid))
    assert rep_valid.passed is True
    assert rep_valid.lastmod_coverage == 1.0
    assert rep_valid.future_lastmod_count == 0
    assert not any(f.code.startswith("sitemap_lastmod_") for f in rep_valid.findings)


def test_provenance_extracts_media_attribution_licensing_and_transcript_signals():
    html = """
    <html lang="en">
      <head>
        <link rel="canonical" href="https://example.com/media-story" />
        <meta name="author" content="Jane Doe" />
        <meta property="article:published_time" content="2025-06-01" />
        <script type="application/ld+json">
        {
          "@context": "https://schema.org",
          "@graph": [
            {
              "@type": "VideoObject",
              "name": "GEO Deep Dive",
              "contentUrl": "https://cdn.example.com/deep-dive.mp4",
              "creditText": "Example Media Studio",
              "copyrightNotice": "Copyright 2025 Example Media",
              "license": "https://creativecommons.org/licenses/by/4.0/",
              "acquireLicensePage": "https://example.com/licensing/video",
              "transcript": "Full spoken transcript of the GEO deep dive.",
              "digitalSourceType": "http://cv.iptc.org/newscodes/digitalsourcetype/digitalCapture"
            }
          ]
        }
        </script>
      </head>
      <body>
        <div itemscope itemtype="https://schema.org/ImageObject">
          <meta itemprop="contentUrl" content="https://cdn.example.com/photo.jpg" />
          <meta itemprop="creditText" content="Photo by Alex Smith" />
          <meta itemprop="copyrightNotice" content="© 2025 Alex Smith" />
          <meta itemprop="digitalSourceType" content="http://cv.iptc.org/newscodes/digitalsourcetype/trainedAlgorithmicMedia" />
        </div>
      </body>
    </html>
    """
    report, _ = analyze_provenance(html, base_url="https://example.com/media-story")
    assert report.passed is True
    assert report.credit_texts == ["Example Media Studio", "Photo by Alex Smith"]
    assert report.copyright_notices == ["Copyright 2025 Example Media", "© 2025 Alex Smith"]
    assert report.license_urls == ["https://creativecommons.org/licenses/by/4.0/"]
    assert report.acquire_license_urls == ["https://example.com/licensing/video"]
    assert report.transcripts == ["Full spoken transcript of the GEO deep dive."]
    assert report.digital_source_types == [
        "http://cv.iptc.org/newscodes/digitalsourcetype/digitalCapture",
        "http://cv.iptc.org/newscodes/digitalsourcetype/trainedAlgorithmicMedia",
    ]
    assert not any(f.code == "media_missing_attribution" for f in report.findings)


def test_provenance_emits_notice_when_primary_media_entity_lacks_attribution():
    html = """
    <html lang="en">
      <head>
        <link rel="canonical" href="https://example.com/unattributed-image" />
        <meta name="author" content="Jane Doe" />
        <meta property="article:published_time" content="2025-06-01" />
        <script type="application/ld+json">
        {
          "@context": "https://schema.org",
          "@type": "ImageObject",
          "@id": "https://example.com/unattributed-image#hero",
          "contentUrl": "https://cdn.example.com/hero.png"
        }
        </script>
      </head>
    </html>
    """
    report, _ = analyze_provenance(html, base_url="https://example.com/unattributed-image")
    notices = [f for f in report.findings if f.code == "media_missing_attribution"]
    assert len(notices) == 1
    assert notices[0].severity == "info"
    assert "ImageObject" in notices[0].message


def test_cross_script_and_forward_ref_id_author_resolution():
    # 1. Cross-script @id: Article in block 1 references Person @id in block 2
    cross_script_html = """
    <html lang="en">
      <head>
        <link rel="canonical" href="https://example.com/cross-script" />
        <script type="application/ld+json">
        {
          "@context": "https://schema.org",
          "@type": "Article",
          "headline": "Cross-Script Author Resolution",
          "author": {"@id": "https://example.com/#ada"},
          "datePublished": "2025-05-01"
        }
        </script>
        <script type="application/ld+json">
        {
          "@context": "https://schema.org",
          "@type": "Person",
          "@id": "https://example.com/#ada",
          "name": "Ada Lovelace",
          "url": "https://example.com/authors/ada",
          "sameAs": "https://www.wikidata.org/wiki/Q7259"
        }
        </script>
      </head>
    </html>
    """
    report, profile_urls = analyze_provenance(
        cross_script_html,
        base_url="https://example.com/cross-script",
    )
    assert report.passed is True
    assert report.authors == ["Ada Lovelace"]
    assert report.grounded_authors == ["Ada Lovelace"]
    assert "https://example.com/authors/ada" in profile_urls
    assert "https://www.wikidata.org/wiki/Q7259" in profile_urls
    assert report.same_as == ["https://www.wikidata.org/wiki/Q7259"]
    assert report.authoritative_same_as == ["https://www.wikidata.org/wiki/Q7259"]
    assert report.same_as_authorities == ["wikidata"]

    # 2. Forward-reference @id stub in Article.author before full Person in @graph
    forward_ref_html = """
    <html lang="en">
      <head>
        <link rel="canonical" href="https://example.com/forward-ref" />
        <script type="application/ld+json">
        {
          "@context": "https://schema.org",
          "@graph": [
            {
              "@type": "Article",
              "headline": "Forward Reference Article",
              "author": {"@id": "https://example.com/#grace"},
              "datePublished": "2025-05-02"
            },
            {
              "@type": "Person",
              "@id": "https://example.com/#grace",
              "name": "Grace Hopper",
              "url": "https://example.com/authors/grace",
              "sameAs": ["https://www.wikidata.org/wiki/Q11641"]
            }
          ]
        }
        </script>
      </head>
    </html>
    """
    fwd_report, fwd_profiles = analyze_provenance(
        forward_ref_html,
        base_url="https://example.com/forward-ref",
    )
    assert fwd_report.authors == ["Grace Hopper"]
    assert fwd_report.grounded_authors == ["Grace Hopper"]
    assert "https://example.com/authors/grace" in fwd_profiles
    assert "https://www.wikidata.org/wiki/Q11641" in fwd_profiles
    assert fwd_report.same_as == ["https://www.wikidata.org/wiki/Q11641"]

    # 3. Bare #author fragment with no defining node must fail author grounding and emit finding
    bare_fragment_html = """
    <html lang="en">
      <head>
        <link rel="canonical" href="https://example.com/bare-fragment" />
        <script type="application/ld+json">
        {
          "@context": "https://schema.org",
          "@type": "Article",
          "headline": "Bare Fragment Author",
          "author": {"@id": "#author"},
          "datePublished": "2025-05-03"
        }
        </script>
      </head>
    </html>
    """
    bare_report, bare_profiles = analyze_provenance(
        bare_fragment_html,
        base_url="https://example.com/bare-fragment",
    )
    assert bare_report.grounded_authors == []
    assert bare_profiles == []
    assert any(
        f.code == "author_unresolved_fragment" and f.target == "#author"
        for f in bare_report.findings
    )

    # 4. Bare #author fragment resolved in another script block to a grounded Person passes
    resolved_fragment_html = """
    <html lang="en">
      <head>
        <link rel="canonical" href="https://example.com/resolved-fragment" />
        <script type="application/ld+json">
        {
          "@context": "https://schema.org",
          "@type": "Article",
          "headline": "Resolved Fragment Author",
          "author": {"@id": "#author"},
          "datePublished": "2025-05-04"
        }
        </script>
        <script type="application/ld+json">
        {
          "@context": "https://schema.org",
          "@type": "Person",
          "@id": "#author",
          "name": "Barbara Liskov",
          "url": "https://example.com/authors/barbara"
        }
        </script>
      </head>
    </html>
    """
    res_report, res_profiles = analyze_provenance(
        resolved_fragment_html,
        base_url="https://example.com/resolved-fragment",
    )
    assert res_report.authors == ["Barbara Liskov"]
    assert res_report.grounded_authors == ["Barbara Liskov"]
    assert "https://example.com/authors/barbara" in res_profiles
    assert not any(f.code == "author_unresolved_fragment" for f in res_report.findings)


def test_deep_provenance_probes_same_as_with_ssrf_cap_and_budget():
    fetched_urls: list[str] = []

    async def validate_public(url: str) -> None:
        if "127.0.0.1" in url:
            raise ValueError("Private, loopback, or reserved network addresses are not allowed")

    html = """
    <html lang="en">
      <head>
        <link rel="canonical" href="https://example.com/org" />
        <script type="application/ld+json">
        {
          "@context": "https://schema.org",
          "@type": "Organization",
          "name": "Acme Corp",
          "url": "https://example.com/",
          "sameAs": [
            "https://www.wikidata.org/wiki/Q42",
            "https://en.wikipedia.org/wiki/Broken_Page",
            "https://github.com/ssrf-redirect",
            "https://www.linkedin.com/company/capped-out"
          ]
        }
        </script>
      </head>
    </html>
    """
    base_report, author_profiles = analyze_provenance(html, base_url="https://example.com/org")

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        fetched_urls.append(url)
        if url == "https://www.wikidata.org/wiki/Q42":
            return httpx.Response(200)
        if url == "https://en.wikipedia.org/wiki/Broken_Page":
            return httpx.Response(404)
        if url == "https://github.com/ssrf-redirect":
            return httpx.Response(302, headers={"Location": "http://127.0.0.1/internal"})
        return httpx.Response(200)

    cfg = Settings(deep_max_same_as_checks=3)

    async def _run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            return await verify_provenance_deep(
                client,
                base_report,
                "https://example.com/org",
                author_profiles,
                deadline=time.monotonic() + 5.0,
                config=cfg,
                validate_url=validate_public,
            )

    deep_report = asyncio.run(_run())
    findings_by_code = {(f.code, f.target) for f in deep_report.findings}
    assert ("same_as_unreachable", "https://en.wikipedia.org/wiki/Broken_Page") in findings_by_code
    assert ("same_as_ssrf_blocked", "https://github.com/ssrf-redirect") in findings_by_code
    assert any(f.code == "same_as_checks_capped" for f in deep_report.findings)
    assert "https://www.linkedin.com/company/capped-out" not in fetched_urls
    assert all("127.0.0.1" not in u for u in fetched_urls)

    links_by_url = {link.url: link for link in deep_report.same_as_links}
    assert links_by_url["https://www.wikidata.org/wiki/Q42"].reachable is True
    assert links_by_url["https://www.wikidata.org/wiki/Q42"].status_code == 200
    assert links_by_url["https://en.wikipedia.org/wiki/Broken_Page"].reachable is False
    assert links_by_url["https://en.wikipedia.org/wiki/Broken_Page"].status_code == 404
    assert links_by_url["https://github.com/ssrf-redirect"].reachable is False
    assert links_by_url["https://www.linkedin.com/company/capped-out"].reachable is None

    # Expired budget stops cleanly without probing sameAs
    fetched_expired: list[str] = []

    def handler_expired(request: httpx.Request) -> httpx.Response:
        fetched_expired.append(str(request.url))
        return httpx.Response(200)

    async def _run_expired():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler_expired)) as client:
            return await verify_provenance_deep(
                client,
                base_report,
                "https://example.com/org",
                author_profiles,
                deadline=time.monotonic() - 1.0,
                config=cfg,
                validate_url=validate_public,
            )

    expired_report = asyncio.run(_run_expired())
    assert fetched_expired == []
    assert any(f.code == "provenance_deep_budget_exceeded" for f in expired_report.findings)



