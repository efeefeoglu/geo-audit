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
        '<?xml version="1.0"?><rss version="2.0"><channel><title>Blog</title></channel></rss>',
        "application/rss+xml",
    )
    assert (ok_rss, code, err) == (True, None, None)

    ok_atom, code, err = validate_feed_payload(
        '<?xml version="1.0"?><feed xmlns="http://www.w3.org/2005/Atom"><title>Atom</title></feed>',
        "application/atom+xml",
    )
    assert (ok_atom, code, err) == (True, None, None)

    ok_json, code, err = validate_feed_payload(
        json.dumps({"version": "https://jsonfeed.org/version/1.1", "title": "Feed", "items": []}),
        "application/feed+json",
    )
    assert (ok_json, code, err) == (True, None, None)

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
                text='<rss version="2.0"><channel><title>News</title></channel></rss>',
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
                text='<rss version="2.0"><channel><title>Feed</title></channel></rss>',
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
