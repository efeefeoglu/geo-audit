import asyncio
import gzip
import io

import httpx

from app.config import Settings
from app.discovery import check_discovery, scan_sitemap_stream


async def _allow_all(url: str) -> None:
    return None


class _ChunkedAsyncStream(httpx.AsyncByteStream):
    """Streaming byte response so response.is_stream_consumed is False."""

    def __init__(self, chunks: list[bytes]) -> None:
        self._chunks = chunks
        self.chunks_yielded = 0

    async def __aiter__(self):
        for chunk in self._chunks:
            self.chunks_yielded += 1
            yield chunk


def _build_urlset(urls: list[str], *, extra_ns: str = "") -> bytes:
    body = "".join(f"<url><loc>{u}</loc></url>" for u in urls)
    return (
        f'<?xml version="1.0" encoding="UTF-8"?>'
        f'<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"{extra_ns}>{body}</urlset>'
    ).encode("utf-8")


def test_pass_gating_fails_when_final_url_absent_and_passes_when_truncated():
    sitemap_xml = _build_urlset(["https://example.com/a", "https://example.com/b"])

    def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url) == "https://example.com/sitemap.xml":
            return httpx.Response(200, content=sitemap_xml)
        return httpx.Response(404)

    async def _run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            missing_rep = await check_discovery(
                client,
                "https://example.com/",
                "https://example.com/not-in-sitemap",
                "<html><head></head></html>",
                [],
                validate_url=_allow_all,
            )
            present_rep = await check_discovery(
                client,
                "https://example.com/",
                "https://example.com/a",
                "<html><head></head></html>",
                [],
                validate_url=_allow_all,
            )
            return missing_rep, present_rep

    missing_rep, present_rep = asyncio.run(_run())
    assert missing_rep.sitemap_valid is True
    assert missing_rep.final_url_in_sitemap is False
    assert missing_rep.passed is False
    assert any(f.code == "sitemap_url_not_found" for f in missing_rep.findings)

    assert present_rep.sitemap_valid is True
    assert present_rep.final_url_in_sitemap is True
    assert present_rep.passed is True


def test_valid_12mib_sitemap_truncates_with_warning_and_passes():
    # Build a valid >12 MiB urlset (~12.4 MiB) with <50,000 entries
    pad = "x" * 1000
    entry = f"<url><loc>https://example.com/p/{pad}</loc></url>".encode("utf-8")
    header = b'<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
    footer = b"</urlset>"
    # ~12,200 entries * ~1,045 bytes ≈ 12.7 MiB
    chunks = [header] + [entry * 500 for _ in range(25)] + [footer]
    total_size = sum(len(c) for c in chunks)
    assert 12 * 1024 * 1024 <= total_size <= 50 * 1024 * 1024

    def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url) == "https://example.com/sitemap.xml":
            return httpx.Response(
                200,
                stream=_ChunkedAsyncStream(chunks),
                headers={"Content-Type": "application/xml"},
            )
        return httpx.Response(404)

    async def _run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            return await check_discovery(
                client,
                "https://example.com/",
                "https://example.com/not-in-first-10mib",
                "<html><head></head></html>",
                [],
                validate_url=_allow_all,
            )

    rep = asyncio.run(_run())
    assert rep.sitemap_valid is True
    assert rep.sitemap_truncated is True
    assert rep.final_url_in_sitemap is None
    assert rep.url_count > 0
    assert rep.passed is True
    codes = {f.code for f in rep.findings}
    assert "sitemap_scan_budget_exceeded" in codes
    assert "sitemap_decompressed_size_exceeded" not in codes
    assert any(f.code == "sitemap_scan_budget_exceeded" and f.severity == "warning" for f in rep.findings)


def test_gzipped_12mib_sitemap_truncates_with_warning_and_passes():
    pad = "g" * 1000
    entry = f"<url><loc>https://example.com/gz/{pad}</loc></url>".encode("utf-8")
    raw_xml = (
        b'<?xml version="1.0" encoding="UTF-8"?>'
        b'<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
        + entry * 12_500
        + b"</urlset>"
    )
    assert 12 * 1024 * 1024 <= len(raw_xml) <= 50 * 1024 * 1024
    gz_payload = gzip.compress(raw_xml, compresslevel=1)

    res = scan_sitemap_stream(
        io.BytesIO(gz_payload),
        sitemap_url="https://example.com/sitemap.xml.gz",
        is_gzip=True,
    )
    assert res.valid is True
    assert res.truncated is True
    assert res.sitemap_type == "urlset"
    assert res.url_count > 0
    assert res.error is None


def test_content_length_above_50mib_rejected_immediately():
    stream_body = _ChunkedAsyncStream([b"<urlset><url><loc>https://example.com/</loc></url></urlset>"])

    def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url) == "https://example.com/sitemap.xml":
            return httpx.Response(
                200,
                stream=stream_body,
                headers={"Content-Length": str(52_428_800 + 1)},
            )
        return httpx.Response(404)

    async def _run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            return await check_discovery(
                client,
                "https://example.com/",
                "https://example.com/",
                "<html><head></head></html>",
                [],
                validate_url=_allow_all,
            )

    rep = asyncio.run(_run())
    assert rep.sitemap_found is True
    assert rep.sitemap_valid is False
    assert rep.passed is False
    assert stream_body.chunks_yielded == 0
    assert any(
        f.code == "sitemap_decompressed_size_exceeded" and f.severity == "error"
        for f in rep.findings
    )


def test_decompressed_stream_above_50mib_protocol_limit_fails():
    # Small scan budget (4 KiB) and 16 KiB protocol ceiling on a 20 KiB gzipped stream
    entry = b"<url><loc>https://example.com/page</loc></url>"
    xml_20k = (
        b'<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
        + entry * 500
        + b"</urlset>"
    )
    assert len(xml_20k) > 16_384
    gz_20k = gzip.compress(xml_20k)

    def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url) == "https://example.com/sitemap.xml.gz":
            return httpx.Response(
                200,
                content=gz_20k,
                headers={"Content-Type": "application/gzip"},
            )
        return httpx.Response(404)

    async def _run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            return await check_discovery(
                client,
                "https://example.com/",
                "https://example.com/page",
                "<html><head></head></html>",
                ["https://example.com/sitemap.xml.gz"],
                config=Settings(
                    max_sitemap_decompressed_bytes=4_096,
                    max_sitemap_protocol_bytes=16_384,
                ),
                validate_url=_allow_all,
            )

    rep = asyncio.run(_run())
    assert rep.sitemap_valid is False
    assert rep.passed is False
    assert any(
        f.code == "sitemap_decompressed_size_exceeded" and f.severity == "error"
        for f in rep.findings
    )


def test_malformed_xml_before_truncation_still_fails():
    # Malformed XML near the start of a stream that exceeds scan budget
    bad_xml = (
        b'<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
        b"<url><loc>https://example.com/ok</loc></broken>"
        + (b"<!-- padding -->" * 1000)
        + b"</urlset>"
    )
    res = scan_sitemap_stream(
        io.BytesIO(bad_xml),
        max_decompressed_bytes=4_096,
        max_protocol_bytes=64_000,
    )
    assert res.valid is False
    assert res.error_code == "sitemap_parse_error"


def test_entry_limit_50000_enforced_for_urlset_and_sitemapindex():
    # 50,000 entries passes
    urlset_50k = (
        b'<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
        + (b"<url><loc>https://example.com/u</loc></url>" * 50_000)
        + b"</urlset>"
    )
    ok_res = scan_sitemap_stream(
        io.BytesIO(urlset_50k),
        sitemap_url="https://example.com/sitemap.xml",
    )
    assert ok_res.valid is True
    assert ok_res.url_count == 50_000

    # 50,001 urlset entries fails
    urlset_50001 = (
        b'<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
        + (b"<url><loc>https://example.com/u</loc></url>" * 50_001)
        + b"</urlset>"
    )

    # 50,001 sitemapindex entries fails
    index_50001 = (
        b'<sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
        + (b"<sitemap><loc>https://example.com/s.xml</loc></sitemap>" * 50_001)
        + b"</sitemapindex>"
    )

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url == "https://example.com/urlset-over.xml":
            return httpx.Response(200, content=urlset_50001)
        if url == "https://example.com/index-over.xml":
            return httpx.Response(200, content=index_50001)
        return httpx.Response(404)

    async def _run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            urlset_rep = await check_discovery(
                client,
                "https://example.com/",
                "https://example.com/u",
                "<html><head></head></html>",
                ["https://example.com/urlset-over.xml"],
                validate_url=_allow_all,
            )
            index_rep = await check_discovery(
                client,
                "https://example.com/",
                "https://example.com/u",
                "<html><head></head></html>",
                ["https://example.com/index-over.xml"],
                validate_url=_allow_all,
            )
            return urlset_rep, index_rep

    urlset_rep, index_rep = asyncio.run(_run())
    assert urlset_rep.sitemap_valid is False
    assert urlset_rep.passed is False
    assert any(
        f.code == "sitemap_entry_limit_exceeded" and f.severity == "error"
        for f in urlset_rep.findings
    )

    assert index_rep.sitemap_valid is False
    assert index_rep.passed is False
    assert any(
        f.code == "sitemap_entry_limit_exceeded" and f.severity == "error"
        for f in index_rep.findings
    )


def test_loc_validation_excludes_malformed_and_cross_host_urls():
    xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
        "<url><loc>https://example.com/valid-1</loc><lastmod>2026-05-01</lastmod></url>"
        "<url><loc>/relative-path</loc></url>"
        "<url><loc>ftp://example.com/file</loc></url>"
        "<url><loc>javascript:alert(1)</loc></url>"
        "<url><loc>https://other.example/cross-host</loc></url>"
        "<url><loc>https://sub.example.com/subdomain</loc></url>"
        "<url><loc>https://EXAMPLE.COM/valid-2</loc></url>"
        "</urlset>"
    )

    def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url) == "https://example.com/sitemap.xml":
            return httpx.Response(200, text=xml)
        return httpx.Response(404)

    async def _run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            return await check_discovery(
                client,
                "https://example.com/",
                "https://example.com/valid-1",
                "<html><head></head></html>",
                [],
                validate_url=_allow_all,
            )

    rep = asyncio.run(_run())
    assert rep.sitemap_valid is True
    assert rep.url_count == 2
    assert rep.final_url_in_sitemap is True
    assert rep.lastmod_coverage == 0.5
    codes = {f.code for f in rep.findings}
    assert "sitemap_loc_invalid" in codes
    assert "sitemap_loc_cross_host" in codes


def test_relative_robots_sitemap_directive_warns_and_fetches_fallback():
    xml = _build_urlset(["https://example.com/page"])
    fetched: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        fetched.append(url)
        if url == "https://example.com/sitemaps/main.xml":
            return httpx.Response(200, content=xml)
        return httpx.Response(404)

    async def _run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            return await check_discovery(
                client,
                "https://example.com/",
                "https://example.com/page",
                "<html><head></head></html>",
                ["/sitemaps/main.xml"],
                validate_url=_allow_all,
            )

    rep = asyncio.run(_run())
    assert "https://example.com/sitemaps/main.xml" in fetched
    assert rep.sitemap_found is True
    assert rep.sitemap_valid is True
    assert rep.final_url_in_sitemap is True
    assert rep.passed is True
    assert any(
        f.code == "robots_sitemap_relative" and f.severity == "warning"
        for f in rep.findings
    )


def test_hreflang_and_news_extensions_summary_counts_and_malformed_warnings():
    xml = """<?xml version="1.0" encoding="UTF-8"?>
    <urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"
            xmlns:xhtml="http://www.w3.org/1999/xhtml"
            xmlns:news="http://www.google.com/schemas/sitemap-news/0.9">
      <url>
        <loc>https://example.com/en/article</loc>
        <xhtml:link rel="alternate" hreflang="en-US" href="https://example.com/en/article" />
        <xhtml:link rel="alternate" hreflang="fr" href="https://fr.example.com/article" />
        <xhtml:link rel="alternate" hreflang="x-default" href="https://example.com/article" />
        <xhtml:link rel="alternate" hreflang="bad_tag!!!" href="https://example.com/bad-tag" />
        <xhtml:link rel="alternate" hreflang="de" href="/relative-href" />
        <news:news>
          <news:publication>
            <news:name>Example Daily</news:name>
            <news:language>en</news:language>
          </news:publication>
          <news:publication_date>2026-05-01T09:30:00Z</news:publication_date>
          <news:title>Major Launch Announced</news:title>
        </news:news>
      </url>
      <url>
        <loc>https://example.com/en/broken-news</loc>
        <news:news>
          <news:publication>
            <news:name>Example Daily</news:name>
          </news:publication>
          <news:publication_date>not-a-date</news:publication_date>
        </news:news>
      </url>
    </urlset>
    """

    def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url) == "https://example.com/sitemap.xml":
            return httpx.Response(200, text=xml)
        return httpx.Response(404)

    async def _run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            return await check_discovery(
                client,
                "https://example.com/",
                "https://example.com/en/article",
                "<html><head></head></html>",
                [],
                validate_url=_allow_all,
            )

    rep = asyncio.run(_run())
    assert rep.sitemap_valid is True
    assert rep.passed is True
    assert rep.url_count == 2
    assert rep.hreflang_link_count == 3
    assert rep.news_entry_count == 1
    codes = {f.code for f in rep.findings}
    assert "sitemap_hreflang_malformed" in codes
    assert "sitemap_news_malformed" in codes
    assert any(f.code == "sitemap_hreflang_malformed" and f.severity == "warning" for f in rep.findings)
    assert any(f.code == "sitemap_news_malformed" and f.severity == "warning" for f in rep.findings)
