import asyncio
import heapq
import io
import json
import re
import time
import xml.etree.ElementTree as ET
from xml.parsers.expat import errors as expat_errors
import zlib
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import BinaryIO, Literal
from urllib.parse import urljoin, urlsplit

import httpx
from bs4 import BeautifulSoup

from .config import Settings, settings
from .http_links import parse_link_headers
from .models import DiscoveryReport, FeedLink, MarkdownAlternateLink, ValidationFinding
from .provenance import _BCP47_RE, normalize_url_for_comparison, rel_tokens
from .security import validate_public_url
from .site_sampler import section_prefix_for_url

UrlValidator = Callable[[str], Awaitable[None]]

FEED_MEDIA_TYPES = frozenset({"application/rss+xml", "application/atom+xml", "application/feed+json"})
ACCEPTED_FEED_RESPONSE_MEDIA_TYPES = frozenset(
    {
        "application/rss+xml",
        "application/atom+xml",
        "application/feed+json",
        "application/xml",
        "text/xml",
        "application/rdf+xml",
        "application/json",
    }
)
MARKDOWN_MEDIA_TYPES = frozenset({"text/markdown", "text/x-markdown"})
GZIP_MEDIA_TYPES = frozenset({"application/gzip", "application/x-gzip"})
MAX_SITEMAP_REDIRECTS = 5
SITEMAP_FUTURE_SKEW_HOURS = 24
SITEMAP_STALE_DAYS = 365
UNSAFE_XML_PATTERN = re.compile(r"<!\s*(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)
_UNSAFE_XML_BYTES_PATTERN = re.compile(rb"<!\s*(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)
_GZIP_MAGIC = b"\x1f\x8b"
_STREAM_CHUNK_SIZE = 32_768
_UNSAFE_OVERLAP_BYTES = 32
XHTML_NAMESPACE = "http://www.w3.org/1999/xhtml"
NEWS_SITEMAP_NAMESPACE = "http://www.google.com/schemas/sitemap-news/0.9"
_TRUNCATION_EXPAT_CODES = frozenset(
    {
        expat_errors.codes[expat_errors.XML_ERROR_NO_ELEMENTS],
        expat_errors.codes[expat_errors.XML_ERROR_UNCLOSED_TOKEN],
        expat_errors.codes[expat_errors.XML_ERROR_PARTIAL_CHAR],
        expat_errors.codes[expat_errors.XML_ERROR_UNCLOSED_CDATA_SECTION],
    }
)


class SitemapSizeLimitError(Exception):
    """Raised when a sitemap stream exceeds the allowed decompressed byte ceiling."""


class SitemapUnsafeXMLError(Exception):
    """Raised when an XML stream contains disallowed DTD or ENTITY declarations."""


class SitemapDecompressionError(Exception):
    """Raised when a gzipped sitemap stream cannot be decompressed."""


@dataclass
class SitemapScanResult:
    valid: bool
    sitemap_type: Literal["urlset", "sitemapindex"] | None = None
    url_count: int = 0
    latest_lastmod: str | None = None
    latest_dt: datetime | None = None
    lastmod_count: int = 0
    invalid_lastmod_count: int = 0
    future_lastmod_count: int = 0
    latest_future_lastmod: str | None = None
    matched_target: bool = False
    target_lastmod: str | None = None
    child_sitemaps: list[str] = field(default_factory=list)
    truncated: bool = False
    invalid_loc_count: int = 0
    sample_invalid_loc: str | None = None
    cross_host_loc_count: int = 0
    sample_cross_host_loc: str | None = None
    hreflang_link_count: int = 0
    malformed_hreflang_count: int = 0
    sample_malformed_hreflang: str | None = None
    news_entry_count: int = 0
    malformed_news_count: int = 0
    sample_malformed_news: str | None = None
    sample_candidates: list[str] = field(default_factory=list)
    error: str | None = None
    error_code: str | None = None


def _normalize_media_type(content_type: str | None) -> str | None:
    if not content_type:
        return None
    media_type = content_type.split(";", 1)[0].strip().lower()
    return media_type or None


def _local_tag(tag: str) -> str:
    return tag.rsplit("}", 1)[-1].lower()


def _split_tag(tag: str) -> tuple[str, str]:
    if tag.startswith("{") and "}" in tag:
        ns, local = tag[1:].split("}", 1)
        return ns, local.lower()
    return "", tag.lower()


def _is_valid_http_url(value: str) -> bool:
    cleaned = value.strip()
    if not cleaned or any(ch.isspace() for ch in cleaned):
        return False
    parts = urlsplit(cleaned)
    if parts.scheme.lower() not in {"http", "https"} or not parts.hostname:
        return False
    try:
        _ = parts.port
    except ValueError:
        return False
    return True


def _validate_sitemap_loc(
    loc: str,
    sitemap_url: str | None,
) -> Literal["valid", "invalid", "cross_host"]:
    if not _is_valid_http_url(loc):
        return "invalid"
    if sitemap_url:
        sitemap_host = (urlsplit(sitemap_url).hostname or "").lower().rstrip(".")
        loc_host = (urlsplit(loc.strip()).hostname or "").lower().rstrip(".")
        if sitemap_host and loc_host != sitemap_host:
            return "cross_host"
    return "valid"


def _is_valid_hreflang_tag(value: str) -> bool:
    cleaned = value.strip()
    if not cleaned:
        return False
    if cleaned.lower() == "x-default":
        return True
    return bool(_BCP47_RE.fullmatch(cleaned))


def _validate_news_element(news_elem: ET.Element) -> bool:
    pub_name = ""
    pub_lang = ""
    pub_date = ""
    title = ""
    for child in news_elem:
        _, child_tag = _split_tag(child.tag)
        if child_tag == "publication":
            for pub_child in child:
                _, pub_tag = _split_tag(pub_child.tag)
                if pub_tag == "name":
                    pub_name = (pub_child.text or "").strip()
                elif pub_tag == "language":
                    pub_lang = (pub_child.text or "").strip()
        elif child_tag == "publication_date":
            pub_date = (child.text or "").strip()
        elif child_tag == "title":
            title = (child.text or "").strip()
    if not pub_name or not pub_lang or not title or not pub_date:
        return False
    if not _BCP47_RE.fullmatch(pub_lang):
        return False
    if _parse_lastmod(pub_date) is None:
        return False
    return True


def _parse_lastmod(value: str) -> datetime | None:
    cleaned = value.strip()
    if not cleaned:
        return None
    normalized = cleaned[:-1] + "+00:00" if cleaned.endswith(("Z", "z")) else cleaned
    if re.fullmatch(r"\d{4}", normalized):
        normalized = f"{normalized}-01-01"
    elif re.fullmatch(r"\d{4}-\d{2}", normalized):
        normalized = f"{normalized}-01"
    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


class _BoundedXMLStream(io.RawIOBase):
    """Streaming reader that enforces scan-budget truncation, protocol byte ceilings, and rejects XML DTD/ENTITY."""

    def __init__(
        self,
        raw_stream: BinaryIO,
        *,
        max_decompressed_bytes: int,
        max_protocol_bytes: int | None = None,
        is_gzip: bool = False,
    ) -> None:
        self._raw_stream = raw_stream
        self._max_protocol_bytes = (
            max_protocol_bytes if max_protocol_bytes is not None else max_decompressed_bytes
        )
        self._max_decompressed_bytes = min(max_decompressed_bytes, self._max_protocol_bytes)
        self._is_gzip: bool | None = True if is_gzip else None
        self._decompressor: zlib.Decompress | None = (
            zlib.decompressobj(16 + zlib.MAX_WBITS) if is_gzip else None
        )
        self._pending = bytearray()
        self._total_output_bytes = 0
        self._tail = b""
        self._eof = False
        self.truncated = False
        self.eof_returned = False

    def readable(self) -> bool:
        return True

    def _drain_and_check_protocol_limit(self) -> None:
        """Count remaining decompressed bytes without buffering to enforce the protocol ceiling."""
        while True:
            if self._decompressor is not None and self._decompressor.unconsumed_tail:
                remaining_allowance = (self._max_protocol_bytes - self._total_output_bytes) + 1
                try:
                    out = self._decompressor.decompress(
                        self._decompressor.unconsumed_tail,
                        max(1, min(_STREAM_CHUNK_SIZE, remaining_allowance)),
                    )
                except zlib.error as exc:
                    raise SitemapDecompressionError(f"Invalid gzip stream: {exc}") from exc
                self._total_output_bytes += len(out)
                if self._total_output_bytes > self._max_protocol_bytes:
                    raise SitemapSizeLimitError(
                        f"Sitemap exceeded maximum decompressed size of {self._max_protocol_bytes} bytes"
                    )
                continue

            raw_chunk = self._raw_stream.read(_STREAM_CHUNK_SIZE)
            if not raw_chunk:
                if self._decompressor is not None:
                    remaining_allowance = (self._max_protocol_bytes - self._total_output_bytes) + 1
                    try:
                        flushed = self._decompressor.flush(max(1, remaining_allowance))
                    except zlib.error as exc:
                        raise SitemapDecompressionError(f"Invalid gzip stream: {exc}") from exc
                    if flushed:
                        self._total_output_bytes += len(flushed)
                        if self._total_output_bytes > self._max_protocol_bytes:
                            raise SitemapSizeLimitError(
                                f"Sitemap exceeded maximum decompressed size of {self._max_protocol_bytes} bytes"
                            )
                break

            if self._decompressor is not None:
                remaining_allowance = (self._max_protocol_bytes - self._total_output_bytes) + 1
                try:
                    out = self._decompressor.decompress(
                        raw_chunk,
                        max(1, min(_STREAM_CHUNK_SIZE, remaining_allowance)),
                    )
                except zlib.error as exc:
                    raise SitemapDecompressionError(f"Invalid gzip stream: {exc}") from exc
                self._total_output_bytes += len(out)
            else:
                self._total_output_bytes += len(raw_chunk)

            if self._total_output_bytes > self._max_protocol_bytes:
                raise SitemapSizeLimitError(
                    f"Sitemap exceeded maximum decompressed size of {self._max_protocol_bytes} bytes"
                )

    def _emit_checked(self, data: bytes) -> None:
        if not data:
            return
        if self._total_output_bytes + len(data) > self._max_decompressed_bytes:
            if self._max_decompressed_bytes >= self._max_protocol_bytes:
                self._total_output_bytes += len(data)
                raise SitemapSizeLimitError(
                    f"Sitemap exceeded maximum decompressed size of {self._max_protocol_bytes} bytes"
                )
            remaining = max(0, self._max_decompressed_bytes - self._total_output_bytes)
            head = data[:remaining]
            if head:
                window = self._tail + head
                if _UNSAFE_XML_BYTES_PATTERN.search(window):
                    raise SitemapUnsafeXMLError("XML DTD and entity declarations are not allowed")
                self._tail = window[-_UNSAFE_OVERLAP_BYTES:]
                self._pending.extend(head)
            self._total_output_bytes += len(data)
            if self._total_output_bytes > self._max_protocol_bytes:
                raise SitemapSizeLimitError(
                    f"Sitemap exceeded maximum decompressed size of {self._max_protocol_bytes} bytes"
                )
            self.truncated = True
            self._eof = True
            self._drain_and_check_protocol_limit()
            return
        self._total_output_bytes += len(data)
        window = self._tail + data
        if _UNSAFE_XML_BYTES_PATTERN.search(window):
            raise SitemapUnsafeXMLError("XML DTD and entity declarations are not allowed")
        self._tail = window[-_UNSAFE_OVERLAP_BYTES:]
        self._pending.extend(data)

    def _fill_pending(self, min_bytes: int) -> None:
        while len(self._pending) < min_bytes and not self._eof:
            if self._decompressor is not None and self._decompressor.unconsumed_tail:
                remaining_allowance = (self._max_decompressed_bytes - self._total_output_bytes) + 1
                try:
                    out = self._decompressor.decompress(
                        self._decompressor.unconsumed_tail,
                        max(1, min(_STREAM_CHUNK_SIZE, remaining_allowance)),
                    )
                except zlib.error as exc:
                    raise SitemapDecompressionError(f"Invalid gzip stream: {exc}") from exc
                self._emit_checked(out)
                continue

            raw_chunk = self._raw_stream.read(_STREAM_CHUNK_SIZE)
            if not raw_chunk:
                if self._decompressor is not None:
                    remaining_allowance = (self._max_decompressed_bytes - self._total_output_bytes) + 1
                    try:
                        flushed = self._decompressor.flush(max(1, remaining_allowance))
                    except zlib.error as exc:
                        raise SitemapDecompressionError(f"Invalid gzip stream: {exc}") from exc
                    if flushed:
                        self._emit_checked(flushed)
                    if self._decompressor.unused_data:
                        # Ignore trailing garbage only if stream finished cleanly
                        pass
                self._eof = True
                break

            if self._is_gzip is None:
                self._is_gzip = raw_chunk.startswith(_GZIP_MAGIC)
                if self._is_gzip:
                    self._decompressor = zlib.decompressobj(16 + zlib.MAX_WBITS)

            if self._decompressor is not None:
                remaining_allowance = (self._max_decompressed_bytes - self._total_output_bytes) + 1
                try:
                    out = self._decompressor.decompress(
                        raw_chunk,
                        max(1, min(_STREAM_CHUNK_SIZE, remaining_allowance)),
                    )
                except zlib.error as exc:
                    raise SitemapDecompressionError(f"Invalid gzip stream: {exc}") from exc
                self._emit_checked(out)
            else:
                self._emit_checked(raw_chunk)

    def read(self, size: int = -1) -> bytes:
        if size is None or size < 0:
            while not self._eof:
                self._fill_pending(len(self._pending) + _STREAM_CHUNK_SIZE)
            data = bytes(self._pending)
            self._pending.clear()
            return data
        if size == 0:
            return b""
        self._fill_pending(size)
        data = bytes(self._pending[:size])
        del self._pending[:size]
        if not data and self._eof:
            self.eof_returned = True
        return data

    def readinto(self, buffer: bytearray | memoryview) -> int:
        data = self.read(len(buffer))
        n = len(data)
        buffer[:n] = data
        return n


def scan_sitemap_stream(
    raw_stream: BinaryIO,
    *,
    max_decompressed_bytes: int | None = None,
    max_protocol_bytes: int | None = None,
    max_entries: int | None = None,
    sitemap_url: str | None = None,
    target_normalized_url: str | None = None,
    is_gzip: bool = False,
    pre_truncated: bool = False,
    now: datetime | None = None,
    collect_sample_candidates: bool = False,
    max_candidates_per_section: int | None = None,
    max_total_candidates: int | None = None,
) -> SitemapScanResult:
    """Stream-parse a plain or gzipped sitemap XML stream with bounded memory via ET.iterparse."""
    scan_limit = (
        max_decompressed_bytes
        if max_decompressed_bytes is not None
        else settings.max_sitemap_decompressed_bytes
    )
    if max_protocol_bytes is not None:
        protocol_limit = max_protocol_bytes
    elif max_decompressed_bytes is not None:
        protocol_limit = max_decompressed_bytes
    else:
        protocol_limit = settings.max_sitemap_protocol_bytes
    entry_limit = max_entries if max_entries is not None else settings.max_sitemap_entries

    reader = _BoundedXMLStream(
        raw_stream,
        max_decompressed_bytes=scan_limit,
        max_protocol_bytes=protocol_limit,
        is_gzip=is_gzip,
    )

    current_now = now if now is not None else datetime.now(timezone.utc)
    future_limit = current_now + timedelta(hours=SITEMAP_FUTURE_SKEW_HOURS)

    root_elem: ET.Element | None = None
    sitemap_type: Literal["urlset", "sitemapindex"] | None = None
    entry_tag: str | None = None
    entry_count = 0
    url_count = 0
    latest_dt: datetime | None = None
    latest_raw: str | None = None
    lastmod_count = 0
    invalid_lastmod_count = 0
    future_lastmod_count = 0
    latest_future_lastmod: str | None = None
    matched_target = False
    target_lastmod: str | None = None
    child_sitemaps: list[str] = []
    invalid_loc_count = 0
    sample_invalid_loc: str | None = None
    cross_host_loc_count = 0
    sample_cross_host_loc: str | None = None
    hreflang_link_count = 0
    malformed_hreflang_count = 0
    sample_malformed_hreflang: str | None = None
    news_entry_count = 0
    malformed_news_count = 0
    sample_malformed_news: str | None = None
    sample_candidates: list[str] = []
    sample_seen: set[str] = set()
    sample_section_counts: dict[str, int] = {}
    per_section_candidate_cap = (
        max_candidates_per_section
        if max_candidates_per_section is not None
        else settings.site_sample_max_candidates_per_section
    )
    total_candidate_cap = (
        max_total_candidates
        if max_total_candidates is not None
        else settings.site_sample_max_total_candidates
    )

    def _build_valid_result(*, truncated: bool) -> SitemapScanResult:
        return SitemapScanResult(
            valid=True,
            sitemap_type=sitemap_type,
            url_count=url_count,
            latest_lastmod=latest_raw,
            latest_dt=latest_dt,
            lastmod_count=lastmod_count,
            invalid_lastmod_count=invalid_lastmod_count,
            future_lastmod_count=future_lastmod_count,
            latest_future_lastmod=latest_future_lastmod,
            matched_target=matched_target,
            target_lastmod=target_lastmod,
            child_sitemaps=child_sitemaps,
            truncated=truncated,
            invalid_loc_count=invalid_loc_count,
            sample_invalid_loc=sample_invalid_loc,
            cross_host_loc_count=cross_host_loc_count,
            sample_cross_host_loc=sample_cross_host_loc,
            hreflang_link_count=hreflang_link_count,
            malformed_hreflang_count=malformed_hreflang_count,
            sample_malformed_hreflang=sample_malformed_hreflang,
            news_entry_count=news_entry_count,
            malformed_news_count=malformed_news_count,
            sample_malformed_news=sample_malformed_news,
            sample_candidates=sample_candidates,
        )

    try:
        for event, elem in ET.iterparse(reader, events=("start", "end")):
            tag_name = _local_tag(elem.tag)
            if event == "start" and root_elem is None:
                root_elem = elem
                if tag_name == "urlset":
                    sitemap_type = "urlset"
                    entry_tag = "url"
                elif tag_name == "sitemapindex":
                    sitemap_type = "sitemapindex"
                    entry_tag = "sitemap"
                else:
                    return SitemapScanResult(
                        valid=False,
                        error=f"Unsupported sitemap root element: {tag_name}",
                        error_code="sitemap_parse_error",
                    )
                continue

            if event == "end" and entry_tag is not None and tag_name == entry_tag:
                entry_count += 1
                if entry_count > entry_limit:
                    return SitemapScanResult(
                        valid=False,
                        sitemap_type=sitemap_type,
                        url_count=url_count,
                        latest_lastmod=latest_raw,
                        latest_dt=latest_dt,
                        lastmod_count=lastmod_count,
                        invalid_lastmod_count=invalid_lastmod_count,
                        future_lastmod_count=future_lastmod_count,
                        latest_future_lastmod=latest_future_lastmod,
                        matched_target=matched_target,
                        target_lastmod=target_lastmod,
                        child_sitemaps=child_sitemaps,
                        invalid_loc_count=invalid_loc_count,
                        sample_invalid_loc=sample_invalid_loc,
                        cross_host_loc_count=cross_host_loc_count,
                        sample_cross_host_loc=sample_cross_host_loc,
                        hreflang_link_count=hreflang_link_count,
                        malformed_hreflang_count=malformed_hreflang_count,
                        sample_malformed_hreflang=sample_malformed_hreflang,
                        news_entry_count=news_entry_count,
                        malformed_news_count=malformed_news_count,
                        sample_malformed_news=sample_malformed_news,
                        error=f"Sitemap <{sitemap_type}> exceeded the Sitemaps.org limit of {entry_limit} entries",
                        error_code="sitemap_entry_limit_exceeded",
                    )

                seen_loc = False
                has_valid_loc = False
                entry_loc_text: str | None = None
                entry_matched_target = False
                entry_has_valid_lastmod = False
                entry_lastmod_raw: str | None = None
                for field_elem in elem:
                    field_ns, field_tag = _split_tag(field_elem.tag)
                    if field_tag == "loc" and not seen_loc:
                        seen_loc = True
                        text = (field_elem.text or "").strip()
                        if not text:
                            invalid_loc_count += 1
                            if sample_invalid_loc is None:
                                sample_invalid_loc = "<empty>"
                            continue
                        entry_loc_text = text
                        loc_status = _validate_sitemap_loc(text, sitemap_url)
                        if loc_status == "invalid":
                            invalid_loc_count += 1
                            if sample_invalid_loc is None:
                                sample_invalid_loc = text
                            continue
                        if loc_status == "cross_host":
                            cross_host_loc_count += 1
                            if sample_cross_host_loc is None:
                                sample_cross_host_loc = text
                            if sitemap_type == "sitemapindex":
                                child_sitemaps.append(text)
                            continue
                        url_count += 1
                        has_valid_loc = True
                        if sitemap_type == "urlset":
                            norm_loc: str | None = None
                            if target_normalized_url is not None and not matched_target:
                                norm_loc = normalize_url_for_comparison(text)
                                if norm_loc == target_normalized_url:
                                    matched_target = True
                                    entry_matched_target = True
                            if collect_sample_candidates and len(sample_candidates) < total_candidate_cap:
                                if norm_loc is None:
                                    norm_loc = normalize_url_for_comparison(text)
                                if norm_loc != target_normalized_url and norm_loc not in sample_seen:
                                    section = section_prefix_for_url(text)
                                    if sample_section_counts.get(section, 0) < per_section_candidate_cap:
                                        sample_seen.add(norm_loc)
                                        sample_section_counts[section] = sample_section_counts.get(section, 0) + 1
                                        sample_candidates.append(text)
                        elif sitemap_type == "sitemapindex":
                            child_sitemaps.append(text)
                    elif field_tag == "lastmod":
                        text = (field_elem.text or "").strip()
                        if not text:
                            continue
                        parsed_dt = _parse_lastmod(text)
                        if parsed_dt is None:
                            invalid_lastmod_count += 1
                        else:
                            entry_has_valid_lastmod = True
                            entry_lastmod_raw = text
                            if parsed_dt > future_limit:
                                future_lastmod_count += 1
                                if latest_future_lastmod is None:
                                    latest_future_lastmod = text
                            if latest_dt is None or parsed_dt > latest_dt:
                                latest_dt = parsed_dt
                                latest_raw = text
                    elif sitemap_type == "urlset" and field_ns == XHTML_NAMESPACE and field_tag == "link":
                        rel = rel_tokens(field_elem.attrib.get("rel"))
                        hreflang = (field_elem.attrib.get("hreflang") or "").strip()
                        href = (field_elem.attrib.get("href") or "").strip()
                        if "alternate" in rel or hreflang:
                            if (
                                "alternate" in rel
                                and _is_valid_hreflang_tag(hreflang)
                                and _is_valid_http_url(href)
                            ):
                                hreflang_link_count += 1
                            else:
                                malformed_hreflang_count += 1
                                if sample_malformed_hreflang is None:
                                    sample_malformed_hreflang = href or hreflang or entry_loc_text or "<xhtml:link>"
                    elif sitemap_type == "urlset" and field_ns == NEWS_SITEMAP_NAMESPACE and field_tag == "news":
                        if _validate_news_element(field_elem):
                            news_entry_count += 1
                        else:
                            malformed_news_count += 1
                            if sample_malformed_news is None:
                                sample_malformed_news = entry_loc_text or "<news:news>"

                if has_valid_loc and entry_has_valid_lastmod:
                    lastmod_count += 1
                if has_valid_loc and entry_matched_target and target_lastmod is None and entry_lastmod_raw is not None:
                    target_lastmod = entry_lastmod_raw

                elem.clear()
                if root_elem is not None:
                    root_elem.clear()
    except SitemapSizeLimitError as exc:
        return SitemapScanResult(
            valid=False,
            error=str(exc),
            error_code="sitemap_decompressed_size_exceeded",
        )
    except SitemapUnsafeXMLError as exc:
        return SitemapScanResult(
            valid=False,
            error=str(exc),
            error_code="sitemap_unsafe_xml",
        )
    except SitemapDecompressionError as exc:
        if (reader.truncated or (pre_truncated and reader._eof)) and root_elem is not None and sitemap_type is not None:
            return _build_valid_result(truncated=True)
        return SitemapScanResult(
            valid=False,
            error=str(exc),
            error_code="sitemap_parse_error",
        )
    except ET.ParseError as exc:
        is_truncation_eof = (
            (reader.truncated or (pre_truncated and reader._eof))
            and reader.eof_returned
            and exc.code in _TRUNCATION_EXPAT_CODES
        )
        if is_truncation_eof and root_elem is not None and sitemap_type is not None:
            return _build_valid_result(truncated=True)
        if reader._total_output_bytes == 0:
            return SitemapScanResult(
                valid=False,
                error="Sitemap XML is empty",
                error_code="sitemap_parse_error",
            )
        return SitemapScanResult(
            valid=False,
            error=f"Malformed XML: {exc}",
            error_code="sitemap_parse_error",
        )

    if root_elem is None or sitemap_type is None:
        return SitemapScanResult(
            valid=False,
            error="Sitemap XML is empty",
            error_code="sitemap_parse_error",
        )

    return _build_valid_result(truncated=reader.truncated or pre_truncated)


def parse_sitemap_xml(xml_text: str) -> tuple[bool, str | None, int, str | None, str | None]:
    """Safely stream-parse a sitemap XML document via ET.iterparse.

    Returns (sitemap_valid, sitemap_type, url_count, latest_lastmod, error).
    """
    cleaned = xml_text.lstrip("\ufeff").strip()
    if not cleaned:
        return False, None, 0, None, "Sitemap XML is empty"
    result = scan_sitemap_stream(io.BytesIO(cleaned.encode("utf-8")))
    return result.valid, result.sitemap_type, result.url_count, result.latest_lastmod, result.error


def extract_feeds(
    html: str,
    final_url: str,
    response_headers: httpx.Headers | Mapping[str, str] | None = None,
) -> list[FeedLink]:
    feeds: list[FeedLink] = []
    seen_urls: set[str] = set()

    head = BeautifulSoup(html, "html.parser").head if html else None
    if head is not None:
        for link in head.find_all("link"):
            tokens = rel_tokens(link.get("rel"))
            if "alternate" not in tokens:
                continue

            raw_type = link.get("type")
            if not isinstance(raw_type, str):
                continue
            media_type = raw_type.split(";", 1)[0].strip().lower()
            if media_type not in FEED_MEDIA_TYPES:
                continue

            raw_href = link.get("href")
            if not isinstance(raw_href, str) or not raw_href.strip():
                continue
            resolved_url = urljoin(final_url, raw_href.strip())
            if resolved_url in seen_urls:
                continue
            seen_urls.add(resolved_url)

            raw_title = link.get("title")
            title = raw_title.strip() if isinstance(raw_title, str) and raw_title.strip() else None
            feeds.append(FeedLink(url=resolved_url, type=media_type, title=title))

    for parsed in parse_link_headers(response_headers, base_url=final_url):
        if "alternate" not in parsed.rel or not parsed.type:
            continue
        media_type = parsed.type.split(";", 1)[0].strip().lower()
        if media_type not in FEED_MEDIA_TYPES:
            continue
        if parsed.url in seen_urls:
            continue
        seen_urls.add(parsed.url)
        feeds.append(FeedLink(url=parsed.url, type=media_type, title=parsed.title))

    return feeds


def extract_markdown_alternates(
    html: str,
    final_url: str,
    response_headers: httpx.Headers | Mapping[str, str] | None = None,
) -> list[MarkdownAlternateLink]:
    links: list[MarkdownAlternateLink] = []
    seen_urls: set[str] = set()

    head = BeautifulSoup(html, "html.parser").head if html else None
    if head is not None:
        for link in head.find_all("link"):
            tokens = rel_tokens(link.get("rel"))
            if "alternate" not in tokens:
                continue

            raw_type = link.get("type")
            if not isinstance(raw_type, str):
                continue
            media_type = raw_type.split(";", 1)[0].strip().lower()
            if media_type not in MARKDOWN_MEDIA_TYPES:
                continue

            raw_href = link.get("href")
            if not isinstance(raw_href, str) or not raw_href.strip():
                continue
            resolved_url = urljoin(final_url, raw_href.strip())
            if resolved_url in seen_urls:
                continue
            seen_urls.add(resolved_url)

            raw_title = link.get("title")
            title = raw_title.strip() if isinstance(raw_title, str) and raw_title.strip() else None
            links.append(
                MarkdownAlternateLink(
                    url=resolved_url,
                    type=media_type,
                    title=title,
                    source="html_link",
                )
            )

    for parsed in parse_link_headers(response_headers, base_url=final_url):
        if "alternate" not in parsed.rel or not parsed.type:
            continue
        media_type = parsed.type.split(";", 1)[0].strip().lower()
        if media_type not in MARKDOWN_MEDIA_TYPES:
            continue
        if parsed.url in seen_urls:
            continue
        seen_urls.add(parsed.url)
        links.append(
            MarkdownAlternateLink(
                url=parsed.url,
                type=media_type,
                title=parsed.title,
                source="http_link_header",
            )
        )

    return links


def has_vary_accept(headers: httpx.Headers | Mapping[str, str] | None) -> bool:
    if not headers:
        return False
    if hasattr(headers, "get_list"):
        values = headers.get_list("vary")
    else:
        values = [val for key, val in headers.items() if key.lower() == "vary"]
    for raw_val in values:
        if not isinstance(raw_val, str):
            continue
        for token in raw_val.split(","):
            if token.strip().lower() == "accept":
                return True
    return False


def _child_sitemap_priority(child_url: str, final_url: str, index: int) -> tuple[int, int, int]:
    child_parts = urlsplit(child_url)
    target_parts = urlsplit(final_url)
    same_host = 0 if (child_parts.hostname or "").lower() == (target_parts.hostname or "").lower() else 1

    target_segments = [seg for seg in target_parts.path.lower().split("/") if seg]
    child_path_lower = child_parts.path.lower()
    child_segments = [seg for seg in child_path_lower.split("/") if seg]

    prefix_score = 0
    for c_seg, t_seg in zip(child_segments, target_segments):
        if c_seg == t_seg:
            prefix_score += 2
        else:
            break
    if target_segments and any(seg in child_path_lower for seg in target_segments[:2]):
        prefix_score += 1

    return same_host, -prefix_score, index


def validate_feed_payload(
    payload_text: str,
    declared_type: str,
    response_content_type: str | None = None,
) -> tuple[bool, str | None, str | None]:
    """Validate an RSS, Atom, or JSON Feed payload body.

    Returns (valid, error_code, error_message).
    """
    cleaned = payload_text.lstrip("\ufeff").strip()
    if not cleaned:
        return False, "feed_invalid_payload", "Feed payload is empty."

    expects_json = (
        declared_type == "application/feed+json"
        or response_content_type in {"application/feed+json", "application/json"}
        or cleaned.startswith("{")
    )
    if expects_json:
        try:
            parsed = json.loads(cleaned)
        except (json.JSONDecodeError, TypeError) as exc:
            return False, "feed_invalid_payload", f"Invalid JSON Feed syntax: {exc}"
        if not isinstance(parsed, dict):
            return False, "feed_invalid_payload", "JSON Feed root must be a JSON object."
        version = parsed.get("version")
        items = parsed.get("items")
        if not isinstance(version, str) or not version.strip():
            return False, "feed_invalid_payload", "JSON Feed is missing required 'version' string."
        if not isinstance(items, list):
            return False, "feed_invalid_payload", "JSON Feed is missing required 'items' array."
        if len(items) == 0:
            return False, "feed_invalid_payload", "JSON Feed 'items' array is empty."
        return True, None, None

    if UNSAFE_XML_PATTERN.search(cleaned):
        return False, "feed_unsafe_xml", "Feed XML contains disallowed DTD or ENTITY declarations."

    try:
        root = ET.fromstring(cleaned)
    except ET.ParseError as exc:
        return False, "feed_invalid_payload", f"Malformed feed XML: {exc}"

    root_tag = _local_tag(root.tag)
    if root_tag not in {"rss", "feed", "rdf"}:
        return False, "feed_invalid_payload", f"Unsupported feed XML root element: <{root_tag}>."

    expected_entry_tag = "entry" if root_tag == "feed" else "item"
    has_entries = any(_local_tag(elem.tag) == expected_entry_tag for elem in root.iter())
    if not has_entries:
        return (
            False,
            "feed_invalid_payload",
            f"Feed XML <{root_tag}> contains no <{expected_entry_tag}> elements.",
        )
    return True, None, None


async def _probe_feed(
    client: httpx.AsyncClient,
    feed: FeedLink,
    *,
    depth: Literal["standard", "deep"],
    max_feed_bytes: int,
    validate_url: UrlValidator,
) -> tuple[FeedLink, list[ValidationFinding]]:
    findings: list[ValidationFinding] = []
    try:
        current_url = feed.url
        await validate_url(current_url)

        async def _follow_redirects_head() -> httpx.Response:
            nonlocal current_url
            redirects = 0
            while True:
                resp = await client.head(current_url, follow_redirects=False)
                if not resp.is_redirect:
                    return resp
                location = resp.headers.get("location")
                if not location:
                    return resp
                redirects += 1
                if redirects > MAX_SITEMAP_REDIRECTS:
                    raise httpx.TooManyRedirects("Exceeded maximum feed redirects", request=resp.request)
                next_url = urljoin(str(resp.url), location)
                await validate_url(next_url)
                current_url = next_url

        async def _follow_redirects_get(*, read_body: bool) -> tuple[httpx.Response, bytes, bool]:
            nonlocal current_url
            redirects = 0
            while True:
                async with client.stream("GET", current_url, follow_redirects=False) as stream_resp:
                    if stream_resp.is_redirect:
                        location = stream_resp.headers.get("location")
                        if not location:
                            return stream_resp, b"", False
                        redirects += 1
                        if redirects > MAX_SITEMAP_REDIRECTS:
                            raise httpx.TooManyRedirects(
                                "Exceeded maximum feed redirects",
                                request=stream_resp.request,
                            )
                        next_url = urljoin(str(stream_resp.url), location)
                        await validate_url(next_url)
                        current_url = next_url
                        continue

                    if not read_body:
                        return stream_resp, b"", False

                    chunks: list[bytes] = []
                    total = 0
                    truncated = False
                    async for chunk in stream_resp.aiter_bytes():
                        if not chunk:
                            continue
                        if total + len(chunk) > max_feed_bytes:
                            remaining = max_feed_bytes - total
                            if remaining > 0:
                                chunks.append(chunk[:remaining])
                            truncated = True
                            break
                        chunks.append(chunk)
                        total += len(chunk)
                    return stream_resp, b"".join(chunks), truncated

        body_bytes = b""
        truncated = False
        if depth == "deep":
            response, body_bytes, truncated = await _follow_redirects_get(read_body=True)
        else:
            response = await _follow_redirects_head()
            if response.status_code in (405, 501):
                response, _, _ = await _follow_redirects_get(read_body=False)

        status_code = int(response.status_code)
        content_type = _normalize_media_type(response.headers.get("content-type"))
        reachable = 200 <= status_code < 300
        error = None if reachable else f"HTTP {status_code}"

        if not reachable:
            findings.append(
                ValidationFinding(
                    code="feed_unreachable",
                    severity="warning",
                    message=f"Feed '{feed.url}' is unreachable (HTTP {status_code}).",
                    target=feed.url,
                )
            )
        else:
            if content_type is not None and content_type not in ACCEPTED_FEED_RESPONSE_MEDIA_TYPES:
                findings.append(
                    ValidationFinding(
                        code="feed_unexpected_media_type",
                        severity="warning",
                        message=f"Feed '{feed.url}' returned unexpected Content-Type '{content_type}'.",
                        target=feed.url,
                    )
                )
            if depth == "deep":
                if truncated:
                    findings.append(
                        ValidationFinding(
                            code="feed_truncated",
                            severity="warning",
                            message=f"Feed '{feed.url}' exceeded {max_feed_bytes} bytes and was truncated before validation.",
                            target=feed.url,
                        )
                    )
                else:
                    body_text = body_bytes.decode(response.encoding or "utf-8", errors="replace")
                    valid_payload, err_code, err_msg = validate_feed_payload(
                        body_text,
                        feed.type,
                        content_type,
                    )
                    if not valid_payload and err_code and err_msg:
                        findings.append(
                            ValidationFinding(
                                code=err_code,
                                severity="error",
                                message=f"Feed '{feed.url}' payload validation failed: {err_msg}",
                                target=feed.url,
                            )
                        )

        updated = feed.model_copy(
            update={
                "reachable": reachable,
                "status_code": status_code,
                "content_type": content_type,
                "error": error,
            }
        )
        return updated, findings
    except ValueError as exc:
        findings.append(
            ValidationFinding(
                code="feed_ssrf_blocked",
                severity="error",
                message=f"Feed '{feed.url}' blocked by SSRF guard: {exc}",
                target=feed.url,
            )
        )
        return feed.model_copy(update={"reachable": False, "error": str(exc)}), findings
    except (httpx.HTTPError, asyncio.TimeoutError) as exc:
        detail = str(exc) or "Request failed"
        findings.append(
            ValidationFinding(
                code="feed_unreachable",
                severity="warning",
                message=f"Feed '{feed.url}' is unreachable ({detail}).",
                target=feed.url,
            )
        )
        return feed.model_copy(update={"reachable": False, "error": detail}), findings


async def _probe_feeds(
    client: httpx.AsyncClient,
    feeds: list[FeedLink],
    *,
    depth: Literal["standard", "deep"],
    max_feeds: int,
    max_feed_bytes: int,
    deadline: float | None,
    validate_url: UrlValidator,
) -> tuple[list[FeedLink], list[ValidationFinding], bool]:
    if not feeds or max_feeds <= 0:
        return feeds, [], False

    to_probe = feeds[:max_feeds]
    remaining_feeds = feeds[max_feeds:]
    all_findings: list[ValidationFinding] = []
    budget_exceeded = False

    if depth == "standard" or deadline is None:
        results = await asyncio.gather(
            *(
                _probe_feed(
                    client,
                    feed,
                    depth=depth,
                    max_feed_bytes=max_feed_bytes,
                    validate_url=validate_url,
                )
                for feed in to_probe
            )
        )
        probed = [item[0] for item in results]
        for _, item_findings in results:
            all_findings.extend(item_findings)
        return [*probed, *remaining_feeds], all_findings, False

    probed_list: list[FeedLink] = []
    for idx, feed in enumerate(to_probe):
        remaining_time = deadline - time.monotonic()
        if remaining_time <= 0:
            budget_exceeded = True
            probed_list.extend(to_probe[idx:])
            break
        try:
            updated, item_findings = await asyncio.wait_for(
                _probe_feed(
                    client,
                    feed,
                    depth=depth,
                    max_feed_bytes=max_feed_bytes,
                    validate_url=validate_url,
                ),
                timeout=remaining_time,
            )
            probed_list.append(updated)
            all_findings.extend(item_findings)
        except asyncio.TimeoutError:
            budget_exceeded = True
            probed_list.extend(to_probe[idx:])
            break

    return [*probed_list, *remaining_feeds], all_findings, budget_exceeded


async def _fetch_and_scan_sitemap(
    client: httpx.AsyncClient,
    sitemap_url: str,
    *,
    target_normalized_url: str,
    max_decompressed_bytes: int,
    validate_url: UrlValidator,
    max_protocol_bytes: int | None = None,
    max_entries: int | None = None,
    collect_sample_candidates: bool = False,
    max_candidates_per_section: int | None = None,
    max_total_candidates: int | None = None,
) -> tuple[str, bool, SitemapScanResult]:
    protocol_limit = (
        max_protocol_bytes
        if max_protocol_bytes is not None
        else max(max_decompressed_bytes, settings.max_sitemap_protocol_bytes)
    )
    scan_limit = min(max_decompressed_bytes, protocol_limit)
    pre_truncated = False

    def _is_gzip_payload(prefix: bytes, url: str, ctype: str | None, cenc: str, decoded: bool) -> bool:
        return prefix.startswith(_GZIP_MAGIC) or (
            not decoded
            and (
                urlsplit(url).path.lower().endswith(".gz")
                or ctype in GZIP_MEDIA_TYPES
                or cenc in {"gzip", "x-gzip"}
            )
        )

    def _count_gzip_bytes(decompressor: object, chunk: bytes, current_total: int) -> int:
        data = chunk
        total = current_total
        while data:
            remaining = (protocol_limit - total) + 1
            out = decompressor.decompress(data, max(1, min(_STREAM_CHUNK_SIZE, remaining)))  # type: ignore[attr-defined]
            total += len(out)
            if total > protocol_limit:
                return total
            data = decompressor.unconsumed_tail  # type: ignore[attr-defined]
        return total

    try:
        current_url = sitemap_url
        await validate_url(current_url)
        redirects = 0
        while True:
            async with client.stream("GET", current_url, follow_redirects=False) as response:
                if response.is_redirect:
                    location = response.headers.get("location")
                    if not location:
                        response.raise_for_status()
                    redirects += 1
                    if redirects > MAX_SITEMAP_REDIRECTS:
                        raise httpx.TooManyRedirects(
                            "Exceeded maximum sitemap redirects",
                            request=response.request,
                        )
                    next_url = urljoin(str(response.url), location)
                    await validate_url(next_url)
                    current_url = next_url
                    continue

                response.raise_for_status()
                final_sitemap_url = str(response.url) if getattr(response, "url", None) is not None else current_url
                if final_sitemap_url != current_url:
                    await validate_url(final_sitemap_url)

                raw_cl = (response.headers.get("content-length") or "").strip()
                if raw_cl:
                    try:
                        content_length = int(raw_cl)
                    except ValueError:
                        content_length = None
                    if content_length is not None and content_length > protocol_limit:
                        return (
                            final_sitemap_url,
                            True,
                            SitemapScanResult(
                                valid=False,
                                error=(
                                    f"Sitemap Content-Length ({content_length} bytes) exceeds "
                                    f"maximum protocol size of {protocol_limit} bytes"
                                ),
                                error_code="sitemap_decompressed_size_exceeded",
                            ),
                        )

                content_encoding = (response.headers.get("content-encoding") or "").strip().lower()
                content_type = _normalize_media_type(response.headers.get("content-type"))
                already_decoded_by_httpx = False
                if response.is_stream_consumed:
                    raw_bytes = response.content
                    already_decoded_by_httpx = content_encoding in {"gzip", "x-gzip"} and not raw_bytes.startswith(_GZIP_MAGIC)
                    is_gzip_guess = _is_gzip_payload(
                        raw_bytes[:2], final_sitemap_url, content_type, content_encoding, already_decoded_by_httpx
                    )
                    if not is_gzip_guess and len(raw_bytes) > protocol_limit:
                        return (
                            final_sitemap_url,
                            True,
                            SitemapScanResult(
                                valid=False,
                                error=f"Sitemap exceeded maximum decompressed size of {protocol_limit} bytes",
                                error_code="sitemap_decompressed_size_exceeded",
                            ),
                        )
                else:
                    use_raw = content_encoding in ("", "gzip", "x-gzip")
                    raw_chunks: list[bytes] = []
                    buffered_len = 0
                    total_raw = 0
                    drain_decompressor: zlib.Decompress | None = None
                    drained_decompressed = 0
                    iterator = response.aiter_raw() if use_raw else response.aiter_bytes()
                    async for chunk in iterator:
                        if not chunk:
                            continue
                        total_raw += len(chunk)
                        if not pre_truncated:
                            if buffered_len + len(chunk) <= scan_limit:
                                raw_chunks.append(chunk)
                                buffered_len += len(chunk)
                            else:
                                remaining_buf = scan_limit - buffered_len
                                if remaining_buf > 0:
                                    raw_chunks.append(chunk[:remaining_buf])
                                    buffered_len += remaining_buf
                                pre_truncated = True
                                prefix_bytes = raw_chunks[0][:2] if raw_chunks else chunk[:2]
                                if _is_gzip_payload(
                                    prefix_bytes,
                                    final_sitemap_url,
                                    content_type,
                                    content_encoding,
                                    False,
                                ):
                                    drain_decompressor = zlib.decompressobj(16 + zlib.MAX_WBITS)
                                    try:
                                        for prev in raw_chunks:
                                            drained_decompressed = _count_gzip_bytes(
                                                drain_decompressor, prev, drained_decompressed
                                            )
                                            if drained_decompressed > protocol_limit:
                                                return (
                                                    final_sitemap_url,
                                                    True,
                                                    SitemapScanResult(
                                                        valid=False,
                                                        error=f"Sitemap exceeded maximum decompressed size of {protocol_limit} bytes",
                                                        error_code="sitemap_decompressed_size_exceeded",
                                                    ),
                                                )
                                        overflow = chunk[remaining_buf:]
                                        if overflow:
                                            drained_decompressed = _count_gzip_bytes(
                                                drain_decompressor, overflow, drained_decompressed
                                            )
                                    except zlib.error as exc:
                                        return (
                                            final_sitemap_url,
                                            True,
                                            SitemapScanResult(
                                                valid=False,
                                                error=f"Invalid gzip stream: {exc}",
                                                error_code="sitemap_parse_error",
                                            ),
                                        )
                                    if drained_decompressed > protocol_limit:
                                        return (
                                            final_sitemap_url,
                                            True,
                                            SitemapScanResult(
                                                valid=False,
                                                error=f"Sitemap exceeded maximum decompressed size of {protocol_limit} bytes",
                                                error_code="sitemap_decompressed_size_exceeded",
                                            ),
                                        )
                                elif total_raw > protocol_limit:
                                    return (
                                        final_sitemap_url,
                                        True,
                                        SitemapScanResult(
                                            valid=False,
                                            error=f"Sitemap exceeded maximum decompressed size of {protocol_limit} bytes",
                                            error_code="sitemap_decompressed_size_exceeded",
                                        ),
                                    )
                        else:
                            if drain_decompressor is not None:
                                try:
                                    drained_decompressed = _count_gzip_bytes(
                                        drain_decompressor, chunk, drained_decompressed
                                    )
                                except zlib.error as exc:
                                    return (
                                        final_sitemap_url,
                                        True,
                                        SitemapScanResult(
                                            valid=False,
                                            error=f"Invalid gzip stream: {exc}",
                                            error_code="sitemap_parse_error",
                                        ),
                                    )
                                if drained_decompressed > protocol_limit:
                                    return (
                                        final_sitemap_url,
                                        True,
                                        SitemapScanResult(
                                            valid=False,
                                            error=f"Sitemap exceeded maximum decompressed size of {protocol_limit} bytes",
                                            error_code="sitemap_decompressed_size_exceeded",
                                        ),
                                    )
                            elif total_raw > protocol_limit:
                                return (
                                    final_sitemap_url,
                                    True,
                                    SitemapScanResult(
                                        valid=False,
                                        error=f"Sitemap exceeded maximum decompressed size of {protocol_limit} bytes",
                                        error_code="sitemap_decompressed_size_exceeded",
                                    ),
                                )
                    if drain_decompressor is not None:
                        try:
                            flushed = drain_decompressor.flush(max(1, (protocol_limit - drained_decompressed) + 1))
                        except zlib.error as exc:
                            return (
                                final_sitemap_url,
                                True,
                                SitemapScanResult(
                                    valid=False,
                                    error=f"Invalid gzip stream: {exc}",
                                    error_code="sitemap_parse_error",
                                ),
                            )
                        if drained_decompressed + len(flushed) > protocol_limit:
                            return (
                                final_sitemap_url,
                                True,
                                SitemapScanResult(
                                    valid=False,
                                    error=f"Sitemap exceeded maximum decompressed size of {protocol_limit} bytes",
                                    error_code="sitemap_decompressed_size_exceeded",
                                ),
                            )
                    raw_bytes = b"".join(raw_chunks)
                break
    except ValueError as exc:
        return (
            sitemap_url,
            False,
            SitemapScanResult(valid=False, error=str(exc), error_code="sitemap_ssrf_blocked"),
        )
    except httpx.HTTPStatusError as exc:
        status_code = int(exc.response.status_code)
        err_code = "sitemap_not_found" if status_code == 404 else "sitemap_http_error"
        return (
            sitemap_url,
            False,
            SitemapScanResult(valid=False, error=f"HTTP {status_code}", error_code=err_code),
        )
    except httpx.HTTPError as exc:
        return (
            sitemap_url,
            False,
            SitemapScanResult(valid=False, error=str(exc), error_code="sitemap_http_error"),
        )

    is_gzip = _is_gzip_payload(
        raw_bytes[:2], final_sitemap_url, content_type, content_encoding, already_decoded_by_httpx
    )
    scan_result = scan_sitemap_stream(
        io.BytesIO(raw_bytes),
        max_decompressed_bytes=scan_limit,
        max_protocol_bytes=protocol_limit,
        max_entries=max_entries,
        sitemap_url=final_sitemap_url,
        target_normalized_url=target_normalized_url,
        is_gzip=is_gzip,
        pre_truncated=pre_truncated,
        collect_sample_candidates=collect_sample_candidates,
        max_candidates_per_section=max_candidates_per_section,
        max_total_candidates=max_total_candidates,
    )
    return final_sitemap_url, True, scan_result


async def check_discovery(
    client: httpx.AsyncClient,
    root: str,
    final_url: str,
    raw_html: str,
    declared_sitemaps: list[str],
    response_headers: httpx.Headers | Mapping[str, str] | None = None,
    *,
    depth: Literal["standard", "deep"] = "standard",
    deadline: float | None = None,
    config: Settings | None = None,
    validate_url: UrlValidator = validate_public_url,
    sample_candidates_out: list[str] | None = None,
) -> DiscoveryReport:
    cfg = config if config is not None else settings
    extracted_feeds = extract_feeds(raw_html, final_url, response_headers=response_headers)
    markdown_alternates = extract_markdown_alternates(
        raw_html,
        final_url,
        response_headers=response_headers,
    )
    vary_accept = has_vary_accept(response_headers)

    max_feeds = cfg.deep_max_feeds_to_check if depth == "deep" else cfg.max_feeds_to_check
    feeds, feed_findings, feed_budget_exceeded = await _probe_feeds(
        client,
        extracted_feeds,
        depth=depth,
        max_feeds=max_feeds,
        max_feed_bytes=cfg.max_feed_bytes,
        deadline=deadline if depth == "deep" else None,
        validate_url=validate_url,
    )
    reachable_feed_count = sum(1 for feed in feeds if feed.reachable is True)

    issues: list[str] = []
    findings: list[ValidationFinding] = list(feed_findings)
    for feed in feeds:
        if feed.reachable is False:
            detail = feed.error or (f"HTTP {feed.status_code}" if feed.status_code is not None else "unreachable")
            issues.append(f"Feed '{feed.url}' is unreachable ({detail}).")
    for f_finding in feed_findings:
        if f_finding.code in {"feed_invalid_payload", "feed_unsafe_xml", "feed_truncated"}:
            issues.append(f_finding.message)

    if declared_sitemaps:
        deduped_sitemaps: list[str] = []
        for entry in declared_sitemaps:
            raw_entry = entry.strip()
            if not _is_valid_http_url(raw_entry):
                rel_msg = (
                    f"robots.txt Sitemap directive '{raw_entry}' is relative; "
                    "Sitemaps.org requires an absolute HTTP(S) URL."
                )
                issues.append(rel_msg)
                findings.append(
                    ValidationFinding(
                        code="robots_sitemap_relative",
                        severity="warning",
                        message=rel_msg,
                        target=raw_entry,
                    )
                )
            resolved = urljoin(root, raw_entry)
            if resolved not in deduped_sitemaps:
                deduped_sitemaps.append(resolved)
        sitemap_source: Literal["robots", "default"] = "robots"
    else:
        deduped_sitemaps = [urljoin(root, "sitemap.xml")]
        sitemap_source = "default"

    normalized_final_url = normalize_url_for_comparison(final_url)
    primary_sitemap_url = deduped_sitemaps[0]

    sitemaps_checked = 0
    sitemap_found = False
    sitemap_valid = False
    primary_sitemap_type: Literal["urlset", "sitemapindex"] | None = None
    urlset_url_count = 0
    fallback_index_count = 0
    urlset_lastmod_count = 0
    index_lastmod_count = 0
    total_invalid_lastmod = 0
    total_future_lastmod = 0
    sample_future_lastmod: str | None = None
    total_invalid_loc = 0
    sample_invalid_loc: str | None = None
    total_cross_host_loc = 0
    sample_cross_host_loc: str | None = None
    total_hreflang_links = 0
    total_malformed_hreflang = 0
    sample_malformed_hreflang: str | None = None
    total_news_entries = 0
    total_malformed_news = 0
    sample_malformed_news: str | None = None
    any_sitemap_truncated = False
    latest_dt: datetime | None = None
    latest_lastmod: str | None = None
    target_lastmod: str | None = None
    first_error: str | None = None
    matched_final_url = False
    inspected_any_urlset = False
    incomplete_search = False
    budget_exceeded = feed_budget_exceeded
    visited_sitemaps: set[str] = set()

    def _record_sitemap_error(target: str, scan: SitemapScanResult, *, is_child: bool = False) -> None:
        nonlocal first_error, incomplete_search
        err_msg = scan.error or "Unknown sitemap error"
        if first_error is None:
            first_error = err_msg
        prefix = "Child sitemap" if is_child else "Sitemap"
        issues.append(f"{prefix} '{target}' error: {err_msg}")
        findings.append(
            ValidationFinding(
                code=scan.error_code or "sitemap_parse_error",
                severity="error",
                message=f"{prefix} '{target}' error: {err_msg}",
                target=target,
            )
        )
        incomplete_search = True

    def _merge_scan_metrics(target: str, scan: SitemapScanResult) -> None:
        nonlocal latest_dt, latest_lastmod, target_lastmod, urlset_lastmod_count, index_lastmod_count
        nonlocal total_invalid_lastmod, total_future_lastmod, sample_future_lastmod
        nonlocal total_invalid_loc, sample_invalid_loc, total_cross_host_loc, sample_cross_host_loc
        nonlocal total_hreflang_links, total_malformed_hreflang, sample_malformed_hreflang
        nonlocal total_news_entries, total_malformed_news, sample_malformed_news
        nonlocal any_sitemap_truncated, incomplete_search
        if sample_candidates_out is not None and scan.sample_candidates:
            sample_candidates_out.extend(scan.sample_candidates)
        if scan.matched_target and target_lastmod is None and scan.target_lastmod is not None:
            target_lastmod = scan.target_lastmod
        if scan.latest_dt is not None and (latest_dt is None or scan.latest_dt > latest_dt):
            latest_dt = scan.latest_dt
            latest_lastmod = scan.latest_lastmod
        elif latest_lastmod is None and scan.latest_lastmod is not None:
            latest_lastmod = scan.latest_lastmod
        if scan.sitemap_type == "urlset":
            urlset_lastmod_count += scan.lastmod_count
        elif scan.sitemap_type == "sitemapindex":
            index_lastmod_count += scan.lastmod_count
        total_invalid_lastmod += scan.invalid_lastmod_count
        total_future_lastmod += scan.future_lastmod_count
        if sample_future_lastmod is None and scan.latest_future_lastmod is not None:
            sample_future_lastmod = scan.latest_future_lastmod
        total_invalid_loc += scan.invalid_loc_count
        if sample_invalid_loc is None and scan.sample_invalid_loc is not None:
            sample_invalid_loc = scan.sample_invalid_loc
        total_cross_host_loc += scan.cross_host_loc_count
        if sample_cross_host_loc is None and scan.sample_cross_host_loc is not None:
            sample_cross_host_loc = scan.sample_cross_host_loc
        total_hreflang_links += scan.hreflang_link_count
        total_malformed_hreflang += scan.malformed_hreflang_count
        if sample_malformed_hreflang is None and scan.sample_malformed_hreflang is not None:
            sample_malformed_hreflang = scan.sample_malformed_hreflang
        total_news_entries += scan.news_entry_count
        total_malformed_news += scan.malformed_news_count
        if sample_malformed_news is None and scan.sample_malformed_news is not None:
            sample_malformed_news = scan.sample_malformed_news
        if scan.truncated:
            any_sitemap_truncated = True
            incomplete_search = True
            trunc_msg = (
                f"Sitemap '{target}' exceeded the {cfg.max_sitemap_decompressed_bytes} byte scan budget "
                "and was partially scanned."
            )
            issues.append(trunc_msg)
            findings.append(
                ValidationFinding(
                    code="sitemap_scan_budget_exceeded",
                    severity="warning",
                    message=trunc_msg,
                    target=target,
                )
            )

    if depth == "standard":
        capped = len(deduped_sitemaps) > cfg.max_sitemaps_to_check
        incomplete_search = capped
        if capped:
            findings.append(
                ValidationFinding(
                    code="sitemap_traversal_capped",
                    severity="warning",
                    message=f"Declared sitemap list exceeded standard cap of {cfg.max_sitemaps_to_check}.",
                    target=primary_sitemap_url,
                )
            )
        top_candidates = deduped_sitemaps[: cfg.max_sitemaps_to_check]
        child_candidates: list[str] = []

        for candidate in top_candidates:
            if candidate in visited_sitemaps:
                continue
            visited_sitemaps.add(candidate)
            sitemaps_checked += 1
            resolved_url, found, scan = await _fetch_and_scan_sitemap(
                client,
                candidate,
                target_normalized_url=normalized_final_url,
                max_decompressed_bytes=cfg.max_sitemap_decompressed_bytes,
                max_protocol_bytes=cfg.max_sitemap_protocol_bytes,
                max_entries=cfg.max_sitemap_entries,
                validate_url=validate_url,
                collect_sample_candidates=sample_candidates_out is not None,
                max_candidates_per_section=cfg.site_sample_max_candidates_per_section,
                max_total_candidates=cfg.site_sample_max_total_candidates,
            )
            visited_sitemaps.add(resolved_url)

            if found:
                sitemap_found = True
            if scan.error:
                _record_sitemap_error(candidate, scan)
                continue
            if scan.valid:
                if not sitemap_valid:
                    primary_sitemap_url = resolved_url
                    primary_sitemap_type = scan.sitemap_type
                sitemap_valid = True
                _merge_scan_metrics(resolved_url, scan)

                if scan.sitemap_type == "urlset":
                    inspected_any_urlset = True
                    urlset_url_count += scan.url_count
                    if scan.matched_target:
                        matched_final_url = True
                elif scan.sitemap_type == "sitemapindex":
                    fallback_index_count += scan.url_count
                    for child_loc in scan.child_sitemaps:
                        resolved_child = urljoin(resolved_url, child_loc)
                        if resolved_child not in visited_sitemaps and resolved_child not in child_candidates:
                            child_candidates.append(resolved_child)

        if child_candidates and (not matched_final_url or sample_candidates_out is not None):
            prioritized_children = [
                url
                for _, url in sorted(
                    enumerate(child_candidates),
                    key=lambda pair: _child_sitemap_priority(pair[1], final_url, pair[0]),
                )
            ]
            if len(prioritized_children) > cfg.max_sitemap_index_children:
                incomplete_search = True
                findings.append(
                    ValidationFinding(
                        code="sitemap_traversal_capped",
                        severity="warning",
                        message=f"Sitemap index children exceeded standard cap of {cfg.max_sitemap_index_children}.",
                        target=primary_sitemap_url,
                    )
                )
            children_to_check = prioritized_children[: cfg.max_sitemap_index_children]

            for child_url in children_to_check:
                if matched_final_url and sample_candidates_out is None:
                    break
                if child_url in visited_sitemaps:
                    continue
                visited_sitemaps.add(child_url)
                sitemaps_checked += 1
                resolved_child_url, _, scan = await _fetch_and_scan_sitemap(
                    client,
                    child_url,
                    target_normalized_url=normalized_final_url,
                    max_decompressed_bytes=cfg.max_sitemap_decompressed_bytes,
                    max_protocol_bytes=cfg.max_sitemap_protocol_bytes,
                    max_entries=cfg.max_sitemap_entries,
                    validate_url=validate_url,
                    collect_sample_candidates=sample_candidates_out is not None,
                    max_candidates_per_section=cfg.site_sample_max_candidates_per_section,
                    max_total_candidates=cfg.site_sample_max_total_candidates,
                )
                visited_sitemaps.add(resolved_child_url)

                if scan.error:
                    _record_sitemap_error(child_url, scan, is_child=True)
                    continue
                if scan.valid:
                    _merge_scan_metrics(resolved_child_url, scan)
                    if scan.sitemap_type == "urlset":
                        inspected_any_urlset = True
                        urlset_url_count += scan.url_count
                        if scan.matched_target:
                            matched_final_url = True
                    elif scan.sitemap_type == "sitemapindex":
                        incomplete_search = True
    else:
        # Deep mode: prioritized traversal across nested <sitemapindex> trees up to deep_max_sitemaps_to_check
        max_deep_sitemaps = max(1, cfg.deep_max_sitemaps_to_check)
        queue: list[tuple[tuple[int, int, int, int], str, bool]] = []
        enqueued: set[str] = set()
        seq = 0

        for idx, candidate in enumerate(deduped_sitemaps):
            if candidate not in enqueued:
                enqueued.add(candidate)
                heapq.heappush(queue, ((0, 0, 0, idx), candidate, False))
                seq += 1

        while queue and (not matched_final_url or sample_candidates_out is not None):
            if sitemaps_checked >= max_deep_sitemaps:
                incomplete_search = True
                findings.append(
                    ValidationFinding(
                        code="sitemap_traversal_capped",
                        severity="warning",
                        message=f"Deep sitemap traversal reached the configured cap of {max_deep_sitemaps} sitemaps.",
                        target=primary_sitemap_url,
                    )
                )
                break

            if deadline is not None:
                remaining_time = deadline - time.monotonic()
                if remaining_time <= 0:
                    budget_exceeded = True
                    incomplete_search = True
                    break
            else:
                remaining_time = None

            _, candidate, is_child = heapq.heappop(queue)
            if candidate in visited_sitemaps:
                continue
            visited_sitemaps.add(candidate)
            sitemaps_checked += 1

            try:
                coro = _fetch_and_scan_sitemap(
                    client,
                    candidate,
                    target_normalized_url=normalized_final_url,
                    max_decompressed_bytes=cfg.max_sitemap_decompressed_bytes,
                    max_protocol_bytes=cfg.max_sitemap_protocol_bytes,
                    max_entries=cfg.max_sitemap_entries,
                    validate_url=validate_url,
                    collect_sample_candidates=sample_candidates_out is not None,
                    max_candidates_per_section=cfg.site_sample_max_candidates_per_section,
                    max_total_candidates=cfg.site_sample_max_total_candidates,
                )
                resolved_url, found, scan = (
                    await asyncio.wait_for(coro, timeout=remaining_time)
                    if remaining_time is not None
                    else await coro
                )
            except asyncio.TimeoutError:
                budget_exceeded = True
                incomplete_search = True
                break

            visited_sitemaps.add(resolved_url)
            if found:
                sitemap_found = True
            if scan.error:
                _record_sitemap_error(candidate, scan, is_child=is_child)
                continue
            if scan.valid:
                if not sitemap_valid:
                    primary_sitemap_url = resolved_url
                    primary_sitemap_type = scan.sitemap_type
                sitemap_valid = True
                _merge_scan_metrics(resolved_url, scan)

                if scan.sitemap_type == "urlset":
                    inspected_any_urlset = True
                    urlset_url_count += scan.url_count
                    if scan.matched_target:
                        matched_final_url = True
                elif scan.sitemap_type == "sitemapindex":
                    fallback_index_count += scan.url_count
                    for child_loc in scan.child_sitemaps:
                        resolved_child = urljoin(resolved_url, child_loc)
                        if resolved_child not in visited_sitemaps and resolved_child not in enqueued:
                            enqueued.add(resolved_child)
                            same_host, neg_prefix, _ = _child_sitemap_priority(resolved_child, final_url, seq)
                            heapq.heappush(queue, ((1, same_host, neg_prefix, seq), resolved_child, True))
                            seq += 1

    if budget_exceeded:
        msg = "Deep discovery stopped early because the wall-clock time budget expired."
        issues.append(msg)
        findings.append(
            ValidationFinding(
                code="discovery_budget_exceeded",
                severity="warning",
                message=msg,
                target=primary_sitemap_url,
            )
        )

    if matched_final_url:
        final_url_in_sitemap: bool | None = True
    elif incomplete_search or not inspected_any_urlset:
        final_url_in_sitemap = None
    else:
        final_url_in_sitemap = False
        not_found_msg = f"Audited URL ({final_url}) was not found in inspected sitemaps."
        issues.append(not_found_msg)
        findings.append(
            ValidationFinding(
                code="sitemap_url_not_found",
                severity="warning",
                message=not_found_msg,
                target=final_url,
            )
        )

    total_url_count = urlset_url_count if urlset_url_count > 0 else fallback_index_count
    effective_lastmod_count = urlset_lastmod_count if urlset_url_count > 0 else index_lastmod_count
    lastmod_coverage: float | None = None

    if sitemap_valid and total_url_count > 0:
        lastmod_coverage = round(min(1.0, effective_lastmod_count / total_url_count), 3)
        if total_future_lastmod > 0:
            sample_suffix = f" (e.g., {sample_future_lastmod})" if sample_future_lastmod else ""
            future_msg = (
                f"Sitemap contains {total_future_lastmod} <lastmod> timestamp(s) more than "
                f"{SITEMAP_FUTURE_SKEW_HOURS} hours in the future{sample_suffix}."
            )
            issues.append(future_msg)
            findings.append(
                ValidationFinding(
                    code="sitemap_lastmod_in_future",
                    severity="warning",
                    message=future_msg,
                    target=sample_future_lastmod or primary_sitemap_url,
                )
            )
        if total_invalid_lastmod > 0:
            invalid_msg = f"Sitemap contains {total_invalid_lastmod} invalid <lastmod> timestamp(s)."
            issues.append(invalid_msg)
            findings.append(
                ValidationFinding(
                    code="sitemap_lastmod_invalid",
                    severity="warning",
                    message=invalid_msg,
                    target=primary_sitemap_url,
                )
            )
        if effective_lastmod_count == 0:
            findings.append(
                ValidationFinding(
                    code="sitemap_lastmod_missing",
                    severity="warning",
                    message="Sitemap entries do not include valid <lastmod> timestamps.",
                    target=primary_sitemap_url,
                )
            )
        elif effective_lastmod_count < total_url_count:
            findings.append(
                ValidationFinding(
                    code="sitemap_lastmod_partial",
                    severity="info",
                    message=(
                        f"Only {effective_lastmod_count} of {total_url_count} sitemap entries "
                        "include valid <lastmod> timestamps."
                    ),
                    target=primary_sitemap_url,
                )
            )
        if latest_dt is not None and latest_dt < datetime.now(timezone.utc) - timedelta(days=SITEMAP_STALE_DAYS):
            findings.append(
                ValidationFinding(
                    code="sitemap_lastmod_stale",
                    severity="warning",
                    message=(
                        f"Most recent sitemap <lastmod> ({latest_lastmod}) is older than "
                        f"{SITEMAP_STALE_DAYS} days."
                    ),
                    target=primary_sitemap_url,
                )
            )

    if total_invalid_loc > 0:
        sample_suffix = f" (e.g., {sample_invalid_loc})" if sample_invalid_loc else ""
        invalid_loc_msg = (
            f"Sitemap contains {total_invalid_loc} invalid <loc> URL(s) lacking absolute HTTP(S) syntax{sample_suffix}."
        )
        issues.append(invalid_loc_msg)
        findings.append(
            ValidationFinding(
                code="sitemap_loc_invalid",
                severity="warning",
                message=invalid_loc_msg,
                target=sample_invalid_loc or primary_sitemap_url,
            )
        )
    if total_cross_host_loc > 0:
        sample_suffix = f" (e.g., {sample_cross_host_loc})" if sample_cross_host_loc else ""
        cross_host_msg = (
            f"Sitemap contains {total_cross_host_loc} cross-host <loc> URL(s) outside the sitemap host scope{sample_suffix}."
        )
        issues.append(cross_host_msg)
        findings.append(
            ValidationFinding(
                code="sitemap_loc_cross_host",
                severity="warning",
                message=cross_host_msg,
                target=sample_cross_host_loc or primary_sitemap_url,
            )
        )
    if total_malformed_hreflang > 0:
        sample_suffix = f" (e.g., {sample_malformed_hreflang})" if sample_malformed_hreflang else ""
        hreflang_msg = (
            f"Sitemap contains {total_malformed_hreflang} malformed <xhtml:link> hreflang alternate(s){sample_suffix}."
        )
        issues.append(hreflang_msg)
        findings.append(
            ValidationFinding(
                code="sitemap_hreflang_malformed",
                severity="warning",
                message=hreflang_msg,
                target=sample_malformed_hreflang or primary_sitemap_url,
            )
        )
    if total_malformed_news > 0:
        sample_suffix = f" (e.g., {sample_malformed_news})" if sample_malformed_news else ""
        news_msg = (
            f"Sitemap contains {total_malformed_news} malformed <news:news> extension entry(ies){sample_suffix}."
        )
        issues.append(news_msg)
        findings.append(
            ValidationFinding(
                code="sitemap_news_malformed",
                severity="warning",
                message=news_msg,
                target=sample_malformed_news or primary_sitemap_url,
            )
        )

    passed = sitemap_valid and total_url_count > 0 and final_url_in_sitemap is not False
    return DiscoveryReport(
        sitemap_url=primary_sitemap_url,
        sitemap_source=sitemap_source,
        sitemap_found=sitemap_found,
        sitemap_valid=sitemap_valid,
        sitemap_type=primary_sitemap_type,
        url_count=total_url_count,
        latest_lastmod=latest_lastmod,
        target_lastmod=target_lastmod,
        lastmod_coverage=lastmod_coverage,
        future_lastmod_count=total_future_lastmod,
        sitemaps_checked=sitemaps_checked,
        final_url_in_sitemap=final_url_in_sitemap,
        sitemap_truncated=any_sitemap_truncated,
        hreflang_link_count=total_hreflang_links,
        news_entry_count=total_news_entries,
        feeds=feeds,
        reachable_feed_count=reachable_feed_count,
        markdown_alternates=markdown_alternates,
        vary_accept=vary_accept,
        passed=passed,
        issues=issues,
        findings=findings,
        error=None if sitemap_valid else first_error,
    )
