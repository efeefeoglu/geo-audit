"""Dedicated llms.txt and llms-full.txt auditing module.

Owns candidate discovery (root, audited subpath, HTTP Link headers, HTML link
elements), Markdown structure analysis (including ``## Optional`` section splits),
BPE token budget accounting with truncation warnings, SSRF-safe link probing,
cross-file parity comparison, and ``robots.txt`` AI crawler cross-checks.
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, field
import re
import time
from typing import Literal
from urllib.parse import urljoin, urlsplit, urlunsplit

from bs4 import BeautifulSoup
import httpx
from markdown_it import MarkdownIt

from .ai_policy import AI_AGENT_CATEGORIES
from .config import settings
from .dom_snapshot import WORD_RE
from .http_links import parse_link_headers
from .models import (
    LLMsDiscoverySource,
    LLMsFileReport,
    LLMsLinkCheck,
    LLMsLinkCheckMode,
    LLMsParityReport,
    LLMsReport,
    ValidationFinding,
)
from .robots_parser import RobotsTxtParser
from .security import validate_public_url
from .token_budget import BPE_ENCODING_NAME, count_bpe_tokens, evaluate_token_budget

UrlValidator = Callable[[str], Awaitable[None]]
FetchTextFn = Callable[..., Awaitable[tuple[httpx.Response, str, int, bool]]]

AI_AGENTS = tuple(AI_AGENT_CATEGORIES)
ALLOWED_LLMS_MEDIA_TYPES = frozenset(
    {"text/plain", "text/markdown", "text/x-markdown", "application/octet-stream"}
)
HTML_MEDIA_TYPES = frozenset({"text/html", "application/xhtml+xml"})
HTML_BODY_PREFIX_RE = re.compile(
    r"^\s*(?:<!doctype\s+html\b|<html\b|<head\b|<body\b|<h1\b|<div\b|<section\b|<main\b|<meta\b|<title\b)",
    re.IGNORECASE,
)
_HEADING_NORM_RE = re.compile(r"[^\w\s]")
LLMS_LINK_RELATIONS = frozenset({"llms-txt", "llms", "llms-full-txt", "llms-full"})
MAX_LLMS_DISCOVERY_CANDIDATES = 6
MAX_LLMS_REDIRECTS = 5


@dataclass
class _LLMsCandidate:
    url: str
    discovery_source: LLMsDiscoverySource
    explicit: bool = False


@dataclass
class _ParsedLLMsLink:
    url: str
    valid_syntax: bool
    has_description: bool = False
    error: str | None = None
    text: str = ""


@dataclass
class _LLMsMarkdownAnalysis:
    has_h1: bool = False
    h1_title: str | None = None
    h2_headings: list[str] = field(default_factory=list)
    has_blockquote_summary: bool = False
    section_count: int = 0
    link_count: int = 0
    invalid_link_count: int = 0
    described_link_count: int = 0
    body_word_count: int = 0
    body_paragraph_count: int = 0
    valid_links: list[str] = field(default_factory=list)
    md_links: list[str] = field(default_factory=list)
    parsed_links: list[_ParsedLLMsLink] = field(default_factory=list)
    required_text: str = ""
    optional_text: str = ""


@dataclass
class _LinkProbeResult:
    reachable: bool
    status_code: int | None = None
    error: str | None = None
    ssrf_blocked: bool = False


def _normalize_media_type(content_type: str | None) -> str | None:
    if not content_type:
        return None
    media_type = content_type.split(";", 1)[0].strip().lower()
    return media_type or None


def _looks_like_html(text: str) -> bool:
    return bool(HTML_BODY_PREFIX_RE.match(text.lstrip("\ufeff")))


def _is_llms_full_url(url: str) -> bool:
    path = urlsplit(url).path.rstrip("/").lower()
    return path.endswith("/llms-full.txt") or path == "llms-full.txt"


def _is_llms_index_url(url: str) -> bool:
    path = urlsplit(url).path.rstrip("/").lower()
    return path.endswith("/llms.txt") or path == "llms.txt"


def _is_llms_candidate_path(url: str) -> bool:
    return _is_llms_index_url(url) or _is_llms_full_url(url)


def _normalize_heading_text(text: str | None) -> str:
    if not text:
        return ""
    cleaned = _HEADING_NORM_RE.sub(" ", text.lower())
    return " ".join(cleaned.split())


def _origin_key(url: str) -> tuple[str, str, int] | None:
    try:
        parsed = urlsplit(url)
        port = parsed.port
    except ValueError:
        return None
    scheme = parsed.scheme.lower()
    hostname = (parsed.hostname or "").lower()
    if scheme not in {"http", "https"} or not hostname:
        return None
    effective_port = port if port is not None else (443 if scheme == "https" else 80)
    return scheme, hostname, effective_port


def _canonical_url_key(url: str) -> tuple[str, str, int, str, str] | None:
    try:
        parsed = urlsplit(url)
        port = parsed.port
    except ValueError:
        return None
    scheme = parsed.scheme.lower()
    hostname = (parsed.hostname or "").lower()
    if scheme not in {"http", "https"} or not hostname:
        return None
    effective_port = port if port is not None else (443 if scheme == "https" else 80)
    path = parsed.path or "/"
    return scheme, hostname, effective_port, path, parsed.query


def _directory_prefix(url: str) -> str:
    parsed = urlsplit(url)
    path = parsed.path or "/"
    if "/" not in path:
        return "/"
    prefix = path.rsplit("/", 1)[0]
    return f"{prefix}/" if prefix else "/"


def _site_root(url: str) -> str:
    parts = urlsplit(url)
    return urlunsplit((parts.scheme, parts.netloc, "/", "", ""))


def _estimate_tokens(text: str) -> int:
    """Compute exact cl100k_base BPE token count offline."""
    return count_bpe_tokens(text)


def _normalize_llms_link_with_error(raw_href: str | None, base_url: str | None) -> tuple[str | None, str | None]:
    if raw_href is None:
        return None, "Empty link URL"
    href = raw_href.strip()
    if not href:
        return None, "Empty link URL"
    if any(ch.isspace() or ord(ch) < 32 for ch in href):
        return None, "URL contains whitespace or control characters"

    try:
        parsed_raw = urlsplit(href)
    except ValueError:
        return None, "Malformed URL syntax"

    if parsed_raw.scheme:
        if parsed_raw.scheme.lower() not in {"http", "https"}:
            return None, f"Unsupported URL scheme '{parsed_raw.scheme.lower()}'"
        resolved = href
    else:
        if "://" in href:
            return None, "Malformed URL syntax"
        if not base_url:
            return None, "Relative URL cannot be resolved without a base URL"
        try:
            resolved = urljoin(base_url, href)
        except ValueError:
            return None, "Malformed relative URL"

    try:
        parsed = urlsplit(resolved)
        _ = parsed.port
    except ValueError:
        return None, "Malformed URL port or authority"

    scheme = parsed.scheme.lower()
    hostname = parsed.hostname
    if scheme not in {"http", "https"} or not parsed.netloc or not hostname:
        return None, "URL must be a valid HTTP(S) address with a hostname"
    if parsed.username or parsed.password:
        return None, "URLs containing credentials are not supported"
    if ".." in hostname or hostname.startswith("."):
        return None, "Invalid hostname in URL"

    return urlunsplit((scheme, parsed.netloc, parsed.path, parsed.query, "")), None


def _normalize_llms_link(raw_href: str | None, base_url: str | None) -> str | None:
    normalized, _ = _normalize_llms_link_with_error(raw_href, base_url)
    return normalized


def _has_list_link_description(children: Sequence[object], close_index: int) -> bool:
    trailing_parts: list[str] = []
    for token in children[close_index + 1 :]:
        token_type = getattr(token, "type", "")
        if token_type in {"link_open", "softbreak", "hardbreak"}:
            break
        if token_type in {"text", "code_inline"}:
            content = getattr(token, "content", "")
            if content:
                trailing_parts.append(content)
    trailing_text = "".join(trailing_parts).strip()
    if not trailing_text:
        return False
    return bool(WORD_RE.search(trailing_text))


def _extract_inline_plain_text(token: object) -> str:
    children = getattr(token, "children", None)
    if children:
        parts: list[str] = []
        for child in children:
            ctype = getattr(child, "type", "")
            if ctype in {"text", "code_inline"}:
                content = getattr(child, "content", "")
                if content:
                    parts.append(content)
            elif ctype in {"softbreak", "hardbreak"}:
                parts.append(" ")
        combined = "".join(parts).strip()
        if combined:
            return combined
    return str(getattr(token, "content", "") or "").strip()


def _split_required_and_optional_text(
    text: str,
    heading_spans: Sequence[tuple[int, str, str]],
) -> tuple[str, str]:
    """Split markdown text into required content vs ``## Optional`` section spans."""
    if not text:
        return "", ""

    has_optional = any(
        tag == "h2" and _normalize_heading_text(title) == "optional"
        for _, tag, title in heading_spans
    )
    if not has_optional:
        return text, ""

    lines = text.splitlines(keepends=True)
    total_lines = len(lines)
    required_parts: list[str] = []
    optional_parts: list[str] = []

    sorted_headings = sorted(heading_spans, key=lambda item: item[0])
    cursor = 0
    in_optional = False

    for start_line, tag, title in sorted_headings:
        bounded_line = max(cursor, min(start_line, total_lines))
        if bounded_line > cursor:
            segment = "".join(lines[cursor:bounded_line])
            if in_optional:
                optional_parts.append(segment)
            else:
                required_parts.append(segment)
            cursor = bounded_line

        if tag == "h2" and _normalize_heading_text(title) == "optional":
            in_optional = True
        elif tag in {"h1", "h2"}:
            in_optional = False

    if cursor < total_lines:
        segment = "".join(lines[cursor:total_lines])
        if in_optional:
            optional_parts.append(segment)
        else:
            required_parts.append(segment)

    return "".join(required_parts), "".join(optional_parts)


def analyze_llms_markdown(text: str, base_url: str | None = None) -> _LLMsMarkdownAnalysis:
    """Parse llms.txt Markdown capturing titles, sections, links, and Optional splits."""
    parser = MarkdownIt()
    # Allow AST parsing of all link schemes (e.g. javascript:, data:) so our
    # validator explicitly flags unsupported schemes instead of silently dropping them.
    parser.validateLink = lambda _url: True  # type: ignore[method-assign]
    tokens = parser.parse(text)
    analysis = _LLMsMarkdownAnalysis()
    blockquote_depth = 0
    list_item_depth = 0
    in_heading = False
    current_heading_tag: str | None = None
    current_heading_line: int | None = None
    in_paragraph = False
    paragraph_has_words = False
    seen_valid_links: set[str] = set()
    seen_md_links: set[str] = set()
    heading_spans: list[tuple[int, str, str]] = []

    for token in tokens:
        if token.type == "heading_open":
            in_heading = True
            current_heading_tag = token.tag
            current_heading_line = token.map[0] if token.map else None
            if token.tag == "h1":
                analysis.has_h1 = True
            elif token.tag == "h2":
                analysis.section_count += 1
        elif token.type == "heading_close":
            in_heading = False
            current_heading_tag = None
            current_heading_line = None
        elif token.type == "paragraph_open":
            in_paragraph = True
            paragraph_has_words = False
        elif token.type == "paragraph_close":
            if in_paragraph and not in_heading and paragraph_has_words:
                analysis.body_paragraph_count += 1
            in_paragraph = False
            paragraph_has_words = False
        elif token.type == "blockquote_open":
            blockquote_depth += 1
        elif token.type == "blockquote_close":
            blockquote_depth = max(0, blockquote_depth - 1)
        elif token.type == "list_item_open":
            list_item_depth += 1
        elif token.type == "list_item_close":
            list_item_depth = max(0, list_item_depth - 1)
        elif token.type in {"fence", "code_block"}:
            if not in_heading and token.content:
                analysis.body_word_count += len(WORD_RE.findall(token.content))
        elif token.type == "inline":
            if in_heading and current_heading_tag in {"h1", "h2"}:
                heading_text = _extract_inline_plain_text(token)
                if current_heading_tag == "h1" and analysis.h1_title is None and heading_text:
                    analysis.h1_title = heading_text
                elif current_heading_tag == "h2" and heading_text:
                    analysis.h2_headings.append(heading_text)
                if current_heading_line is not None and blockquote_depth == 0 and list_item_depth == 0:
                    heading_spans.append((current_heading_line, current_heading_tag, heading_text))

            if blockquote_depth > 0 and token.content.strip():
                analysis.has_blockquote_summary = True
            if not in_heading and token.content:
                words = len(WORD_RE.findall(token.content))
                if words > 0:
                    analysis.body_word_count += words
                    if in_paragraph:
                        paragraph_has_words = True
            if token.children:
                children = token.children
                open_link_stack: list[tuple[_ParsedLLMsLink, list[str]]] = []
                for idx, child in enumerate(children):
                    if child.type == "link_open":
                        raw_href = child.attrGet("href")
                        analysis.link_count += 1
                        normalized, syntax_error = _normalize_llms_link_with_error(raw_href, base_url)
                        if normalized is None:
                            analysis.invalid_link_count += 1
                            display_url = (raw_href or "").strip() or "(empty)"
                            entry = _ParsedLLMsLink(
                                url=display_url,
                                valid_syntax=False,
                                error=syntax_error,
                            )
                        else:
                            entry = _ParsedLLMsLink(
                                url=normalized,
                                valid_syntax=True,
                            )
                            if normalized not in seen_valid_links:
                                seen_valid_links.add(normalized)
                                analysis.valid_links.append(normalized)
                            if urlsplit(normalized).path.lower().endswith(".md") and normalized not in seen_md_links:
                                seen_md_links.add(normalized)
                                analysis.md_links.append(normalized)
                        analysis.parsed_links.append(entry)
                        open_link_stack.append((entry, []))
                    elif child.type == "link_close":
                        popped = open_link_stack.pop() if open_link_stack else None
                        if popped is not None:
                            entry, text_parts = popped
                            entry.text = "".join(text_parts).strip()
                        else:
                            entry = None
                        if list_item_depth > 0 and _has_list_link_description(children, idx):
                            analysis.described_link_count += 1
                            if entry is not None:
                                entry.has_description = True
                    elif open_link_stack and child.type in {"text", "code_inline"}:
                        content = getattr(child, "content", "")
                        if content:
                            open_link_stack[-1][1].append(content)

    analysis.required_text, analysis.optional_text = _split_required_and_optional_text(text, heading_spans)
    return analysis


def discover_llms_candidates(
    final_url: str,
    *,
    response_headers: httpx.Headers | Mapping[str, str] | None = None,
    html: str = "",
    max_candidates: int = MAX_LLMS_DISCOVERY_CANDIDATES,
) -> list[_LLMsCandidate]:
    """Discover bounded, deduplicated candidate llms.txt / llms-full.txt URLs."""
    root = _site_root(final_url)
    candidates: list[_LLMsCandidate] = []
    by_key: dict[tuple[str, str, int, str, str], _LLMsCandidate] = {}

    def _register(raw_url: str, source: LLMsDiscoverySource, *, explicit: bool) -> None:
        normalized = _normalize_llms_link(raw_url, final_url)
        if not normalized:
            return
        key = _canonical_url_key(normalized)
        if key is None:
            return
        existing = by_key.get(key)
        if existing is not None:
            # Prefer explicit HTTP Link header / HTML <link> attribution over implicit root/subpath.
            if source == "http_link_header" and existing.discovery_source != "http_link_header":
                existing.discovery_source = source
                existing.explicit = True
            elif source == "html_link" and existing.discovery_source in {"root", "subpath"}:
                existing.discovery_source = source
                existing.explicit = True
            elif explicit:
                existing.explicit = True
            return
        if len(candidates) >= max_candidates:
            return
        entry = _LLMsCandidate(url=normalized, discovery_source=source, explicit=explicit)
        by_key[key] = entry
        candidates.append(entry)

    # 1. Site root candidates (always probed and included)
    for name in ("llms.txt", "llms-full.txt"):
        _register(urljoin(root, name), "root", explicit=True)

    # 2. Audited subpath directory candidates when nested
    parsed_final = urlsplit(final_url)
    dir_prefix = _directory_prefix(final_url)
    if dir_prefix != "/" and parsed_final.scheme and parsed_final.netloc:
        for name in ("llms.txt", "llms-full.txt"):
            subpath_url = urlunsplit((parsed_final.scheme, parsed_final.netloc, f"{dir_prefix}{name}", "", ""))
            _register(subpath_url, "subpath", explicit=False)

    # 3. HTTP Link header candidates
    for link_entry in parse_link_headers(response_headers, base_url=final_url):
        if (link_entry.rel & LLMS_LINK_RELATIONS) or _is_llms_candidate_path(link_entry.url):
            _register(link_entry.url, "http_link_header", explicit=True)

    # 4. HTML <link> candidates
    if html:
        soup = BeautifulSoup(html, "html.parser")
        for tag in soup.find_all("link"):
            href = tag.get("href")
            if not isinstance(href, str) or not href.strip():
                continue
            raw_rel = tag.get("rel")
            if isinstance(raw_rel, str):
                rel_tokens = {tok.strip().lower() for tok in raw_rel.split() if tok.strip()}
            elif isinstance(raw_rel, list):
                rel_tokens = {str(tok).strip().lower() for tok in raw_rel if str(tok).strip()}
            else:
                rel_tokens = set()
            resolved = _normalize_llms_link(href, final_url)
            if not resolved:
                continue
            if (rel_tokens & LLMS_LINK_RELATIONS) or _is_llms_candidate_path(resolved):
                _register(resolved, "html_link", explicit=True)

    return candidates


async def _default_fetch_text(
    client: httpx.AsyncClient,
    url: str,
    *,
    validate_redirects: bool = True,
    validate_url: UrlValidator = validate_public_url,
) -> tuple[httpx.Response, str, int, bool]:
    current_url = url
    response = await client.get(current_url, follow_redirects=False)
    redirects = 0
    while validate_redirects and response.is_redirect:
        location = response.headers.get("location")
        if not location:
            break
        redirects += 1
        if redirects > MAX_LLMS_REDIRECTS:
            raise httpx.TooManyRedirects("Exceeded maximum redirects", request=response.request)
        next_url = urljoin(str(response.url), location)
        await validate_url(next_url)
        current_url = next_url
        response = await client.get(current_url, follow_redirects=False)

    response.raise_for_status()
    raw_content = response.content
    byte_length = len(raw_content)
    truncated = byte_length > settings.max_response_bytes
    content = raw_content[: settings.max_response_bytes]
    text = content.decode(response.encoding or "utf-8", errors="replace")
    return response, text, byte_length, truncated


async def probe_llms_link(
    client: httpx.AsyncClient,
    url: str,
    *,
    timeout: float,
    max_redirects: int,
    validate_url: UrlValidator = validate_public_url,
) -> _LinkProbeResult:
    """Probe a single link URL with SSRF-safe manual redirect validation."""
    deadline = time.monotonic() + timeout

    def _remaining_timeout() -> float:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise asyncio.TimeoutError()
        return remaining

    async def _request_with_redirects(method: Literal["HEAD", "GET"], start_url: str) -> tuple[int, str, str | None]:
        current_url = start_url
        hops = 0
        while True:
            await validate_url(current_url)
            step_timeout = _remaining_timeout()
            if method == "HEAD":
                response = await client.head(current_url, follow_redirects=False, timeout=step_timeout)
                status_code = int(response.status_code)
                is_redirect = response.is_redirect
                location = response.headers.get("location")
                response_url = str(response.url)
            else:
                async with client.stream(
                    "GET",
                    current_url,
                    follow_redirects=False,
                    timeout=step_timeout,
                ) as response:
                    status_code = int(response.status_code)
                    is_redirect = response.is_redirect
                    location = response.headers.get("location")
                    response_url = str(response.url)

            if is_redirect:
                if not location:
                    return status_code, current_url, "Redirect response missing Location header"
                hops += 1
                if hops > max_redirects:
                    raise httpx.TooManyRedirects(
                        "Exceeded maximum link probe redirects",
                        request=response.request,
                    )
                current_url = urljoin(response_url, location)
                continue

            return status_code, current_url, None

    try:
        status_code, final_url, redirect_error = await asyncio.wait_for(
            _request_with_redirects("HEAD", url),
            timeout=_remaining_timeout(),
        )
        if redirect_error is None and status_code in {405, 501}:
            status_code, _, redirect_error = await asyncio.wait_for(
                _request_with_redirects("GET", final_url),
                timeout=_remaining_timeout(),
            )
    except ValueError as exc:
        return _LinkProbeResult(reachable=False, status_code=None, error=str(exc), ssrf_blocked=True)
    except httpx.TooManyRedirects as exc:
        return _LinkProbeResult(
            reachable=False,
            status_code=None,
            error=str(exc) or "Exceeded maximum link probe redirects",
        )
    except (asyncio.TimeoutError, httpx.TimeoutException):
        return _LinkProbeResult(reachable=False, status_code=None, error="Request timed out")
    except httpx.HTTPError as exc:
        return _LinkProbeResult(
            reachable=False,
            status_code=None,
            error=str(exc) or exc.__class__.__name__,
        )

    if redirect_error is not None:
        return _LinkProbeResult(reachable=False, status_code=status_code, error=redirect_error)

    if 200 <= status_code < 400:
        return _LinkProbeResult(reachable=True, status_code=status_code)
    return _LinkProbeResult(reachable=False, status_code=status_code, error=f"HTTP {status_code}")


async def probe_llms_links(
    client: httpx.AsyncClient,
    urls: Sequence[str],
    *,
    mode: LLMsLinkCheckMode = "sampled",
    validate_url: UrlValidator = validate_public_url,
) -> tuple[dict[str, _LinkProbeResult], int, bool]:
    """Probe deduplicated HTTP(S) links honoring mode-specific caps and overall timeout budgets.

    Returns (probe_results_by_url, ssrf_blocked_count, was_capped_or_timed_out).
    """
    if mode == "syntax":
        return {}, 0, False

    if mode == "full":
        max_links = max(0, settings.llms_full_max_links_to_check)
        overall_budget = max(0.0, settings.llms_full_probe_budget_seconds)
    else:
        max_links = max(0, settings.llms_max_links_to_check)
        overall_budget = max(0.0, settings.llms_sampled_probe_budget_seconds)

    targets = list(urls[:max_links])
    was_capped = len(urls) > len(targets)
    if not targets:
        return {}, 0, was_capped
    if overall_budget <= 0:
        return {}, 0, True

    semaphore = asyncio.Semaphore(max(1, settings.llms_link_check_concurrency))
    probe_timeout = settings.llms_link_probe_timeout_seconds
    max_redirects = settings.llms_link_max_redirect_hops
    overall_deadline = time.monotonic() + overall_budget

    async def _bounded_probe(target_url: str) -> tuple[str, _LinkProbeResult | None]:
        async with semaphore:
            remaining = overall_deadline - time.monotonic()
            if remaining <= 0:
                return target_url, None
            step_timeout = min(probe_timeout, remaining)
            result = await probe_llms_link(
                client,
                target_url,
                timeout=step_timeout,
                max_redirects=max_redirects,
                validate_url=validate_url,
            )
            return target_url, result

    raw_results = await asyncio.gather(*(_bounded_probe(target) for target in targets))
    probe_results: dict[str, _LinkProbeResult] = {}
    for target_url, result in raw_results:
        if result is None:
            was_capped = True
            continue
        probe_results[target_url] = result

    ssrf_blocked_count = sum(1 for result in probe_results.values() if result.ssrf_blocked)
    return probe_results, ssrf_blocked_count, was_capped


def _build_llms_link_checks(
    parsed_links: Sequence[_ParsedLLMsLink],
    probe_results: Mapping[str, _LinkProbeResult],
    *,
    robots_parser: RobotsTxtParser | None = None,
    site_origin: tuple[str, str, int] | None = None,
) -> tuple[list[LLMsLinkCheck], bool]:
    """Build bounded per-link diagnostic records deduplicating valid URLs in first-seen order."""
    entries: list[LLMsLinkCheck] = []
    valid_by_url: dict[str, LLMsLinkCheck] = {}

    for parsed in parsed_links:
        if parsed.valid_syntax:
            existing = valid_by_url.get(parsed.url)
            if existing is not None:
                if parsed.has_description and not existing.has_description:
                    existing.has_description = True
                continue
            probe = probe_results.get(parsed.url)
            blocked_agents: list[str] = []
            if robots_parser is not None and site_origin is not None and _origin_key(parsed.url) == site_origin:
                blocked_agents = [
                    agent for agent in AI_AGENTS if not robots_parser.can_fetch(agent, parsed.url)
                ]
            record = LLMsLinkCheck(
                url=parsed.url,
                valid_syntax=True,
                has_description=parsed.has_description,
                reachable=probe.reachable if probe is not None else None,
                status_code=probe.status_code if probe is not None else None,
                error=probe.error if probe is not None else None,
                robots_blocked_agents=blocked_agents,
            )
            valid_by_url[parsed.url] = record
            entries.append(record)
        else:
            entries.append(
                LLMsLinkCheck(
                    url=parsed.url,
                    valid_syntax=False,
                    has_description=parsed.has_description,
                    reachable=None,
                    status_code=None,
                    error=parsed.error,
                )
            )

    max_reported = max(0, settings.llms_max_link_checks_reported)
    truncated = len(entries) > max_reported
    return entries[:max_reported], truncated


def _format_agent_list(agents: Sequence[str], *, limit: int = 5) -> str:
    shown = ", ".join(agents[:limit])
    if len(agents) > limit:
        return f"{shown} (+{len(agents) - limit} more)"
    return shown


def evaluate_llms_report_passed(llms_files: Sequence[LLMsFileReport]) -> bool:
    found_files = [item for item in llms_files if item.found]
    if not found_files:
        return False
    has_valid_file = any(
        item.valid_markdown and item.invalid_link_count == 0 and item.broken_link_count == 0
        for item in found_files
    )
    has_critical_failure = any(
        not item.valid_markdown or item.invalid_link_count > 0 or item.broken_link_count > 0
        for item in found_files
    )
    return has_valid_file and not has_critical_failure


async def _check_llms_file_with_analysis(
    client: httpx.AsyncClient,
    url: str,
    *,
    link_check_mode: LLMsLinkCheckMode = "sampled",
    discovery_source: LLMsDiscoverySource | None = None,
    robots_parser: RobotsTxtParser | None = None,
    site_origin: tuple[str, str, int] | None = None,
    validate_url: UrlValidator = validate_public_url,
    fetch_text: FetchTextFn | None = None,
    validate_initial_url: bool = False,
) -> tuple[LLMsFileReport, _LLMsMarkdownAnalysis | None, str]:
    try:
        if validate_initial_url:
            await validate_url(url)

        if fetch_text is not None:
            response, text, byte_length, truncated = await fetch_text(client, url, validate_redirects=True)
        else:
            response, text, byte_length, truncated = await _default_fetch_text(
                client,
                url,
                validate_redirects=True,
                validate_url=validate_url,
            )

        media_type = _normalize_media_type(response.headers.get("content-type"))
        is_full = _is_llms_full_url(url)
        token_budget = (
            settings.llms_full_txt_token_budget if is_full else settings.llms_txt_token_budget
        )
        issues: list[str] = []

        file_robots_blocked: list[str] = []
        if robots_parser is not None and site_origin is not None and _origin_key(url) == site_origin:
            file_robots_blocked = [
                agent for agent in AI_AGENTS if not robots_parser.can_fetch(agent, url)
            ]

        if media_type in HTML_MEDIA_TYPES:
            issues.append(f"Returned {media_type} instead of Markdown or plain text")
        elif media_type is not None and media_type not in ALLOWED_LLMS_MEDIA_TYPES:
            issues.append(f"Unsupported Content-Type '{media_type}'; expected Markdown or plain text")
        elif _looks_like_html(text):
            issues.append("Returned HTML document instead of Markdown or plain text")

        if issues:
            budget_eval = evaluate_token_budget(
                text,
                budget=token_budget,
                truncated=truncated,
                byte_length=byte_length,
            )
            if budget_eval.warning:
                issues.append(budget_eval.warning)
            if file_robots_blocked:
                issues.append(
                    f"robots.txt blocks {len(file_robots_blocked)} AI crawler(s) from accessing this file: "
                    f"{_format_agent_list(file_robots_blocked)}"
                )
            return (
                LLMsFileReport(
                    url=url,
                    found=True,
                    valid_markdown=False,
                    has_h1=False,
                    content_type=media_type,
                    byte_length=byte_length,
                    truncated=truncated,
                    link_check_mode=link_check_mode,
                    estimated_tokens=budget_eval.estimated_tokens,
                    required_tokens=budget_eval.required_tokens,
                    optional_tokens=budget_eval.optional_tokens,
                    token_count_truncated=budget_eval.token_count_truncated,
                    token_encoding=BPE_ENCODING_NAME,
                    token_budget_tier=budget_eval.token_budget_tier,
                    exceeds_token_budget=budget_eval.exceeds_token_budget,
                    discovery_source=discovery_source,
                    robots_blocked_agents=file_robots_blocked,
                    issues=issues,
                ),
                None,
                text,
            )

        base_url = str(getattr(response, "url", "") or url)
        analysis = analyze_llms_markdown(text, base_url=base_url)
        budget_eval = evaluate_token_budget(
            text,
            budget=token_budget,
            required_text=analysis.required_text,
            optional_text=analysis.optional_text,
            truncated=truncated,
            byte_length=byte_length,
        )

        if not analysis.has_h1:
            issues.append("Missing H1 title heading")

        if is_full:
            has_substantive_body = (
                analysis.body_word_count >= settings.llms_full_min_body_words
                and (analysis.section_count > 0 or analysis.body_paragraph_count >= 2)
            ) or (truncated and analysis.body_word_count > 0)
            if not has_substantive_body:
                issues.append(
                    "llms-full.txt appears to be a stub; expected substantive body content "
                    f"(at least {settings.llms_full_min_body_words} non-heading words with an H2 "
                    "section or multiple paragraphs)"
                )
            valid_markdown = analysis.has_h1 and has_substantive_body
        else:
            if not analysis.has_blockquote_summary and analysis.section_count == 0:
                issues.append("Missing blockquote summary or H2 section headings")
            if analysis.link_count == 0:
                issues.append("Missing Markdown links")
            valid_link_count = analysis.link_count - analysis.invalid_link_count
            valid_markdown = (
                analysis.has_h1
                and (analysis.has_blockquote_summary or analysis.section_count > 0)
                and valid_link_count > 0
            )

        if analysis.invalid_link_count > 0:
            issues.append(
                f"Found {analysis.invalid_link_count} invalid Markdown link(s) "
                "(unsupported scheme or malformed URL)"
            )

        probe_results, ssrf_blocked_count, probed_truncated = await probe_llms_links(
            client,
            analysis.valid_links,
            mode=link_check_mode,
            validate_url=validate_url,
        )
        checked_link_count = len(probe_results)
        broken_link_count = sum(1 for result in probe_results.values() if not result.reachable)
        link_checks, reported_truncated = _build_llms_link_checks(
            analysis.parsed_links,
            probe_results,
            robots_parser=robots_parser,
            site_origin=site_origin,
        )
        link_checks_truncated = probed_truncated or reported_truncated

        if broken_link_count > 0:
            ssrf_note = (
                f" ({ssrf_blocked_count} blocked by SSRF protection)"
                if ssrf_blocked_count > 0
                else ""
            )
            issues.append(
                f"Found {broken_link_count} broken or unreachable link(s) out of "
                f"{checked_link_count} checked{ssrf_note}"
            )

        if budget_eval.warning:
            issues.append(budget_eval.warning)

        if file_robots_blocked:
            issues.append(
                f"robots.txt blocks {len(file_robots_blocked)} AI crawler(s) from accessing this file: "
                f"{_format_agent_list(file_robots_blocked)}"
            )

        blocked_links = [lc for lc in link_checks if lc.robots_blocked_agents]
        if blocked_links:
            blocked_link_agents_set: set[str] = set()
            for lc in blocked_links:
                blocked_link_agents_set.update(lc.robots_blocked_agents)
            ordered_link_agents = [agent for agent in AI_AGENTS if agent in blocked_link_agents_set]
            issues.append(
                f"robots.txt blocks AI crawler(s) on {len(blocked_links)} same-origin linked URL(s): "
                f"{_format_agent_list(ordered_link_agents)}"
            )

        return (
            LLMsFileReport(
                url=url,
                found=True,
                valid_markdown=valid_markdown,
                has_h1=analysis.has_h1,
                content_type=media_type,
                byte_length=byte_length,
                truncated=truncated,
                has_blockquote_summary=analysis.has_blockquote_summary,
                section_count=analysis.section_count,
                link_count=analysis.link_count,
                invalid_link_count=analysis.invalid_link_count,
                checked_link_count=checked_link_count,
                broken_link_count=broken_link_count,
                described_link_count=analysis.described_link_count,
                link_check_mode=link_check_mode,
                link_checks=link_checks,
                link_checks_truncated=link_checks_truncated,
                estimated_tokens=budget_eval.estimated_tokens,
                required_tokens=budget_eval.required_tokens,
                optional_tokens=budget_eval.optional_tokens,
                token_count_truncated=budget_eval.token_count_truncated,
                token_encoding=BPE_ENCODING_NAME,
                token_budget_tier=budget_eval.token_budget_tier,
                exceeds_token_budget=budget_eval.exceeds_token_budget,
                discovery_source=discovery_source,
                robots_blocked_agents=file_robots_blocked,
                issues=issues,
            ),
            analysis,
            text,
        )
    except ValueError as exc:
        return (
            LLMsFileReport(
                url=url,
                found=False,
                valid_markdown=False,
                has_h1=False,
                link_check_mode=link_check_mode,
                discovery_source=discovery_source,
                error=str(exc),
            ),
            None,
            "",
        )
    except httpx.HTTPStatusError as exc:
        return (
            LLMsFileReport(
                url=url,
                found=False,
                valid_markdown=False,
                has_h1=False,
                link_check_mode=link_check_mode,
                discovery_source=discovery_source,
                error=f"HTTP {exc.response.status_code}",
            ),
            None,
            "",
        )
    except httpx.HTTPError as exc:
        return (
            LLMsFileReport(
                url=url,
                found=False,
                valid_markdown=False,
                has_h1=False,
                link_check_mode=link_check_mode,
                discovery_source=discovery_source,
                error=str(exc),
            ),
            None,
            "",
        )


async def check_llms_file(
    client: httpx.AsyncClient,
    url: str,
    *,
    link_check_mode: LLMsLinkCheckMode = "sampled",
    discovery_source: LLMsDiscoverySource | None = None,
    robots_parser: RobotsTxtParser | None = None,
    site_origin: tuple[str, str, int] | None = None,
    validate_url: UrlValidator = validate_public_url,
    fetch_text: FetchTextFn | None = None,
    validate_initial_url: bool = False,
) -> LLMsFileReport:
    """Fetch, parse, and validate a single llms.txt or llms-full.txt file."""
    report, _, _ = await _check_llms_file_with_analysis(
        client,
        url,
        link_check_mode=link_check_mode,
        discovery_source=discovery_source,
        robots_parser=robots_parser,
        site_origin=site_origin,
        validate_url=validate_url,
        fetch_text=fetch_text,
        validate_initial_url=validate_initial_url,
    )
    return report


def evaluate_llms_parity(
    entries: Sequence[tuple[LLMsFileReport, _LLMsMarkdownAnalysis | None, str]],
) -> LLMsParityReport | None:
    """Compare paired llms.txt and llms-full.txt files for structural and size parity."""
    index_by_dir: dict[tuple[tuple[str, str, int] | None, str], tuple[LLMsFileReport, _LLMsMarkdownAnalysis, str]] = {}
    full_by_dir: dict[tuple[tuple[str, str, int] | None, str], tuple[LLMsFileReport, _LLMsMarkdownAnalysis, str]] = {}

    for report, analysis, text in entries:
        if not report.found or analysis is None:
            continue
        dir_key = (_origin_key(report.url), _directory_prefix(report.url))
        if _is_llms_full_url(report.url):
            full_by_dir.setdefault(dir_key, (report, analysis, text))
        elif _is_llms_index_url(report.url):
            index_by_dir.setdefault(dir_key, (report, analysis, text))

    paired_keys = [key for key in index_by_dir if key in full_by_dir]
    if not paired_keys:
        return None

    # Prefer site root pair ('/') when available.
    paired_keys.sort(key=lambda key: (0 if key[1] == "/" else 1, key[1]))
    chosen_key = paired_keys[0]
    llms_report, llms_analysis, _ = index_by_dir[chosen_key]
    full_report, full_analysis, full_text = full_by_dir[chosen_key]

    issues: list[str] = []

    llms_h1_norm = _normalize_heading_text(llms_analysis.h1_title)
    full_h1_norm = _normalize_heading_text(full_analysis.h1_title)
    if llms_h1_norm and full_h1_norm:
        h1_title_match: bool | None = llms_h1_norm == full_h1_norm
        if not h1_title_match:
            issues.append(
                f"H1 title mismatch between llms.txt ('{llms_analysis.h1_title}') "
                f"and llms-full.txt ('{full_analysis.h1_title}')"
            )
    elif llms_h1_norm or full_h1_norm:
        h1_title_match = False
        issues.append("H1 title is missing in one of the paired llms.txt / llms-full.txt files")
    else:
        h1_title_match = None

    llms_required_h2 = [
        heading for heading in llms_analysis.h2_headings if _normalize_heading_text(heading) != "optional"
    ]
    full_h2_norm_set = {_normalize_heading_text(heading) for heading in full_analysis.h2_headings}
    missing_h2_headings: list[str] = []
    if llms_required_h2:
        for heading in llms_required_h2:
            if _normalize_heading_text(heading) not in full_h2_norm_set:
                missing_h2_headings.append(heading)
        h2_overlap_ratio: float | None = round(
            (len(llms_required_h2) - len(missing_h2_headings)) / len(llms_required_h2),
            4,
        )
        if missing_h2_headings:
            issues.append(
                f"llms-full.txt is missing {len(missing_h2_headings)} H2 heading(s) from llms.txt: "
                f"{', '.join(missing_h2_headings[:5])}"
            )
    else:
        h2_overlap_ratio = 1.0 if not full_analysis.h2_headings else None

    llms_words = llms_analysis.body_word_count
    full_words = full_analysis.body_word_count
    word_count_ratio = round(full_words / llms_words, 4) if llms_words > 0 else None

    llms_tokens = llms_report.estimated_tokens
    full_tokens = full_report.estimated_tokens
    token_count_ratio = round(full_tokens / llms_tokens, 4) if llms_tokens > 0 else None

    full_smaller_than_index = (not full_report.truncated) and (
        full_words < llms_words or full_tokens < llms_tokens
    )
    if full_smaller_than_index:
        issues.append(
            f"llms-full.txt is smaller than llms.txt "
            f"({full_words:,} vs {llms_words:,} words; {full_tokens:,} vs {llms_tokens:,} tokens)"
        )

    md_links = llms_analysis.md_links
    md_link_count = len(md_links)
    covered_md_link_count = 0
    if md_link_count > 0:
        full_text_lower = full_text.lower()
        full_text_norm = _normalize_heading_text(full_text)
        full_link_set = set(full_analysis.valid_links)
        link_text_by_url = {
            parsed.url: _normalize_heading_text(parsed.text)
            for parsed in llms_analysis.parsed_links
            if parsed.valid_syntax and parsed.text
        }
        for md_url in md_links:
            md_path = urlsplit(md_url).path.lower()
            filename_stem = md_path.rsplit("/", 1)[-1]
            if filename_stem.endswith(".md"):
                filename_stem = filename_stem[:-3]
            stem_norm = _normalize_heading_text(filename_stem.replace("-", " ").replace("_", " "))
            link_label_norm = link_text_by_url.get(md_url, "")
            is_covered = (
                md_url in full_link_set
                or md_url.lower() in full_text_lower
                or (md_path and md_path in full_text_lower)
                or (stem_norm and stem_norm in full_h2_norm_set)
                or (link_label_norm and link_label_norm in full_h2_norm_set)
                or (link_label_norm and link_label_norm in full_text_norm)
            )
            if is_covered:
                covered_md_link_count += 1
        md_link_coverage_ratio: float | None = round(covered_md_link_count / md_link_count, 4)
        if covered_md_link_count < md_link_count:
            issues.append(
                f"llms-full.txt covers {covered_md_link_count} of {md_link_count} .md link target(s) from llms.txt"
            )
    else:
        md_link_coverage_ratio = None

    passed = (
        h1_title_match is not False
        and not missing_h2_headings
        and not full_smaller_than_index
    )

    return LLMsParityReport(
        llms_url=llms_report.url,
        llms_full_url=full_report.url,
        h1_title_match=h1_title_match,
        llms_h1_title=llms_analysis.h1_title,
        llms_full_h1_title=full_analysis.h1_title,
        h2_overlap_ratio=h2_overlap_ratio,
        missing_h2_headings=missing_h2_headings,
        word_count_ratio=word_count_ratio,
        token_count_ratio=token_count_ratio,
        full_smaller_than_index=full_smaller_than_index,
        md_link_count=md_link_count,
        covered_md_link_count=covered_md_link_count,
        md_link_coverage_ratio=md_link_coverage_ratio,
        passed=passed,
        issues=issues,
    )


def build_llms_findings(
    files: Sequence[LLMsFileReport],
    parity: LLMsParityReport | None,
    passed: bool,
) -> list[ValidationFinding]:
    """Build structured ValidationFinding records from LLMsFileReport and LLMsParityReport results."""
    findings: list[ValidationFinding] = []
    found_files = [report for report in files if report.found]

    if not found_files:
        primary_target = files[0].url if files else None
        findings.append(
            ValidationFinding(
                code="llms_not_found",
                severity="warning",
                message="No llms.txt or llms-full.txt file was found.",
                target=primary_target,
            )
        )
        for report in files:
            if report.error and report.error != "HTTP 404":
                findings.append(
                    ValidationFinding(
                        code="llms_fetch_error",
                        severity="warning",
                        message=f"Failed to fetch {report.url}: {report.error}.",
                        target=report.url,
                    )
                )
        return findings

    for report in found_files:
        if not report.valid_markdown:
            findings.append(
                ValidationFinding(
                    code="llms_invalid_markdown",
                    severity="error",
                    message=f"{report.url} does not contain valid Markdown.",
                    target=report.url,
                )
            )
        if report.truncated:
            findings.append(
                ValidationFinding(
                    code="llms_truncated",
                    severity="warning",
                    message=f"{report.url} exceeded the maximum response size and was truncated.",
                    target=report.url,
                )
            )
        if not report.has_h1:
            findings.append(
                ValidationFinding(
                    code="llms_missing_h1",
                    severity="warning",
                    message=f"{report.url} is missing a top-level H1 heading.",
                    target=report.url,
                )
            )
        if report.invalid_link_count > 0:
            findings.append(
                ValidationFinding(
                    code="llms_invalid_links",
                    severity="warning",
                    message=f"{report.url} contains {report.invalid_link_count} link(s) with invalid URL syntax.",
                    target=report.url,
                )
            )
        if report.broken_link_count > 0:
            findings.append(
                ValidationFinding(
                    code="llms_broken_links",
                    severity="warning",
                    message=f"{report.url} contains {report.broken_link_count} unreachable link(s).",
                    target=report.url,
                )
            )
        if report.exceeds_token_budget:
            findings.append(
                ValidationFinding(
                    code="llms_token_budget_exceeded",
                    severity="warning",
                    message=(
                        f"{report.url} exceeds recommended token budget "
                        f"({report.estimated_tokens} estimated tokens)."
                    ),
                    target=report.url,
                )
            )
        if report.robots_blocked_agents:
            findings.append(
                ValidationFinding(
                    code="llms_robots_blocked",
                    severity="warning",
                    message=(
                        f"{report.url} is blocked by robots.txt for: "
                        f"{', '.join(report.robots_blocked_agents)}."
                    ),
                    target=report.url,
                )
            )
        if not any(f.target == report.url for f in findings) and report.issues:
            for issue in report.issues:
                findings.append(
                    ValidationFinding(
                        code="llms_validation_issue",
                        severity="warning",
                        message=issue,
                        target=report.url,
                    )
                )

    if parity is not None and not parity.passed:
        for issue in parity.issues:
            findings.append(
                ValidationFinding(
                    code="llms_parity_mismatch",
                    severity="warning",
                    message=issue,
                    target=parity.llms_full_url,
                )
            )

    if not findings and not passed:
        findings.append(
            ValidationFinding(
                code="llms_validation_failed",
                severity="warning",
                message="llms.txt validation did not pass.",
                target=found_files[0].url,
            )
        )

    return findings


async def audit_llms(
    client: httpx.AsyncClient,
    final_url: str,
    *,
    link_check_mode: LLMsLinkCheckMode = "sampled",
    response_headers: httpx.Headers | Mapping[str, str] | None = None,
    html: str = "",
    robots_text: str | None = None,
    validate_url: UrlValidator = validate_public_url,
    fetch_text: FetchTextFn | None = None,
) -> LLMsReport:
    """Orchestrate full llms.txt discovery, validation, parity, and robots.txt cross-checks."""
    site_origin = _origin_key(final_url)
    robots_parser = RobotsTxtParser(robots_text) if robots_text else None
    candidates = discover_llms_candidates(
        final_url,
        response_headers=response_headers,
        html=html,
    )

    async def _probe_candidate(
        candidate: _LLMsCandidate,
    ) -> tuple[_LLMsCandidate, LLMsFileReport, _LLMsMarkdownAnalysis | None, str]:
        is_cross_origin = site_origin is not None and _origin_key(candidate.url) != site_origin
        report, analysis, text = await _check_llms_file_with_analysis(
            client,
            candidate.url,
            link_check_mode=link_check_mode,
            discovery_source=candidate.discovery_source,
            robots_parser=robots_parser,
            site_origin=site_origin,
            validate_url=validate_url,
            fetch_text=fetch_text,
            validate_initial_url=is_cross_origin,
        )
        return candidate, report, analysis, text

    probed = await asyncio.gather(*(_probe_candidate(candidate) for candidate in candidates))

    kept_entries: list[tuple[LLMsFileReport, _LLMsMarkdownAnalysis | None, str]] = []
    for candidate, report, analysis, text in probed:
        # Omit implicit subpath probes that returned 404/error so nested pages without
        # subpath llms.txt files do not accumulate spurious not-found entries.
        if not candidate.explicit and not report.found:
            continue
        kept_entries.append((report, analysis, text))

    files = [report for report, _, _ in kept_entries]
    parity = evaluate_llms_parity(kept_entries)
    passed = evaluate_llms_report_passed(files)
    findings = build_llms_findings(files, parity, passed)
    return LLMsReport(passed=passed, files=files, parity=parity, findings=findings)
