"""Bounded, stateless multi-page template sampling for synchronous Geo Audits.

Collects same-origin candidate URLs from discovered sitemaps and llms.txt files,
stratifies them by top-level path prefix, fetches sampled pages concurrently under
strict SSRF, byte, concurrency, and wall-clock budgets, evaluates each page using
reused root robots.txt rules and existing audit analyzers, and aggregates results
into a SiteSampleSummary.
"""

from __future__ import annotations

import asyncio
from collections import Counter, defaultdict
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, field
import time
from typing import Literal
from urllib.parse import urljoin, urlsplit

from bs4 import BeautifulSoup
import httpx

from .ai_policy import AI_AGENT_CATEGORIES
from .config import Settings, settings
from .content_structure import analyze_content_structure
from .dom_snapshot import DOMSnapshot, build_dom_snapshot
from .metadata_extractor import extract_page_metadata
from .models import (
    JavaScriptReport,
    PageDirective,
    RedirectHop,
    SampledPageResult,
    SiteSamplePassRates,
    SiteSampleSectionSummary,
    SiteSampleSummary,
    ValidationFinding,
)
from .provenance import analyze_provenance, normalize_url_for_comparison
from .robots_parser import RobotsTxtParser
from .security import validate_public_url

UrlValidator = Callable[[str], Awaitable[None]]
ParseDirectivesFn = Callable[..., list[PageDirective]]
HasBlockingDirectiveFn = Callable[[list[PageDirective], Literal["search", "training"]], bool]
CheckJavaScriptFn = Callable[..., Awaitable[tuple[JavaScriptReport, str | None]]]

AI_AGENTS = tuple(AI_AGENT_CATEGORIES)
REDIRECT_STATUS_CODES = frozenset({301, 302, 303, 307, 308})
_HTML_MEDIA_TYPES = frozenset({"text/html", "application/xhtml+xml"})
_BINARY_MEDIA_PREFIXES = ("image/", "audio/", "video/", "font/")
_BINARY_MEDIA_TYPES = frozenset(
    {
        "application/pdf",
        "application/zip",
        "application/gzip",
        "application/octet-stream",
    }
)
_MAX_AGGREGATED_FINDINGS = 50
_MIN_RENDER_BUDGET_SECONDS = 0.5


@dataclass(frozen=True)
class SampleCandidate:
    url: str
    normalized_url: str
    section: str
    source: Literal["sitemap", "llms", "both"]


@dataclass
class StratifiedSelectionResult:
    selected: list[SampleCandidate] = field(default_factory=list)
    section_candidate_counts: dict[str, int] = field(default_factory=dict)
    total_candidates: int = 0
    sitemap_candidates: int = 0
    llms_candidates: int = 0
    capped_by_limit: bool = False


@dataclass
class _SampleFetchOutcome:
    final_url: str | None = None
    status_code: int | None = None
    content_type: str | None = None
    is_html: bool = False
    raw_html: str = ""
    byte_length: int | None = None
    response_truncated: bool = False
    response_headers: Mapping[str, str] | httpx.Headers | None = None
    redirect_hops: list[RedirectHop] = field(default_factory=list)
    hop_responses: list[httpx.Response] = field(default_factory=list)
    redirect_loop: bool = False
    max_hops_exceeded: bool = False
    ssrf_blocked: bool = False
    timed_out: bool = False
    error: str | None = None


def url_origin(url: str) -> tuple[str, str, int] | None:
    """Return normalized (scheme, hostname, port) for an HTTP(S) URL."""
    try:
        parsed = urlsplit(url.strip())
    except ValueError:
        return None
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"} or not parsed.hostname:
        return None
    try:
        port = parsed.port
    except ValueError:
        return None
    if port is None:
        port = 443 if scheme == "https" else 80
    return (scheme, parsed.hostname.lower(), port)


def section_prefix_for_url(url: str) -> str:
    """Extract the lowercase top-level path prefix (e.g. '/docs', '/blog', '/')."""
    try:
        path = urlsplit(url.strip()).path or "/"
    except ValueError:
        return "/"
    segments = [seg for seg in path.split("/") if seg]
    if not segments:
        return "/"
    return f"/{segments[0].lower()}"


def select_stratified_candidates(
    primary_urls: Sequence[str],
    sitemap_urls: Sequence[str],
    llms_urls: Sequence[str],
    *,
    max_pages: int,
    max_per_section: int,
) -> StratifiedSelectionResult:
    """Deduplicate, filter same-origin, exclude primary URLs, and stratify by section."""
    primary_origin: tuple[str, str, int] | None = None
    excluded_normalized: set[str] = set()
    for primary_url in primary_urls:
        if not primary_url:
            continue
        if primary_origin is None:
            primary_origin = url_origin(primary_url)
        excluded_normalized.add(normalize_url_for_comparison(primary_url))

    if primary_origin is None:
        return StratifiedSelectionResult()

    # Preserve first-seen URL and track provenance sources per normalized URL.
    seen_order: list[str] = []
    url_by_norm: dict[str, str] = {}
    section_by_norm: dict[str, str] = {}
    sources_by_norm: dict[str, set[str]] = {}

    def _ingest(urls: Sequence[str], source_label: str) -> None:
        for raw_url in urls:
            if not raw_url or not isinstance(raw_url, str):
                continue
            cleaned = raw_url.strip()
            if not cleaned:
                continue
            if url_origin(cleaned) != primary_origin:
                continue
            norm = normalize_url_for_comparison(cleaned)
            if not norm or norm in excluded_normalized:
                continue
            if norm not in url_by_norm:
                seen_order.append(norm)
                url_by_norm[norm] = cleaned
                section_by_norm[norm] = section_prefix_for_url(cleaned)
                sources_by_norm[norm] = {source_label}
            else:
                sources_by_norm[norm].add(source_label)

    _ingest(sitemap_urls, "sitemap")
    _ingest(llms_urls, "llms")

    if not seen_order:
        return StratifiedSelectionResult()

    by_section: dict[str, list[SampleCandidate]] = defaultdict(list)
    sitemap_unique = 0
    llms_unique = 0
    for norm in seen_order:
        src_set = sources_by_norm[norm]
        if "sitemap" in src_set:
            sitemap_unique += 1
        if "llms" in src_set:
            llms_unique += 1
        if "sitemap" in src_set and "llms" in src_set:
            source: Literal["sitemap", "llms", "both"] = "both"
        elif "sitemap" in src_set:
            source = "sitemap"
        else:
            source = "llms"
        section = section_by_norm[norm]
        by_section[section].append(
            SampleCandidate(
                url=url_by_norm[norm],
                normalized_url=norm,
                section=section,
                source=source,
            )
        )

    section_counts = {sec: len(items) for sec, items in by_section.items()}
    effective_max_pages = max(0, max_pages)
    effective_per_section = max(1, max_per_section)

    selected: list[SampleCandidate] = []
    section_names = list(by_section.keys())
    for round_idx in range(effective_per_section):
        if len(selected) >= effective_max_pages:
            break
        added_any = False
        for sec in section_names:
            if len(selected) >= effective_max_pages:
                break
            items = by_section[sec]
            if round_idx < len(items):
                selected.append(items[round_idx])
                added_any = True
        if not added_any:
            break

    total_candidates = len(seen_order)
    return StratifiedSelectionResult(
        selected=selected,
        section_candidate_counts=section_counts,
        total_candidates=total_candidates,
        sitemap_candidates=sitemap_unique,
        llms_candidates=llms_unique,
        capped_by_limit=total_candidates > len(selected),
    )


def _normalize_media_type(content_type: str | None) -> str | None:
    if not content_type:
        return None
    media_type = content_type.split(";", 1)[0].strip().lower()
    return media_type or None


def _is_binary_media_type(media_type: str | None) -> bool:
    if not media_type:
        return False
    return media_type.startswith(_BINARY_MEDIA_PREFIXES) or media_type in _BINARY_MEDIA_TYPES


def _is_html_response(media_type: str | None, body_text: str) -> bool:
    if media_type is None:
        return bool(body_text.strip())
    return media_type in _HTML_MEDIA_TYPES


def _extract_x_robots_headers(response_headers: httpx.Headers | Mapping[str, str] | None) -> list[str]:
    if not response_headers:
        return []
    if hasattr(response_headers, "get_list"):
        return list(response_headers.get_list("x-robots-tag"))
    return [value for key, value in response_headers.items() if key.lower() == "x-robots-tag"]


async def _read_bounded_response(
    response: httpx.Response,
    max_bytes: int,
) -> tuple[bytes, int, bool]:
    """Read up to max_bytes from an httpx.Response, supporting MockTransport buffered bodies."""
    if getattr(response, "is_stream_consumed", False):
        raw_content = response.content
        byte_length = len(raw_content)
        truncated = byte_length > max_bytes
        return raw_content[:max_bytes], byte_length, truncated

    chunks: list[bytes] = []
    total_bytes = 0
    truncated = False
    async for chunk in response.aiter_bytes():
        if not chunk:
            continue
        if total_bytes + len(chunk) > max_bytes:
            remaining = max(0, max_bytes - total_bytes)
            if remaining > 0:
                chunks.append(chunk[:remaining])
            total_bytes += len(chunk)
            truncated = True
            break
        chunks.append(chunk)
        total_bytes += len(chunk)
    return b"".join(chunks), total_bytes, truncated


async def _fetch_sampled_page(
    client: httpx.AsyncClient,
    url: str,
    *,
    max_redirect_hops: int,
    max_response_bytes: int,
    page_timeout_seconds: float,
    deadline: float,
    validate_url: UrlValidator = validate_public_url,
) -> _SampleFetchOutcome:
    """Fetch a single sampled URL with hop-by-hop SSRF validation and bounded body reads."""
    outcome = _SampleFetchOutcome(final_url=url)
    try:
        await validate_url(url)
    except ValueError as exc:
        outcome.ssrf_blocked = True
        outcome.error = str(exc)
        return outcome

    current_url = url
    visited_urls: set[str] = {current_url}

    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            outcome.timed_out = True
            outcome.error = "Sampling wall-clock budget expired"
            return outcome

        hop_timeout = min(page_timeout_seconds, max(0.05, remaining))
        try:
            async with client.stream(
                "GET",
                current_url,
                follow_redirects=False,
                timeout=hop_timeout,
            ) as response:
                status_code = int(response.status_code)
                hop_url = str(response.url) if getattr(response, "url", None) is not None else current_url
                location = response.headers.get("location")

                if status_code in REDIRECT_STATUS_CODES and location:
                    next_url = urljoin(hop_url, location.strip())
                    outcome.redirect_hops.append(
                        RedirectHop(
                            url=hop_url,
                            status_code=status_code,
                            location=location,
                            x_robots_tag=_extract_x_robots_headers(response.headers),
                        )
                    )
                    outcome.hop_responses.append(response)

                    if next_url in visited_urls:
                        outcome.redirect_loop = True
                        outcome.final_url = hop_url
                        outcome.status_code = status_code
                        outcome.response_headers = response.headers
                        outcome.error = f"Redirect loop detected: {next_url}"
                        return outcome

                    if len(outcome.redirect_hops) >= max_redirect_hops:
                        outcome.max_hops_exceeded = True
                        outcome.final_url = hop_url
                        outcome.status_code = status_code
                        outcome.response_headers = response.headers
                        outcome.error = f"Exceeded maximum redirect hops ({max_redirect_hops})"
                        return outcome

                    try:
                        await validate_url(next_url)
                    except ValueError as exc:
                        outcome.ssrf_blocked = True
                        outcome.final_url = hop_url
                        outcome.status_code = status_code
                        outcome.response_headers = response.headers
                        outcome.error = f"Redirect target blocked by SSRF policy: {exc}"
                        return outcome

                    visited_urls.add(next_url)
                    current_url = next_url
                    continue

                media_type = _normalize_media_type(response.headers.get("content-type"))
                raw_bytes, byte_length, truncated = await _read_bounded_response(response, max_response_bytes)
                if _is_binary_media_type(media_type):
                    decoded_text = ""
                else:
                    decoded_text = raw_bytes.decode(response.encoding or "utf-8", errors="replace")

                outcome.final_url = hop_url
                outcome.status_code = status_code
                outcome.content_type = media_type
                outcome.is_html = _is_html_response(media_type, decoded_text)
                outcome.raw_html = decoded_text if outcome.is_html else ""
                outcome.byte_length = byte_length
                outcome.response_truncated = truncated
                outcome.response_headers = response.headers
                return outcome
        except (httpx.TimeoutException, asyncio.TimeoutError):
            outcome.timed_out = True
            outcome.error = "Request timed out"
            return outcome
        except httpx.HTTPError as exc:
            outcome.error = str(exc) or "HTTP request failed"
            return outcome


def _evaluate_robots_for_url(
    robots_parser: RobotsTxtParser | None,
    target_url: str,
) -> tuple[bool, list[str]]:
    if robots_parser is None:
        return True, []
    blocked = [agent for agent in AI_AGENTS if not robots_parser.can_fetch(agent, target_url)]
    return (len(blocked) == 0), blocked


async def _evaluate_sampled_page(
    client: httpx.AsyncClient,
    candidate: SampleCandidate,
    *,
    robots_parser: RobotsTxtParser | None,
    cfg: Settings,
    deadline: float,
    validate_url: UrlValidator,
    parse_directives_fn: ParseDirectivesFn,
    has_blocking_directive_fn: HasBlockingDirectiveFn,
    check_javascript_fn: CheckJavaScriptFn | None,
    render_state: dict[str, int],
    render_lock: asyncio.Lock,
    rendering_available: bool,
) -> SampledPageResult:
    fetch = await _fetch_sampled_page(
        client,
        candidate.url,
        max_redirect_hops=cfg.site_sample_max_redirect_hops,
        max_response_bytes=cfg.site_sample_max_response_bytes,
        page_timeout_seconds=cfg.site_sample_page_timeout_seconds,
        deadline=deadline,
        validate_url=validate_url,
    )

    effective_url = fetch.final_url or candidate.url
    robots_allowed, robots_blocked_agents = _evaluate_robots_for_url(robots_parser, effective_url)

    findings: list[ValidationFinding] = []
    if not robots_allowed:
        agent_preview = ", ".join(robots_blocked_agents[:5])
        if len(robots_blocked_agents) > 5:
            agent_preview += f" (+{len(robots_blocked_agents) - 5} more)"
        findings.append(
            ValidationFinding(
                code="sampled_page_robots_blocked",
                severity="error",
                message=f"robots.txt blocks {len(robots_blocked_agents)} AI crawler(s) on {effective_url}: {agent_preview}",
                target=effective_url,
            )
        )

    if fetch.ssrf_blocked:
        findings.append(
            ValidationFinding(
                code="sampled_page_ssrf_blocked",
                severity="error",
                message=fetch.error or f"Sampled URL {candidate.url} blocked by SSRF policy.",
                target=candidate.url,
            )
        )
    elif fetch.redirect_loop:
        findings.append(
            ValidationFinding(
                code="sampled_page_redirect_loop",
                severity="error",
                message=fetch.error or f"Redirect loop detected while fetching {candidate.url}.",
                target=candidate.url,
            )
        )
    elif fetch.max_hops_exceeded:
        findings.append(
            ValidationFinding(
                code="sampled_page_max_redirects",
                severity="error",
                message=fetch.error or f"Exceeded maximum redirect hops for {candidate.url}.",
                target=candidate.url,
            )
        )
    elif fetch.timed_out:
        findings.append(
            ValidationFinding(
                code="sampled_page_timeout",
                severity="warning",
                message=fetch.error or f"Timed out while fetching {candidate.url}.",
                target=candidate.url,
            )
        )
    elif fetch.error and fetch.status_code is None:
        findings.append(
            ValidationFinding(
                code="sampled_page_fetch_error",
                severity="error",
                message=f"Failed to fetch {candidate.url}: {fetch.error}",
                target=candidate.url,
            )
        )

    status_code = fetch.status_code
    http_ok = (
        status_code is not None
        and 200 <= status_code < 300
        and not fetch.ssrf_blocked
        and not fetch.redirect_loop
        and not fetch.max_hops_exceeded
    )
    if status_code is not None and status_code >= 400:
        findings.append(
            ValidationFinding(
                code="sampled_page_http_error",
                severity="error",
                message=f"Sampled page {effective_url} returned HTTP {status_code}.",
                target=effective_url,
            )
        )

    page_directives: list[PageDirective] = []
    directives_passed = True
    if fetch.response_headers is not None or fetch.hop_responses:
        page_directives = parse_directives_fn(
            fetch.response_headers,
            fetch.raw_html,
            response_history=fetch.hop_responses,
        )
        if (
            has_blocking_directive_fn(page_directives, "search")
            or has_blocking_directive_fn(page_directives, "training")
        ):
            directives_passed = False
            blocking_names = sorted(
                {
                    d.directive
                    for d in page_directives
                    if d.directive in {"noindex", "noai", "noimageai", "none", "nosnippet", "max-snippet", "unavailable_after"}
                }
            )
            label = ", ".join(blocking_names) if blocking_names else "blocking directive"
            findings.append(
                ValidationFinding(
                    code="sampled_page_directive_blocked",
                    severity="error",
                    message=f"Sampled page {effective_url} declares blocking directive(s): {label}.",
                    target=effective_url,
                )
            )

    canonical_url: str | None = None
    canonical_status: Literal[
        "match",
        "normalized_match",
        "same_origin_mismatch",
        "cross_origin_mismatch",
        "missing",
    ] | None = None
    canonical_passed: bool | None = None
    schema_types: list[str] = []
    schema_present: bool | None = None
    schema_passed: bool | None = None
    has_author = False
    has_publisher = False
    has_dates = False
    dates_valid: bool | None = None
    html_lang: str | None = None
    provenance_passed: bool | None = None
    word_count: int | None = None
    main_content_word_count: int | None = None
    h1_count: int | None = None
    content_density: float | None = None
    chunkability_score: int | None = None
    content_structure_passed: bool | None = None
    render_checked = False
    js_reliant: bool | None = None
    render_parity_passed: bool | None = None

    if http_ok and fetch.is_html and fetch.raw_html:
        raw_snapshot: DOMSnapshot = build_dom_snapshot(fetch.raw_html)
        content_structure = analyze_content_structure(raw_snapshot, page_url=effective_url)
        word_count = content_structure.total_word_count
        main_content_word_count = content_structure.main_content_word_count
        h1_count = content_structure.h1_count
        content_density = content_structure.content_density
        chunkability_score = content_structure.chunkability_score
        content_structure_passed = content_structure.passed
        if not content_structure.passed:
            findings.append(
                ValidationFinding(
                    code="sampled_page_content_structure_failed",
                    severity="warning",
                    message=(
                        f"Sampled page {effective_url} failed content structure checks "
                        f"(score {content_structure.chunkability_score}, words {content_structure.main_content_word_count})."
                    ),
                    target=effective_url,
                )
            )

        rendered_html: str | None = None
        if (
            rendering_available
            and check_javascript_fn is not None
            and cfg.site_sample_max_render_pages > 0
        ):
            should_render = False
            async with render_lock:
                remaining_for_render = deadline - time.monotonic()
                if (
                    render_state["count"] < cfg.site_sample_max_render_pages
                    and remaining_for_render > _MIN_RENDER_BUDGET_SECONDS
                ):
                    render_state["count"] += 1
                    should_render = True
            if should_render:
                try:
                    render_timeout = max(0.1, deadline - time.monotonic())
                    js_report, rendered_html = await asyncio.wait_for(
                        check_javascript_fn(
                            effective_url,
                            fetch.raw_html,
                            raw_snapshot=raw_snapshot,
                        ),
                        timeout=render_timeout,
                    )
                    if js_report.rendering_available:
                        render_checked = True
                        js_reliant = js_report.js_reliant
                        render_parity_passed = not bool(js_report.js_reliant)
                        if js_report.js_reliant:
                            findings.append(
                                ValidationFinding(
                                    code="sampled_page_js_reliant",
                                    severity="warning",
                                    message=(
                                        f"Sampled page {effective_url} relies on client-side JavaScript "
                                        f"for primary content rendering."
                                    ),
                                    target=effective_url,
                                )
                            )
                except (asyncio.TimeoutError, RuntimeError, OSError):
                    pass

        soup = BeautifulSoup(fetch.raw_html, "html.parser")
        extracted = extract_page_metadata(
            fetch.raw_html,
            base_url=effective_url,
            headers=fetch.response_headers,
            rendered_html=rendered_html,
            soup=soup,
        )
        provenance_report, _ = analyze_provenance(
            fetch.raw_html,
            base_url=effective_url,
            headers=fetch.response_headers,
            soup=soup,
            extracted_metadata=extracted,
        )

        canonical_url = provenance_report.canonical_url
        canonical_status = provenance_report.canonical_status
        canonical_passed = canonical_status in {"match", "normalized_match"}
        if canonical_status in {"same_origin_mismatch", "cross_origin_mismatch"}:
            findings.append(
                ValidationFinding(
                    code="sampled_page_canonical_mismatch",
                    severity="error",
                    message=(
                        f"Sampled page {effective_url} has a canonical mismatch "
                        f"({canonical_status}: {canonical_url})."
                    ),
                    target=effective_url,
                )
            )
        elif canonical_status == "missing":
            findings.append(
                ValidationFinding(
                    code="sampled_page_canonical_missing",
                    severity="warning",
                    message=f"Sampled page {effective_url} is missing a canonical link.",
                    target=effective_url,
                )
            )

        schema_report = extracted.schema_report
        schema_types = list(schema_report.types)
        schema_present = bool(schema_types)
        schema_passed = schema_report.passed
        if not schema_present:
            findings.append(
                ValidationFinding(
                    code="sampled_page_schema_missing",
                    severity="warning",
                    message=f"Sampled page {effective_url} has no structured data (JSON-LD/Microdata/RDFa).",
                    target=effective_url,
                )
            )
        if schema_report.invalid_script_count > 0:
            findings.append(
                ValidationFinding(
                    code="sampled_page_schema_invalid",
                    severity="error",
                    message=(
                        f"Sampled page {effective_url} contains "
                        f"{schema_report.invalid_script_count} invalid JSON-LD script block(s)."
                    ),
                    target=effective_url,
                )
            )
        elif schema_present and not schema_passed:
            findings.append(
                ValidationFinding(
                    code="sampled_page_schema_incomplete",
                    severity="warning",
                    message=(
                        f"Sampled page {effective_url} has structured data that failed "
                        f"Schema.org validation."
                    ),
                    target=effective_url,
                )
            )

        has_author = bool(provenance_report.authors)
        has_publisher = bool(provenance_report.publishers)
        has_dates = bool(provenance_report.published_date or provenance_report.modified_date)
        dates_valid = provenance_report.dates_valid
        html_lang = provenance_report.html_lang
        provenance_passed = provenance_report.passed
        if not provenance_report.passed:
            findings.append(
                ValidationFinding(
                    code="sampled_page_provenance_incomplete",
                    severity="warning",
                    message=f"Sampled page {effective_url} is missing key provenance signals.",
                    target=effective_url,
                )
            )

    has_error_finding = any(f.severity == "error" for f in findings)
    page_passed = (
        http_ok
        and robots_allowed
        and directives_passed
        and not has_error_finding
        and (canonical_passed is not False)
        and (schema_passed is not False)
        and (render_parity_passed is not False)
    )

    return SampledPageResult(
        url=candidate.url,
        final_url=fetch.final_url,
        section=candidate.section,
        source=candidate.source,
        status_code=status_code,
        http_ok=http_ok,
        content_type=fetch.content_type,
        is_html=fetch.is_html,
        byte_length=fetch.byte_length,
        response_truncated=fetch.response_truncated,
        redirect_count=len(fetch.redirect_hops),
        redirect_hops=fetch.redirect_hops,
        redirect_loop=fetch.redirect_loop,
        max_hops_exceeded=fetch.max_hops_exceeded,
        ssrf_blocked=fetch.ssrf_blocked,
        robots_allowed=robots_allowed,
        robots_blocked_agents=robots_blocked_agents,
        page_directives=page_directives,
        directives_passed=directives_passed,
        canonical_url=canonical_url,
        canonical_status=canonical_status,
        canonical_passed=canonical_passed,
        schema_types=schema_types,
        schema_present=schema_present,
        schema_passed=schema_passed,
        has_author=has_author,
        has_publisher=has_publisher,
        has_dates=has_dates,
        dates_valid=dates_valid,
        html_lang=html_lang,
        provenance_passed=provenance_passed,
        word_count=word_count,
        main_content_word_count=main_content_word_count,
        h1_count=h1_count,
        content_density=content_density,
        chunkability_score=chunkability_score,
        content_structure_passed=content_structure_passed,
        render_checked=render_checked,
        js_reliant=js_reliant,
        render_parity_passed=render_parity_passed,
        passed=page_passed,
        findings=findings,
        error=fetch.error,
    )


def _compute_pass_rate(values: Sequence[bool | None]) -> float | None:
    evaluated = [v for v in values if v is not None]
    if not evaluated:
        return None
    return round(sum(1 for v in evaluated if v) / len(evaluated), 3)


def _build_pass_rates(pages: Sequence[SampledPageResult]) -> SiteSamplePassRates:
    if not pages:
        return SiteSamplePassRates()
    return SiteSamplePassRates(
        http_status=_compute_pass_rate([p.http_ok for p in pages]),
        robots=_compute_pass_rate([p.robots_allowed for p in pages]),
        directives=_compute_pass_rate([p.directives_passed for p in pages]),
        canonical=_compute_pass_rate([p.canonical_passed for p in pages]),
        schema=_compute_pass_rate([p.schema_passed for p in pages]),
        provenance=_compute_pass_rate([p.provenance_passed for p in pages]),
        content_structure=_compute_pass_rate([p.content_structure_passed for p in pages]),
        render_parity=_compute_pass_rate([p.render_parity_passed for p in pages]),
    )


async def run_site_sample(
    client: httpx.AsyncClient,
    primary_urls: Sequence[str],
    sitemap_urls: Sequence[str],
    llms_urls: Sequence[str],
    *,
    robots_text: str | None = None,
    max_pages: int | None = None,
    rendering_available: bool = False,
    config: Settings | None = None,
    validate_url: UrlValidator = validate_public_url,
    parse_directives_fn: ParseDirectivesFn | None = None,
    has_blocking_directive_fn: HasBlockingDirectiveFn | None = None,
    check_javascript_fn: CheckJavaScriptFn | None = None,
) -> SiteSampleSummary:
    """Run bounded, stratified multi-page sampling and return a SiteSampleSummary."""
    cfg = config if config is not None else settings
    start = time.monotonic()
    budget_seconds = max(0.05, float(cfg.site_sample_budget_seconds))
    deadline = start + budget_seconds

    requested_cap = cfg.site_sample_max_pages if max_pages is None else max_pages
    effective_max_pages = max(1, min(requested_cap, cfg.site_sample_max_pages_limit))

    selection = select_stratified_candidates(
        primary_urls,
        sitemap_urls,
        llms_urls,
        max_pages=effective_max_pages,
        max_per_section=cfg.site_sample_max_per_section,
    )

    if parse_directives_fn is None or has_blocking_directive_fn is None:
        from .auditor import _has_blocking_directive, _parse_page_directives

        if parse_directives_fn is None:
            parse_directives_fn = _parse_page_directives
        if has_blocking_directive_fn is None:
            has_blocking_directive_fn = _has_blocking_directive

    robots_parser = RobotsTxtParser(robots_text) if robots_text else None
    semaphore = asyncio.Semaphore(max(1, cfg.site_sample_concurrency))
    render_state = {"count": 0}
    render_lock = asyncio.Lock()

    async def _worker(candidate: SampleCandidate) -> SampledPageResult | None:
        async with semaphore:
            if time.monotonic() >= deadline:
                return None
            return await _evaluate_sampled_page(
                client,
                candidate,
                robots_parser=robots_parser,
                cfg=cfg,
                deadline=deadline,
                validate_url=validate_url,
                parse_directives_fn=parse_directives_fn,
                has_blocking_directive_fn=has_blocking_directive_fn,
                check_javascript_fn=check_javascript_fn,
                render_state=render_state,
                render_lock=render_lock,
                rendering_available=rendering_available,
            )

    completed_by_index: dict[int, SampledPageResult] = {}
    budget_exceeded = False

    if selection.selected:
        tasks: dict[asyncio.Task[SampledPageResult | None], int] = {
            asyncio.create_task(_worker(candidate)): idx
            for idx, candidate in enumerate(selection.selected)
        }
        remaining = max(0.0, deadline - time.monotonic())
        done, pending = await asyncio.wait(tasks.keys(), timeout=remaining)
        if pending:
            budget_exceeded = True
            for task in pending:
                task.cancel()
            await asyncio.gather(*pending, return_exceptions=True)

        for task in done:
            idx = tasks[task]
            try:
                result = task.result()
            except asyncio.CancelledError:
                budget_exceeded = True
                continue
            except Exception as exc:
                cand = selection.selected[idx]
                completed_by_index[idx] = SampledPageResult(
                    url=cand.url,
                    section=cand.section,
                    source=cand.source,
                    passed=False,
                    findings=[
                        ValidationFinding(
                            code="sampled_page_fetch_error",
                            severity="error",
                            message=f"Unexpected error auditing {cand.url}: {exc}",
                            target=cand.url,
                        )
                    ],
                    error=str(exc),
                )
                continue
            if result is None:
                budget_exceeded = True
            else:
                completed_by_index[idx] = result

    pages = [completed_by_index[idx] for idx in sorted(completed_by_index)]
    elapsed_seconds = round(max(0.0, time.monotonic() - start), 3)

    truncated = False
    truncation_reason: str | None = None
    summary_findings: list[ValidationFinding] = []
    issues: list[str] = []

    if budget_exceeded or len(pages) < len(selection.selected):
        truncated = True
        truncation_reason = "budget_exceeded"
        msg = (
            f"Site sampling stopped early after {elapsed_seconds:.2f}s "
            f"({len(pages)} of {len(selection.selected)} selected page(s) completed within "
            f"the {budget_seconds:.1f}s budget)."
        )
        issues.append(msg)
        summary_findings.append(
            ValidationFinding(
                code="site_sample_budget_exceeded",
                severity="warning",
                message=msg,
            )
        )
    elif selection.capped_by_limit:
        truncated = True
        truncation_reason = "page_cap"
        msg = (
            f"Site sampling evaluated {len(selection.selected)} of {selection.total_candidates} "
            f"discovered candidate URL(s) due to the sample cap ({effective_max_pages} pages, "
            f"{cfg.site_sample_max_per_section} per section)."
        )
        issues.append(msg)
        summary_findings.append(
            ValidationFinding(
                code="site_sample_capped",
                severity="warning",
                message=msg,
            )
        )

    # Aggregate section summaries preserving candidate section order.
    pages_by_section: dict[str, list[SampledPageResult]] = defaultdict(list)
    for page in pages:
        pages_by_section[page.section].append(page)

    sections: list[SiteSampleSectionSummary] = []
    for sec, cand_count in selection.section_candidate_counts.items():
        sec_pages = pages_by_section.get(sec, [])
        sec_passed = sum(1 for p in sec_pages if p.passed)
        sec_failed = len(sec_pages) - sec_passed
        issue_counter = Counter(f.code for p in sec_pages for f in p.findings)
        top_codes = [code for code, _ in issue_counter.most_common(5)]
        sections.append(
            SiteSampleSectionSummary(
                section=sec,
                candidate_count=cand_count,
                sampled_count=len(sec_pages),
                passed_count=sec_passed,
                failed_count=sec_failed,
                pass_rate=round(sec_passed / len(sec_pages), 3) if sec_pages else None,
                pass_rates=_build_pass_rates(sec_pages),
                top_issue_codes=top_codes,
            )
        )

    severity_rank = {"error": 0, "warning": 1, "info": 2}
    page_findings = [f for p in pages for f in p.findings]
    page_findings.sort(key=lambda f: (severity_rank.get(f.severity, 3), f.code, f.target or ""))
    combined_findings = (summary_findings + page_findings)[:_MAX_AGGREGATED_FINDINGS]

    for finding in page_findings:
        if finding.severity == "error" and len(issues) < 20:
            issues.append(finding.message)

    completed_count = len(pages)
    failed_count = sum(1 for p in pages if not p.passed)
    rendered_count = sum(1 for p in pages if p.render_checked)
    overall_pass_rates = _build_pass_rates(pages)
    overall_passed = failed_count == 0

    return SiteSampleSummary(
        enabled=True,
        total_candidates=selection.total_candidates,
        sitemap_candidates=selection.sitemap_candidates,
        llms_candidates=selection.llms_candidates,
        selected_count=len(selection.selected),
        sampled_count=completed_count,
        completed_count=completed_count,
        failed_count=failed_count,
        rendered_count=rendered_count,
        truncated=truncated,
        truncation_reason=truncation_reason,
        budget_seconds=budget_seconds,
        elapsed_seconds=elapsed_seconds,
        pass_rates=overall_pass_rates,
        sections=sections,
        pages=pages,
        passed=overall_passed,
        issues=issues,
        findings=combined_findings,
    )
