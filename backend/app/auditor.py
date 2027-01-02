import asyncio
import json
import math
import re
import time
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import Literal
from urllib.parse import urljoin, urlsplit, urlunsplit

import httpx
from bs4 import BeautifulSoup
from playwright.async_api import Error as PlaywrightError
from playwright.async_api import TimeoutError as PlaywrightTimeoutError
from playwright.async_api import async_playwright

from .agent_discovery import check_agent_discovery
from .ai_policy import (
    AI_AGENT_CATEGORIES,
    _normalize_policy_url,
    build_ai_policy_report,
    is_blocking_max_snippet,
    is_expired_unavailable_after,
    parse_ai_txt,
    parse_content_signals_from_headers,
    parse_content_signals_from_robots,
    parse_content_usage_from_headers,
    parse_content_usage_from_robots,
    parse_rsl_xml,
    parse_tdm_from_headers,
    parse_tdm_from_html,
    parse_tdmrep_json,
)
from .config import Settings, settings
from .content_structure import analyze_content_structure
from .discovery import (
    FEED_MEDIA_TYPES,
    MAX_SITEMAP_REDIRECTS,
    UNSAFE_XML_PATTERN,
    check_discovery as _check_discovery_impl,
    extract_feeds,
    extract_markdown_alternates,
    has_vary_accept as _has_vary_accept,
    parse_sitemap_xml,
)
from .dom_snapshot import DOMSnapshot, HEADING_TAGS, LANDMARK_TAGS, WORD_RE, build_dom_snapshot
from .http_freshness import (
    build_http_freshness_report,
    extract_backoff_headers,
    probe_conditional_revalidation,
)
from .llms_audit import (
    ALLOWED_LLMS_MEDIA_TYPES,
    analyze_llms_markdown as _analyze_llms_markdown,
    audit_llms,
    build_llms_findings,
    check_llms_file as _check_llms_file_impl,
    evaluate_llms_report_passed as _evaluate_llms_report_passed,
)
from .markdown_delivery import (
    MARKDOWN_MEDIA_TYPES,
    NegotiatedMarkdownProbe,
    _compute_delivery_mode,
    _extract_markdown_text_and_headings,
    _normalize_heading_text,
    analyze_markdown_parity,
    build_direct_markdown_reports,
    probe_markdown_delivery as _probe_markdown_delivery_impl,
    recompute_markdown_delivery_with_baseline,
    select_markdown_parity_baseline,
    verify_markdown_alternate_url as _verify_markdown_alternate_url_impl,
    verify_markdown_alternates as _verify_markdown_alternates_impl,
)
from .metadata_extractor import (
    ENTITY_LINK_FIELDS,
    ENTITY_REQUIRED_PROPERTIES,
    KEY_ENTITIES,
    extract_page_metadata,
)
from .models import (
    AIPolicyReport,
    AITxtReport,
    AgentRule,
    AuditResponse,
    ContentStructureFinding,
    ContentStructureReport,
    CrawlAccessReport,
    CrawlerProbeResult,
    DiscoveryReport,
    EntityCheck,
    JavaScriptReport,
    LLMsFileReport,
    LLMsLinkCheck,
    LLMsLinkCheckMode,
    LLMsReport,
    MarkdownAlternateLink,
    MarkdownAlternateVerification,
    MarkdownDeliveryReport,
    MarkdownParityReport,
    PageDirective,
    ProvenanceReport,
    RSLDiscoverySource,
    RSLDocumentReport,
    RedirectHop,
    RobotsReport,
    SchemaReport,
    SiteSampleSummary,
    TDMPolicyVerification,
    TDMRepFileReport,
    TDMSignal,
    ValidationFinding,
    WafBarrier,
)
from .provenance import (
    analyze_provenance,
    extract_provenance,
    extract_rsl_links,
    verify_provenance_deep,
)
from .render_parity import analyze_render_parity
from .robots_parser import MAX_ROBOTS_BYTES, RobotsTxtParser
from .scoring import build_audit_summary, build_crawl_access_findings
from .security import validate_public_url
from .site_sampler import run_site_sample
from .token_budget import BPE_ENCODING_NAME, classify_token_budget_tier, count_bpe_tokens
from .waf import ACCESS_BLOCK_STATUS_CODES, detect_waf_barriers

AI_AGENTS = tuple(AI_AGENT_CATEGORIES)
_AI_AGENT_CATEGORY_BY_LOWER = {name.lower(): category for name, category in AI_AGENT_CATEGORIES.items()}
CRAWLER_PROBE_USER_AGENTS: dict[str, str] = {
    "Googlebot": "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
    "Bingbot": "Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)",
    "Applebot": (
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 "
        "(KHTML, like Gecko) Version/17.4 Safari/605.1.15 "
        "(Applebot/0.1; +http://www.apple.com/go/applebot)"
    ),
    "OAI-SearchBot": "OAI-SearchBot/1.0; +https://openai.com/searchbot",
    "ChatGPT-User": (
        "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; "
        "ChatGPT-User/1.0; +https://openai.com/bot"
    ),
    "PerplexityBot": (
        "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; "
        "PerplexityBot/1.0; +https://perplexity.ai/perplexitybot)"
    ),
    "Perplexity-User": (
        "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; "
        "Perplexity-User/1.0; +https://perplexity.ai/perplexity-user)"
    ),
    "Claude-SearchBot": (
        "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; "
        "Claude-SearchBot/1.0; +searchbot@anthropic.com)"
    ),
    "Claude-User": (
        "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; "
        "Claude-User/1.0; +Claude-User@anthropic.com)"
    ),
    "ClaudeBot": (
        "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; "
        "ClaudeBot/1.0; +claudebot@anthropic.com)"
    ),
    "GPTBot": (
        "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; "
        "GPTBot/1.0; +https://openai.com/gptbot)"
    ),
}
_EXTRA_ROBOT_META_NAMES = frozenset({"googlebot", "bingbot", "applebot", "duckduckbot", "slurp", "yandex", "baiduspider"})
_UNPARAMETERIZED_PAGE_DIRECTIVES = frozenset({"noindex", "noai", "noimageai", "nosnippet", "none"})
_DIRECTIVE_PARAM_PREFIXES = frozenset({"max-snippet", "max-image-preview", "max-video-preview", "unavailable_after"})
TRACKED_PAGE_DIRECTIVES = _UNPARAMETERIZED_PAGE_DIRECTIVES | _DIRECTIVE_PARAM_PREFIXES
BLOCKING_SEARCH_DIRECTIVES = frozenset({"noindex", "noai", "nosnippet", "none"})
BLOCKING_TRAINING_DIRECTIVES = frozenset({"noindex", "noai", "noimageai", "none"})
_UNAVAILABLE_AFTER_WEEKDAY_RE = re.compile(
    r"(?:^|[\s:])unavailable_after\s*:\s*"
    r"(?:mon|tue|wed|thu|fri|sat|sun|monday|tuesday|wednesday|thursday|friday|saturday|sunday)\s*$",
    re.IGNORECASE,
)
_PARAM_DIRECTIVE_START_RE = re.compile(
    r"^(max-snippet|max-image-preview|max-video-preview|unavailable_after)\s*:\s*(.*)$",
    re.IGNORECASE,
)
HTML_MEDIA_TYPES = frozenset({"text/html", "application/xhtml+xml"})
JSON_MEDIA_TYPES = frozenset({"application/json", "application/ld+json", "application/odrl+json"})
TEXTUAL_APPLICATION_MEDIA_TYPES = frozenset(
    {
        "application/xhtml+xml",
        "application/json",
        "application/ld+json",
        "application/odrl+json",
        "application/xml",
        "application/javascript",
        "application/x-javascript",
        "application/ecmascript",
        "application/yaml",
        "application/x-yaml",
        "application/octet-stream",
    }
)
ALLOWED_TDM_POLICY_MEDIA_TYPES = frozenset(
    {
        "application/json",
        "application/ld+json",
        "application/odrl+json",
        "text/plain",
        "text/markdown",
        "text/x-markdown",
        "text/html",
        "application/xml",
        "text/xml",
        "text/turtle",
        "application/rdf+xml",
    }
)
_HEADING_NORM_RE = re.compile(r"[^\w\s]")
HTML_BODY_PREFIX_RE = re.compile(
    r"^\s*(?:<!doctype\s+html\b|<html\b|<head\b|<body\b|<h1\b|<div\b|<section\b|<main\b|<meta\b|<title\b)",
    re.IGNORECASE,
)
REDIRECT_STATUS_CODES = frozenset({301, 302, 303, 307, 308})
MAX_REDIRECT_HOPS = 10
NON_VISIBLE_TAGS = ("script", "style", "noscript", "template", "svg")
PRIMARY_JS_RELIANCE_THRESHOLD = 0.5
RENDERING_UNAVAILABLE_MESSAGE = (
    "Browser rendering is unavailable in this deployment; "
    "JavaScript reliance could not be evaluated."
)


def _site_root(url: str) -> str:
    parts = urlsplit(url)
    return urlunsplit((parts.scheme, parts.netloc, "/", "", ""))


def _body_word_count(html: str) -> int:
    return build_dom_snapshot(html).total_word_count


def _is_binary_media_type(media_type: str | None) -> bool:
    if not media_type:
        return False
    if media_type.startswith("text/"):
        return False
    if media_type in TEXTUAL_APPLICATION_MEDIA_TYPES:
        return False
    if media_type.endswith("+json") or media_type.endswith("+xml"):
        return False
    return True


def _is_html_response(media_type: str | None, body_text: str) -> bool:
    if media_type in HTML_MEDIA_TYPES:
        return True
    if media_type is None or media_type == "text/plain":
        return _looks_like_html(body_text)
    return False


def _decode_response_text(response: httpx.Response) -> tuple[str, int, bool]:
    raw_content = response.content
    byte_length = len(raw_content)
    truncated = byte_length > settings.max_response_bytes
    media_type = _normalize_media_type(_get_header(getattr(response, "headers", None), "content-type"))
    if _is_binary_media_type(media_type):
        return "", byte_length, truncated
    content = raw_content[: settings.max_response_bytes]
    return content.decode(response.encoding or "utf-8", errors="replace"), byte_length, truncated


async def _get_text(
    client: httpx.AsyncClient,
    url: str,
    *,
    validate_redirects: bool = False,
    headers: Mapping[str, str] | None = None,
) -> tuple[httpx.Response, str, int, bool]:
    request_kwargs = {"headers": headers} if headers else {}
    if not validate_redirects:
        response = await client.get(url, **request_kwargs)
    else:
        current_url = url
        response = await client.get(current_url, follow_redirects=False, **request_kwargs)
        redirects = 0
        while response.is_redirect:
            location = response.headers.get("location")
            if not location:
                break
            redirects += 1
            if redirects > MAX_SITEMAP_REDIRECTS:
                raise httpx.TooManyRedirects("Exceeded maximum sitemap redirects", request=response.request)
            next_url = urljoin(str(response.url), location)
            await validate_public_url(next_url)
            current_url = next_url
            response = await client.get(current_url, follow_redirects=False, **request_kwargs)

    response.raise_for_status()
    text, byte_length, truncated = _decode_response_text(response)
    return response, text, byte_length, truncated


def _extract_x_robots_headers(response_headers: httpx.Headers | Mapping[str, str] | None) -> list[str]:
    if not response_headers:
        return []
    if hasattr(response_headers, "get_list"):
        return list(response_headers.get_list("x-robots-tag"))
    return [value for key, value in response_headers.items() if key.lower() == "x-robots-tag"]


def _extract_redirect_hops(
    response_history: Iterable[httpx.Response] | None = None,
) -> list[RedirectHop]:
    if not response_history:
        return []
    hops: list[RedirectHop] = []
    for hop in response_history:
        hop_headers = getattr(hop, "headers", None)
        location = hop_headers.get("location") if hop_headers and hasattr(hop_headers, "get") else None
        hops.append(
            RedirectHop(
                url=str(hop.url),
                status_code=int(hop.status_code),
                location=location,
                x_robots_tag=_extract_x_robots_headers(hop_headers),
            )
        )
    return hops


def _split_directive_segments(raw: str) -> list[str]:
    parts = raw.split(",")
    segments: list[str] = []
    idx = 0
    while idx < len(parts):
        segment = parts[idx].strip()
        if segment and idx + 1 < len(parts) and _UNAVAILABLE_AFTER_WEEKDAY_RE.search(segment):
            next_part = parts[idx + 1].strip()
            segment = f"{segment}, {next_part}" if next_part else segment
            idx += 2
        else:
            idx += 1
        if segment:
            segments.append(segment)
    return segments


def _parse_page_directives(
    response_headers: httpx.Headers | Mapping[str, str] | None = None,
    html: str = "",
    response_history: Iterable[httpx.Response] | None = None,
) -> list[PageDirective]:
    directives: list[PageDirective] = []
    seen: set[tuple[str, str, str | None, str | None]] = set()

    def _add(
        source: Literal["x-robots-tag", "meta"],
        directive: str,
        target: str | None,
        *,
        value: str | None = None,
        hop_url: str | None = None,
    ) -> None:
        normalized_dir = directive.strip().lower()
        if normalized_dir not in TRACKED_PAGE_DIRECTIVES:
            return
        normalized_target = target.strip() if target else None
        if normalized_target and normalized_target.lower() in {"*", "all", "robots"}:
            normalized_target = None
        normalized_value = value.strip() if isinstance(value, str) and value.strip() else None
        key = (
            source,
            normalized_dir,
            normalized_target,
            normalized_value.lower() if normalized_value is not None else None,
        )
        if key not in seen:
            seen.add(key)
            directives.append(
                PageDirective(
                    source=source,
                    directive=normalized_dir,
                    target=normalized_target,
                    value=normalized_value,
                    hop_url=hop_url,
                )
            )

    def _parse_segment_tokens(
        source: Literal["x-robots-tag", "meta"],
        segment: str,
        target: str | None,
        hop_url: str | None = None,
    ) -> None:
        remaining = segment.strip()
        while remaining:
            match = _PARAM_DIRECTIVE_START_RE.match(remaining)
            if match:
                param_name = match.group(1).lower()
                rest = match.group(2).strip()
                if param_name == "unavailable_after":
                    _add(source, param_name, target, value=rest or None, hop_url=hop_url)
                    return
                if not rest:
                    _add(source, param_name, target, value=None, hop_url=hop_url)
                    return
                parts = rest.split(None, 1)
                _add(source, param_name, target, value=parts[0], hop_url=hop_url)
                remaining = parts[1].strip() if len(parts) > 1 else ""
                continue

            parts = remaining.split(None, 1)
            token = parts[0]
            rest = parts[1].strip() if len(parts) > 1 else ""
            if ":" in token:
                left, right = token.split(":", 1)
                left_lower = left.strip().lower()
                if left_lower in _DIRECTIVE_PARAM_PREFIXES:
                    if left_lower == "unavailable_after":
                        combined = (
                            f"{right.strip()} {rest}".strip()
                            if right.strip() and rest
                            else (right.strip() or rest)
                        )
                        _add(source, left_lower, target, value=combined or None, hop_url=hop_url)
                        return
                    if right.strip():
                        _add(source, left_lower, target, value=right.strip(), hop_url=hop_url)
                    elif rest:
                        rest_parts = rest.split(None, 1)
                        _add(source, left_lower, target, value=rest_parts[0], hop_url=hop_url)
                        rest = rest_parts[1].strip() if len(rest_parts) > 1 else ""
                    else:
                        _add(source, left_lower, target, value=None, hop_url=hop_url)
                    remaining = rest
                    continue
            if token.strip().lower() in _UNPARAMETERIZED_PAGE_DIRECTIVES:
                _add(source, token, target, hop_url=hop_url)
            remaining = rest

    def _parse_x_robots_values(header_values: Iterable[str], hop_url: str | None = None) -> None:
        for header_value in header_values:
            current_target: str | None = None
            for segment in _split_directive_segments(header_value):
                if ":" in segment:
                    left, right = segment.split(":", 1)
                    candidate = left.strip()
                    if (
                        candidate
                        and " " not in candidate
                        and candidate.lower() not in _DIRECTIVE_PARAM_PREFIXES
                        and candidate.lower() not in _UNPARAMETERIZED_PAGE_DIRECTIVES
                    ):
                        current_target = candidate
                        segment = right.strip()
                if segment:
                    _parse_segment_tokens("x-robots-tag", segment, current_target, hop_url=hop_url)

    for hop in response_history or ():
        hop_headers = getattr(hop, "headers", None)
        _parse_x_robots_values(_extract_x_robots_headers(hop_headers), hop_url=str(hop.url))

    _parse_x_robots_values(_extract_x_robots_headers(response_headers), hop_url=None)

    if html:
        soup = BeautifulSoup(html, "html.parser")
        for meta in soup.find_all("meta"):
            name = meta.get("name")
            content = meta.get("content")
            if not isinstance(name, str) or not isinstance(content, str):
                continue
            name_stripped = name.strip()
            name_lower = name_stripped.lower()
            is_robot_meta = (
                name_lower == "robots"
                or name_lower in _AI_AGENT_CATEGORY_BY_LOWER
                or name_lower in _EXTRA_ROBOT_META_NAMES
                or name_lower.endswith("bot")
            )
            if not is_robot_meta:
                continue
            target = None if name_lower == "robots" else name_stripped
            for segment in _split_directive_segments(content):
                _parse_segment_tokens("meta", segment, target)

    return directives


def _has_blocking_directive(
    directives: list[PageDirective],
    category: Literal["search", "training"],
    *,
    now: datetime | None = None,
) -> bool:
    blocking = BLOCKING_SEARCH_DIRECTIVES if category == "search" else BLOCKING_TRAINING_DIRECTIVES
    for item in directives:
        target_matches = (
            item.target is None
            or _AI_AGENT_CATEGORY_BY_LOWER.get(item.target.lower()) == category
        )
        if not target_matches:
            continue
        if item.directive in blocking:
            return True
        if category == "search" and is_blocking_max_snippet(item):
            return True
        if is_expired_unavailable_after(item, now=now):
            return True
    return False


def _probe_live_status(probe: CrawlerProbeResult) -> Literal["allowed", "blocked", "unknown"]:
    if probe.timed_out or (probe.error is not None and probe.status_code is None and not probe.waf_detected):
        return "unknown"
    return "allowed" if probe.accessible else "blocked"


def _attach_live_probe_status(
    agents: list[AgentRule],
    crawler_probes: Sequence[CrawlerProbeResult] | None = None,
) -> list[AgentRule]:
    if not crawler_probes:
        return agents
    probes_by_lower = {probe.agent.lower(): probe for probe in crawler_probes}
    updated: list[AgentRule] = []
    for agent in agents:
        probe = probes_by_lower.get(agent.agent.lower())
        if probe is None:
            updated.append(agent)
        else:
            updated.append(
                agent.model_copy(
                    update={
                        "live_status": _probe_live_status(probe),
                        "live_status_code": probe.status_code,
                    }
                )
            )
    return updated


def _evaluate_robots_pass(
    agents: list[AgentRule],
    directives: list[PageDirective],
    waf_barriers: list[WafBarrier] | None = None,
    crawler_probes: Sequence[CrawlerProbeResult] | None = None,
    *,
    now: datetime | None = None,
) -> tuple[bool, bool, bool]:
    probes_by_lower = {probe.agent.lower(): probe for probe in (crawler_probes or ())}

    def _category_live_allowed(category: Literal["search", "training"]) -> bool:
        category_probes = [
            probes_by_lower[agent.agent.lower()]
            for agent in agents
            if agent.category == category and agent.agent.lower() in probes_by_lower
        ]
        if category_probes:
            return all(probe.accessible for probe in category_probes)
        return not bool(waf_barriers)

    search_allowed = all(agent.status == "allowed" for agent in agents if agent.category == "search")
    training_allowed = all(agent.status == "allowed" for agent in agents if agent.category == "training")
    search_passed = (
        search_allowed
        and not _has_blocking_directive(directives, "search", now=now)
        and _category_live_allowed("search")
    )
    training_passed = (
        training_allowed
        and not _has_blocking_directive(directives, "training", now=now)
        and _category_live_allowed("training")
    )
    return search_passed, search_passed, training_passed


def _apply_crawler_probes_to_robots(
    robots: RobotsReport,
    crawler_probes: Sequence[CrawlerProbeResult] | None,
) -> RobotsReport:
    if not crawler_probes:
        return robots
    updated_agents = _attach_live_probe_status(list(robots.agents), crawler_probes)
    if robots.error is not None:
        return robots.model_copy(update={"agents": updated_agents})
    passed, search_passed, training_passed = _evaluate_robots_pass(
        updated_agents,
        robots.page_directives,
        robots.waf_barriers,
        crawler_probes,
    )
    return robots.model_copy(
        update={
            "agents": updated_agents,
            "passed": passed,
            "search_passed": search_passed,
            "training_passed": training_passed,
        }
    )


def _resolve_passive_tdm(
    tdm_signals: list[TDMSignal],
) -> tuple[Literal["reserved", "not_reserved", "not_declared"], str | None]:
    signals_by_source = {sig.source: sig for sig in tdm_signals if sig.reservation is not None}
    for source in ("http_header", "html_meta"):
        winning = signals_by_source.get(source)
        if winning is not None and winning.reservation is not None:
            policy_url = winning.policy_url if winning.reservation == "reserved" else None
            return winning.reservation, policy_url
    return "not_declared", None


async def _check_robots_with_text(
    client: httpx.AsyncClient,
    target_url: str,
    response_headers: httpx.Headers | Mapping[str, str] | None = None,
    html: str = "",
    *,
    response_history: Iterable[httpx.Response] | None = None,
    waf_barriers: list[WafBarrier] | None = None,
    crawler_probes: Sequence[CrawlerProbeResult] | None = None,
) -> tuple[RobotsReport, str | None]:
    root = _site_root(target_url)
    url = urljoin(root, "robots.txt")
    history_list = list(response_history) if response_history else []
    redirect_hops = _extract_redirect_hops(history_list)
    barriers = list(waf_barriers) if waf_barriers else []
    waf_detected = bool(barriers)
    page_directives = _parse_page_directives(response_headers, html, response_history=history_list)
    header_content_signals, header_malformed_content_signals = parse_content_signals_from_headers(response_headers)
    header_content_usage, header_malformed_content_usage = parse_content_usage_from_headers(response_headers)
    header_tdm, _ = parse_tdm_from_headers(response_headers, base_url=target_url)
    meta_tdm, _ = parse_tdm_from_html(html, base_url=target_url)
    tdm_signals = [sig for sig in (header_tdm, meta_tdm) if sig is not None]
    tdm_reservation, tdm_policy_url = _resolve_passive_tdm(tdm_signals)
    try:
        robots_response, text, response_byte_length, response_truncated = await _get_text(
            client,
            url,
            validate_redirects=True,
        )
        cleaned_text = text.lstrip("\ufeff")
        robots_media_type = _normalize_media_type(
            _get_header(getattr(robots_response, "headers", None), "content-type")
        )
        robots_barriers = detect_waf_barriers(robots_response, cleaned_text)
        if robots_barriers:
            _merge_waf_barriers(barriers, robots_barriers)
            agents = _attach_live_probe_status(
                [
                    AgentRule(agent=agent, status="blocked", category=AI_AGENT_CATEGORIES[agent])
                    for agent in AI_AGENTS
                ],
                crawler_probes,
            )
            return (
                RobotsReport(
                    url=url,
                    found=False,
                    passed=False,
                    agents=agents,
                    evaluated_url=target_url,
                    search_passed=False,
                    training_passed=False,
                    byte_length=response_byte_length,
                    truncated=response_truncated,
                    page_directives=page_directives,
                    content_signals=header_content_signals,
                    malformed_content_signals=header_malformed_content_signals,
                    content_usage=header_content_usage,
                    malformed_content_usage=header_malformed_content_usage,
                    tdm_signals=tdm_signals,
                    tdm_reservation=tdm_reservation,
                    tdm_policy_url=tdm_policy_url,
                    redirect_count=len(redirect_hops),
                    redirect_hops=redirect_hops,
                    waf_detected=True,
                    waf_barriers=barriers,
                    findings=[
                        ValidationFinding(
                            code="robots_waf_interstitial",
                            severity="error",
                            message=(
                                "robots.txt returned HTTP 200 with a WAF or bot-protection "
                                "challenge interstitial instead of a robots.txt file."
                            ),
                            target=url,
                        )
                    ],
                    error="HTTP 200 robots.txt response is a WAF challenge or bot-protection interstitial",
                ),
                None,
            )

        if robots_media_type in HTML_MEDIA_TYPES or _looks_like_html(cleaned_text):
            agents = _attach_live_probe_status(
                [
                    AgentRule(agent=agent, status="allowed", category=AI_AGENT_CATEGORIES[agent])
                    for agent in AI_AGENTS
                ],
                crawler_probes,
            )
            passed, search_passed, training_passed = _evaluate_robots_pass(
                agents,
                page_directives,
                barriers,
                crawler_probes,
            )
            return (
                RobotsReport(
                    url=url,
                    found=False,
                    passed=passed,
                    agents=agents,
                    evaluated_url=target_url,
                    search_passed=search_passed,
                    training_passed=training_passed,
                    byte_length=response_byte_length,
                    truncated=response_truncated,
                    page_directives=page_directives,
                    content_signals=header_content_signals,
                    malformed_content_signals=header_malformed_content_signals,
                    content_usage=header_content_usage,
                    malformed_content_usage=header_malformed_content_usage,
                    tdm_signals=tdm_signals,
                    tdm_reservation=tdm_reservation,
                    tdm_policy_url=tdm_policy_url,
                    redirect_count=len(redirect_hops),
                    redirect_hops=redirect_hops,
                    waf_detected=waf_detected,
                    waf_barriers=barriers,
                    findings=[
                        ValidationFinding(
                            code="robots_html_soft_404",
                            severity="warning",
                            message=(
                                "robots.txt returned HTTP 200 with HTML content (soft-404) "
                                "instead of plain text; treated as missing."
                            ),
                            target=url,
                        )
                    ],
                ),
                None,
            )

        robots_content_signals, robots_malformed_content_signals = parse_content_signals_from_robots(cleaned_text)
        content_signals = [*header_content_signals, *robots_content_signals]
        malformed_content_signals = [*header_malformed_content_signals, *robots_malformed_content_signals]
        robots_content_usage, robots_malformed_content_usage = parse_content_usage_from_robots(
            cleaned_text,
            target_url=target_url,
        )
        content_usage = [*header_content_usage, *robots_content_usage]
        malformed_content_usage = [*header_malformed_content_usage, *robots_malformed_content_usage]
        parser = RobotsTxtParser(cleaned_text)
        byte_length = max(response_byte_length, parser.byte_length)
        truncated = parser.truncated or response_truncated
        agents: list[AgentRule] = []
        for agent in AI_AGENTS:
            match = parser.evaluate(agent, target_url)
            agents.append(
                AgentRule(
                    agent=agent,
                    status="allowed" if match.allowed else "blocked",
                    category=AI_AGENT_CATEGORIES[agent],
                    matched_rule=match.matched_rule,
                    matched_group=match.matched_group,
                    crawl_delay=match.crawl_delay,
                )
            )
        agents = _attach_live_probe_status(agents, crawler_probes)
        sitemaps = [entry.strip() for entry in parser.sitemaps if entry and entry.strip()]
        licenses = [entry.strip() for entry in parser.licenses if entry and entry.strip()]
        crawl_delays = parser.crawl_delays
        findings: list[ValidationFinding] = []
        if truncated:
            findings.append(
                ValidationFinding(
                    code="robots_truncated",
                    severity="warning",
                    message=(
                        f"robots.txt is {byte_length} bytes, exceeding the {MAX_ROBOTS_BYTES}-byte "
                        "(512 KiB) RFC 9309 parsing limit; trailing rules were ignored."
                    ),
                    target=url,
                )
            )
        max_crawl_delay = settings.robots_max_crawl_delay_seconds
        for agent_group, delay in crawl_delays.items():
            if delay > max_crawl_delay:
                findings.append(
                    ValidationFinding(
                        code="robots_excessive_crawl_delay",
                        severity="warning",
                        message=(
                            f"Crawl-delay of {delay:g}s for User-agent '{agent_group}' exceeds "
                            f"the {max_crawl_delay:g}s threshold and may throttle crawling."
                        ),
                        target=agent_group,
                    )
                )
        passed, search_passed, training_passed = _evaluate_robots_pass(
            agents,
            page_directives,
            barriers,
            crawler_probes,
        )
        return (
            RobotsReport(
                url=url,
                found=True,
                passed=passed,
                agents=agents,
                evaluated_url=target_url,
                search_passed=search_passed,
                training_passed=training_passed,
                byte_length=byte_length,
                truncated=truncated,
                crawl_delay=crawl_delays.get("*"),
                crawl_delays=crawl_delays,
                page_directives=page_directives,
                content_signals=content_signals,
                malformed_content_signals=malformed_content_signals,
                content_usage=content_usage,
                malformed_content_usage=malformed_content_usage,
                tdm_signals=tdm_signals,
                tdm_reservation=tdm_reservation,
                tdm_policy_url=tdm_policy_url,
                sitemaps=sitemaps,
                licenses=licenses,
                redirect_count=len(redirect_hops),
                redirect_hops=redirect_hops,
                waf_detected=waf_detected,
                waf_barriers=barriers,
                findings=findings,
            ),
            cleaned_text,
        )
    except ValueError as exc:
        agents = [
            AgentRule(agent=agent, status="unknown", category=AI_AGENT_CATEGORIES[agent])
            for agent in AI_AGENTS
        ]
        return (
            RobotsReport(
                url=url,
                found=False,
                passed=False,
                agents=agents,
                evaluated_url=target_url,
                search_passed=False,
                training_passed=False,
                page_directives=page_directives,
                content_signals=header_content_signals,
                malformed_content_signals=header_malformed_content_signals,
                content_usage=header_content_usage,
                malformed_content_usage=header_malformed_content_usage,
                tdm_signals=tdm_signals,
                tdm_reservation=tdm_reservation,
                tdm_policy_url=tdm_policy_url,
                redirect_count=len(redirect_hops),
                redirect_hops=redirect_hops,
                waf_detected=waf_detected,
                waf_barriers=barriers,
                error=str(exc),
            ),
            None,
        )
    except httpx.HTTPStatusError as exc:
        status_code = exc.response.status_code
        err_body, _, _ = _decode_response_text(exc.response)
        if status_code == 429:
            robots_barriers = detect_waf_barriers(exc.response, err_body)
            _merge_waf_barriers(barriers, robots_barriers)
            agents = _attach_live_probe_status(
                [
                    AgentRule(agent=agent, status="blocked", category=AI_AGENT_CATEGORIES[agent])
                    for agent in AI_AGENTS
                ],
                crawler_probes,
            )
            return (
                RobotsReport(
                    url=url,
                    found=False,
                    passed=False,
                    agents=agents,
                    evaluated_url=target_url,
                    search_passed=False,
                    training_passed=False,
                    page_directives=page_directives,
                    content_signals=header_content_signals,
                    malformed_content_signals=header_malformed_content_signals,
                    content_usage=header_content_usage,
                    malformed_content_usage=header_malformed_content_usage,
                    tdm_signals=tdm_signals,
                    tdm_reservation=tdm_reservation,
                    tdm_policy_url=tdm_policy_url,
                    redirect_count=len(redirect_hops),
                    redirect_hops=redirect_hops,
                    waf_detected=bool(barriers),
                    waf_barriers=barriers,
                    findings=[
                        ValidationFinding(
                            code="robots_rate_limited",
                            severity="error",
                            message=(
                                "robots.txt returned HTTP 429 Too Many Requests; treated as a "
                                "temporary crawl hold per RFC 9309 Section 2.3.1.4."
                            ),
                            target=url,
                        )
                    ],
                    error="HTTP 429 (Too Many Requests): temporary crawl hold per RFC 9309 Section 2.3.1.4",
                ),
                None,
            )
        if 400 <= status_code <= 499:
            robots_barriers = detect_waf_barriers(exc.response, err_body)
            if robots_barriers:
                _merge_waf_barriers(barriers, robots_barriers)
                agents = _attach_live_probe_status(
                    [
                        AgentRule(agent=agent, status="blocked", category=AI_AGENT_CATEGORIES[agent])
                        for agent in AI_AGENTS
                    ],
                    crawler_probes,
                )
                return (
                    RobotsReport(
                        url=url,
                        found=False,
                        passed=False,
                        agents=agents,
                        evaluated_url=target_url,
                        search_passed=False,
                        training_passed=False,
                        page_directives=page_directives,
                        content_signals=header_content_signals,
                        malformed_content_signals=header_malformed_content_signals,
                        content_usage=header_content_usage,
                        malformed_content_usage=header_malformed_content_usage,
                        tdm_signals=tdm_signals,
                        tdm_reservation=tdm_reservation,
                        tdm_policy_url=tdm_policy_url,
                        redirect_count=len(redirect_hops),
                        redirect_hops=redirect_hops,
                        waf_detected=True,
                        waf_barriers=barriers,
                        findings=[
                            ValidationFinding(
                                code="robots_waf_blocked",
                                severity="error",
                                message=(
                                    f"robots.txt returned HTTP {status_code} with WAF or "
                                    "access-control barriers."
                                ),
                                target=url,
                            )
                        ],
                        error=f"HTTP {status_code}: robots.txt blocked by WAF or access control",
                    ),
                    None,
                )
            agents = _attach_live_probe_status(
                [
                    AgentRule(agent=agent, status="allowed", category=AI_AGENT_CATEGORIES[agent])
                    for agent in AI_AGENTS
                ],
                crawler_probes,
            )
            passed, search_passed, training_passed = _evaluate_robots_pass(
                agents,
                page_directives,
                barriers,
                crawler_probes,
            )
            return (
                RobotsReport(
                    url=url,
                    found=False,
                    passed=passed,
                    agents=agents,
                    evaluated_url=target_url,
                    search_passed=search_passed,
                    training_passed=training_passed,
                    page_directives=page_directives,
                    content_signals=header_content_signals,
                    malformed_content_signals=header_malformed_content_signals,
                    content_usage=header_content_usage,
                    malformed_content_usage=header_malformed_content_usage,
                    tdm_signals=tdm_signals,
                    tdm_reservation=tdm_reservation,
                    tdm_policy_url=tdm_policy_url,
                    redirect_count=len(redirect_hops),
                    redirect_hops=redirect_hops,
                    waf_detected=waf_detected,
                    waf_barriers=barriers,
                ),
                None,
            )
        if 500 <= status_code <= 599:
            agents = _attach_live_probe_status(
                [
                    AgentRule(agent=agent, status="blocked", category=AI_AGENT_CATEGORIES[agent])
                    for agent in AI_AGENTS
                ],
                crawler_probes,
            )
            return (
                RobotsReport(
                    url=url,
                    found=False,
                    passed=False,
                    agents=agents,
                    evaluated_url=target_url,
                    search_passed=False,
                    training_passed=False,
                    page_directives=page_directives,
                    content_signals=header_content_signals,
                    malformed_content_signals=header_malformed_content_signals,
                    content_usage=header_content_usage,
                    malformed_content_usage=header_malformed_content_usage,
                    tdm_signals=tdm_signals,
                    tdm_reservation=tdm_reservation,
                    tdm_policy_url=tdm_policy_url,
                    redirect_count=len(redirect_hops),
                    redirect_hops=redirect_hops,
                    waf_detected=waf_detected,
                    waf_barriers=barriers,
                    error=f"HTTP {status_code}",
                ),
                None,
            )
        agents = [
            AgentRule(agent=agent, status="unknown", category=AI_AGENT_CATEGORIES[agent])
            for agent in AI_AGENTS
        ]
        return (
            RobotsReport(
                url=url,
                found=False,
                passed=False,
                agents=agents,
                evaluated_url=target_url,
                search_passed=False,
                training_passed=False,
                page_directives=page_directives,
                content_signals=header_content_signals,
                malformed_content_signals=header_malformed_content_signals,
                content_usage=header_content_usage,
                malformed_content_usage=header_malformed_content_usage,
                tdm_signals=tdm_signals,
                tdm_reservation=tdm_reservation,
                tdm_policy_url=tdm_policy_url,
                redirect_count=len(redirect_hops),
                redirect_hops=redirect_hops,
                waf_detected=waf_detected,
                waf_barriers=barriers,
                error=f"HTTP {status_code}",
            ),
            None,
        )
    except httpx.HTTPError as exc:
        agents = [
            AgentRule(agent=agent, status="unknown", category=AI_AGENT_CATEGORIES[agent])
            for agent in AI_AGENTS
        ]
        return (
            RobotsReport(
                url=url,
                found=False,
                passed=False,
                agents=agents,
                evaluated_url=target_url,
                search_passed=False,
                training_passed=False,
                page_directives=page_directives,
                content_signals=header_content_signals,
                malformed_content_signals=header_malformed_content_signals,
                tdm_signals=tdm_signals,
                tdm_reservation=tdm_reservation,
                tdm_policy_url=tdm_policy_url,
                redirect_count=len(redirect_hops),
                redirect_hops=redirect_hops,
                waf_detected=waf_detected,
                waf_barriers=barriers,
                error=str(exc),
            ),
            None,
        )


async def check_robots(
    client: httpx.AsyncClient,
    target_url: str,
    response_headers: httpx.Headers | Mapping[str, str] | None = None,
    html: str = "",
    *,
    response_history: Iterable[httpx.Response] | None = None,
    waf_barriers: list[WafBarrier] | None = None,
    crawler_probes: Sequence[CrawlerProbeResult] | None = None,
) -> RobotsReport:
    report, _ = await _check_robots_with_text(
        client,
        target_url,
        response_headers,
        html,
        response_history=response_history,
        waf_barriers=waf_barriers,
        crawler_probes=crawler_probes,
    )
    return report


_DEFAULT_CHECK_ROBOTS = check_robots


def _normalize_media_type(content_type: str | None) -> str | None:
    if not content_type:
        return None
    media_type = content_type.split(";", 1)[0].strip().lower()
    return media_type or None


def _looks_like_html(text: str) -> bool:
    return bool(HTML_BODY_PREFIX_RE.match(text.lstrip("\ufeff")))


async def check_llms_file(
    client: httpx.AsyncClient,
    url: str,
    *,
    link_check_mode: LLMsLinkCheckMode = "sampled",
) -> LLMsFileReport:
    return await _check_llms_file_impl(
        client,
        url,
        link_check_mode=link_check_mode,
        validate_url=validate_public_url,
        fetch_text=_get_text,
    )


_DEFAULT_CHECK_LLMS_FILE = check_llms_file


def _get_header(headers: Mapping[str, str] | None, name: str) -> str | None:
    if not headers:
        return None
    target = name.lower()
    for key, value in headers.items():
        if key.lower() == target and isinstance(value, str):
            return value
    return None


def _analyze_page_metadata(
    html: str,
    base_url: str = "",
    headers: Mapping[str, str] | None = None,
    rendered_html: str | None = None,
) -> tuple[SchemaReport, ProvenanceReport]:
    schema_report, provenance_report, _ = _analyze_page_metadata_with_profiles(
        html,
        base_url=base_url,
        headers=headers,
        rendered_html=rendered_html,
    )
    return schema_report, provenance_report


def _analyze_page_metadata_with_profiles(
    html: str,
    base_url: str = "",
    headers: Mapping[str, str] | None = None,
    rendered_html: str | None = None,
) -> tuple[SchemaReport, ProvenanceReport, list[str]]:
    soup = BeautifulSoup(html, "html.parser")
    extracted = extract_page_metadata(
        html,
        base_url=base_url,
        headers=headers,
        rendered_html=rendered_html,
        soup=soup,
    )
    provenance_report, author_profile_urls = analyze_provenance(
        html,
        base_url=base_url,
        headers=headers,
        soup=soup,
        extracted_metadata=extracted,
    )
    return extracted.schema_report, provenance_report, author_profile_urls


def extract_schema(html: str, rendered_html: str | None = None, base_url: str = "") -> SchemaReport:
    schema_report, _ = _analyze_page_metadata(html, base_url=base_url, rendered_html=rendered_html)
    return schema_report


_SERIALIZE_DOM_WITH_SHADOW_JS = """() => {
  const rootEl = document.documentElement;
  if (!rootEl) {
    return null;
  }

  const HIDDEN_MARKER = "data-geo-audit-hidden";
  const SKIP_STYLE_TAGS = new Set([
    "html", "head", "title", "meta", "link", "base",
    "script", "style", "noscript", "template",
  ]);

  const isComputedHidden = (el) => {
    if (!el || el.nodeType !== 1 || typeof window.getComputedStyle !== "function") {
      return false;
    }
    const tag = el.tagName ? el.tagName.toLowerCase() : "";
    if (SKIP_STYLE_TAGS.has(tag)) {
      return false;
    }
    try {
      const cs = window.getComputedStyle(el);
      if (!cs) return false;
      return cs.display === "none" || cs.visibility === "hidden";
    } catch (_err) {
      return false;
    }
  };

  const escapeAttr = (value) =>
    String(value)
      .replace(/&/g, "&amp;")
      .replace(/"/g, "&quot;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;");

  const escapeText = (value) =>
    String(value)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;");

  const formatStartTag = (el, markHidden = false) => {
    const tag = el.tagName.toLowerCase();
    let attrs = "";
    let hasMarker = false;
    for (const attr of Array.from(el.attributes || [])) {
      if (attr.name === HIDDEN_MARKER) {
        hasMarker = true;
      }
      attrs += ` ${attr.name}="${escapeAttr(attr.value)}"`;
    }
    if (markHidden && !hasMarker) {
      attrs += ` ${HIDDEN_MARKER}="true"`;
    }
    return `<${tag}${attrs}>`;
  };

  const doctypePrefix = () => {
    const dt = document.doctype;
    if (!dt) return "";
    return `<!DOCTYPE ${dt.name}>\\n`;
  };

  const collectOpenShadowRoots = (root, out) => {
    if (!root) return;
    if (root.nodeType === 1 && root.shadowRoot && root.shadowRoot.mode === "open") {
      out.push(root.shadowRoot);
      collectOpenShadowRoots(root.shadowRoot, out);
    }
    const elements = typeof root.querySelectorAll === "function" ? root.querySelectorAll("*") : [];
    for (const el of elements) {
      if (el.shadowRoot && el.shadowRoot.mode === "open") {
        out.push(el.shadowRoot);
        collectOpenShadowRoots(el.shadowRoot, out);
      }
    }
  };

  const collectComputedHiddenElements = (root, out) => {
    if (!root) return;
    if (root.nodeType === 1) {
      const tag = root.tagName ? root.tagName.toLowerCase() : "";
      if (SKIP_STYLE_TAGS.has(tag)) {
        return;
      }
      if (!root.hasAttribute(HIDDEN_MARKER) && isComputedHidden(root)) {
        out.push(root);
        return;
      }
      if (root.shadowRoot && root.shadowRoot.mode === "open") {
        for (const child of Array.from(root.shadowRoot.children || [])) {
          collectComputedHiddenElements(child, out);
        }
      }
    }
    for (const child of Array.from(root.children || [])) {
      collectComputedHiddenElements(child, out);
    }
  };

  if (typeof rootEl.getHTML === "function") {
    const shadowRoots = [];
    collectOpenShadowRoots(rootEl, shadowRoots);
    const hiddenToMark = [];
    if (document.body) {
      collectComputedHiddenElements(document.body, hiddenToMark);
    }
    const marked = [];
    try {
      for (const el of hiddenToMark) {
        el.setAttribute(HIDDEN_MARKER, "true");
        marked.push(el);
      }
      const inner = rootEl.getHTML({ serializableShadowRoots: true, shadowRoots });
      return `${doctypePrefix()}${formatStartTag(rootEl)}${inner}</html>`;
    } finally {
      for (const el of marked) {
        el.removeAttribute(HIDDEN_MARKER);
      }
    }
  }

  const VOID_TAGS = new Set([
    "area", "base", "br", "col", "embed", "hr", "img", "input",
    "link", "meta", "param", "source", "track", "wbr",
  ]);
  const RAW_TEXT_TAGS = new Set(["script", "style"]);

  const serializeNode = (node, inBody = false, ancestorHidden = false) => {
    if (!node) return "";
    if (node.nodeType === 3) {
      return escapeText(node.nodeValue || "");
    }
    if (node.nodeType === 8) {
      return `<!--${node.nodeValue || ""}-->`;
    }
    if (node.nodeType !== 1) {
      return "";
    }
    const tag = node.tagName.toLowerCase();
    const nowInBody = inBody || tag === "body";
    const markHidden = nowInBody && !ancestorHidden && isComputedHidden(node);
    const nextAncestorHidden = ancestorHidden || markHidden;
    const startTag = formatStartTag(node, markHidden);
    if (VOID_TAGS.has(tag)) {
      return startTag;
    }
    let inner = "";
    if (node.shadowRoot && node.shadowRoot.mode === "open") {
      let shadowInner = "";
      for (const child of Array.from(node.shadowRoot.childNodes || [])) {
        shadowInner += serializeNode(child, nowInBody, nextAncestorHidden);
      }
      inner += `<template shadowrootmode="open">${shadowInner}</template>`;
    }
    if (RAW_TEXT_TAGS.has(tag)) {
      inner += node.textContent || "";
    } else if (tag === "template" && node.content) {
      for (const child of Array.from(node.content.childNodes || [])) {
        inner += serializeNode(child, nowInBody, nextAncestorHidden);
      }
    } else {
      for (const child of Array.from(node.childNodes || [])) {
        inner += serializeNode(child, nowInBody, nextAncestorHidden);
      }
    }
    return `${startTag}${inner}</${tag}>`;
  };

  return `${doctypePrefix()}${serializeNode(rootEl, false, false)}`;
}"""


async def render_html(url: str) -> str:
    try:
        async with async_playwright() as playwright:
            browser = await playwright.chromium.launch(headless=True)
            try:
                page = await browser.new_page()
                await page.goto(url, wait_until="networkidle", timeout=settings.browser_timeout_ms)
                serialized = await page.evaluate(_SERIALIZE_DOM_WITH_SHADOW_JS)
                if isinstance(serialized, str) and serialized.strip():
                    return serialized
                return await page.content()
            finally:
                await browser.close()
    except PlaywrightTimeoutError as exc:
        raise RuntimeError("The browser timed out while rendering the page") from exc


def _build_static_hydration_diagnostics(
    raw_snapshot: DOMSnapshot,
    *,
    config: Settings,
    include_findings: bool,
) -> tuple[dict[str, object], list[ValidationFinding]]:
    hydration_frameworks = list(raw_snapshot.hydration_frameworks)
    hydration_markers = list(raw_snapshot.hydration_markers)
    hydration_detected = bool(hydration_frameworks)
    spa_shell_ids = list(raw_snapshot.empty_spa_shell_ids)
    empty_spa_shell_detected = bool(spa_shell_ids) and (
        raw_snapshot.primary_word_count <= config.spa_shell_max_primary_words
    )

    fields: dict[str, object] = {
        "hydration_frameworks": hydration_frameworks,
        "hydration_markers": hydration_markers,
        "hydration_detected": hydration_detected,
        "empty_spa_shell_detected": empty_spa_shell_detected,
        "spa_shell_ids": spa_shell_ids,
    }

    findings: list[ValidationFinding] = []
    if include_findings:
        if empty_spa_shell_detected:
            shell_targets = ", ".join(f"#{shell_id}" for shell_id in spa_shell_ids)
            findings.append(
                ValidationFinding(
                    code="static_empty_spa_shell",
                    severity="warning",
                    message=(
                        f"Empty SPA mount shell ({shell_targets}) detected with sparse raw primary "
                        f"content ({raw_snapshot.primary_word_count} word(s)); page likely relies on "
                        "client-side JavaScript rendering."
                    ),
                    target=shell_targets,
                )
            )
        if hydration_detected:
            framework_list = ", ".join(hydration_frameworks)
            marker_list = ", ".join(hydration_markers)
            findings.append(
                ValidationFinding(
                    code="static_hydration_payload_detected",
                    severity="warning" if empty_spa_shell_detected else "info",
                    message=(
                        f"Detected static framework hydration payload(s) for {framework_list} "
                        f"({marker_list}) while headless browser rendering is unavailable."
                    ),
                    target=framework_list,
                )
            )

    return fields, findings


async def _check_javascript_with_snapshot(
    url: str,
    raw_html: str,
    *,
    raw_snapshot: DOMSnapshot | None = None,
    config: Settings | None = None,
) -> tuple[JavaScriptReport, str | None, DOMSnapshot | None]:
    """Compare raw and rendered content and return the rendered DOMSnapshot for reuse."""
    cfg = config if config is not None else settings
    raw_content = raw_snapshot if raw_snapshot is not None else build_dom_snapshot(raw_html)
    raw_words = raw_content.total_word_count
    raw_primary_words = raw_content.primary_word_count
    raw_primary_headings = raw_content.primary_heading_count
    try:
        rendered_html = await render_html(url)
    except (PlaywrightError, RuntimeError, OSError):
        hydration_fields, static_findings = _build_static_hydration_diagnostics(
            raw_content,
            config=cfg,
            include_findings=True,
        )
        return (
            JavaScriptReport(
                raw_word_count=raw_words,
                rendered_word_count=None,
                raw_to_rendered_ratio=None,
                js_reliant=None,
                rendering_available=False,
                error=RENDERING_UNAVAILABLE_MESSAGE,
                raw_primary_word_count=raw_primary_words,
                rendered_primary_word_count=None,
                primary_raw_to_rendered_ratio=None,
                raw_primary_heading_count=raw_primary_headings,
                rendered_primary_heading_count=None,
                primary_heading_parity=None,
                findings=static_findings,
                **hydration_fields,
            ),
            None,
            None,
        )

    rendered_content = build_dom_snapshot(rendered_html)
    rendered_words = rendered_content.total_word_count
    rendered_primary_words = rendered_content.primary_word_count
    rendered_primary_headings = rendered_content.primary_heading_count
    ratio = raw_words / rendered_words if rendered_words else 1.0
    primary_ratio = (
        raw_primary_words / rendered_primary_words
        if rendered_primary_words
        else 1.0
    )
    primary_heading_parity = (
        rendered_primary_headings == 0
        or raw_primary_headings >= rendered_primary_headings
    )
    word_reliant = rendered_primary_words > 0 and (
        raw_primary_words == 0 or primary_ratio < cfg.primary_js_word_ratio
    )
    js_reliant = word_reliant or not primary_heading_parity
    hydration_fields, _ = _build_static_hydration_diagnostics(
        raw_content,
        config=cfg,
        include_findings=False,
    )
    return (
        JavaScriptReport(
            raw_word_count=raw_words,
            rendered_word_count=rendered_words,
            raw_to_rendered_ratio=round(ratio, 3),
            js_reliant=js_reliant,
            raw_primary_word_count=raw_primary_words,
            rendered_primary_word_count=rendered_primary_words,
            primary_raw_to_rendered_ratio=round(primary_ratio, 3),
            raw_primary_heading_count=raw_primary_headings,
            rendered_primary_heading_count=rendered_primary_headings,
            primary_heading_parity=primary_heading_parity,
            **hydration_fields,
        ),
        rendered_html,
        rendered_content,
    )


async def check_javascript(
    url: str,
    raw_html: str,
    *,
    raw_snapshot: DOMSnapshot | None = None,
    config: Settings | None = None,
) -> tuple[JavaScriptReport, str | None]:
    """Compare raw and rendered content without failing the entire audit.

    Browser binaries are not available in every serverless runtime. The other
    audit checks remain useful in that environment, so return an explicit
    partial result instead of allowing Playwright's launch error to become an
    opaque HTTP 500 response.
    """
    report, rendered_html, _ = await _check_javascript_with_snapshot(
        url,
        raw_html,
        raw_snapshot=raw_snapshot,
        config=config,
    )
    return report, rendered_html


_DEFAULT_CHECK_JAVASCRIPT = check_javascript


async def fetch_tdmrep_file(
    client: httpx.AsyncClient,
    root: str,
    final_url: str,
) -> TDMRepFileReport:
    tdmrep_url = urljoin(root, ".well-known/tdmrep.json")
    try:
        await validate_public_url(tdmrep_url)
        response, text, _, truncated = await _get_text(client, tdmrep_url, validate_redirects=True)
        final_tdmrep_url = str(response.url)
        if final_tdmrep_url != tdmrep_url:
            await validate_public_url(final_tdmrep_url)
    except ValueError as exc:
        return TDMRepFileReport(url=tdmrep_url, found=False, valid=False, error=str(exc))
    except httpx.HTTPStatusError as exc:
        return TDMRepFileReport(
            url=tdmrep_url,
            found=False,
            valid=False,
            error=f"HTTP {exc.response.status_code}",
        )
    except httpx.HTTPError as exc:
        return TDMRepFileReport(url=tdmrep_url, found=False, valid=False, error=str(exc))

    if truncated:
        return TDMRepFileReport(
            url=final_tdmrep_url,
            found=True,
            valid=False,
            error="tdmrep.json exceeded max_response_bytes",
        )
    return parse_tdmrep_json(text, final_url, final_tdmrep_url)


async def fetch_ai_txt_file(
    client: httpx.AsyncClient,
    root: str,
    final_url: str,
) -> AITxtReport:
    ai_txt_url = urljoin(root, "ai.txt")
    try:
        await validate_public_url(ai_txt_url)
        response, text, _, truncated = await _get_text(client, ai_txt_url, validate_redirects=True)
        final_ai_txt_url = str(response.url)
        if final_ai_txt_url != ai_txt_url:
            await validate_public_url(final_ai_txt_url)
    except ValueError as exc:
        return AITxtReport(url=ai_txt_url, found=False, valid=False, error=str(exc))
    except httpx.HTTPStatusError as exc:
        return AITxtReport(
            url=ai_txt_url,
            found=False,
            valid=False,
            error=f"HTTP {exc.response.status_code}",
        )
    except httpx.HTTPError as exc:
        return AITxtReport(url=ai_txt_url, found=False, valid=False, error=str(exc))

    if truncated:
        return AITxtReport(
            url=final_ai_txt_url,
            found=True,
            valid=False,
            error="ai.txt exceeded max_response_bytes",
        )
    return parse_ai_txt(text, final_url, final_ai_txt_url)


async def fetch_rsl_file(
    client: httpx.AsyncClient,
    rsl_url: str,
    final_url: str,
    *,
    source: RSLDiscoverySource,
) -> RSLDocumentReport:
    """Fetch and safely parse an RSL 1.0 XML policy document with SSRF and size guards."""
    try:
        await validate_public_url(rsl_url)
        response, text, byte_length, truncated = await _get_text(
            client,
            rsl_url,
            validate_redirects=True,
        )
        final_rsl_url = str(response.url)
        if final_rsl_url != rsl_url:
            await validate_public_url(final_rsl_url)
    except ValueError as exc:
        return RSLDocumentReport(url=rsl_url, source=source, found=False, valid=False, error=str(exc))
    except httpx.HTTPStatusError as exc:
        return RSLDocumentReport(
            url=rsl_url,
            source=source,
            found=False,
            valid=False,
            error=f"HTTP {exc.response.status_code}",
        )
    except (httpx.HTTPError, asyncio.TimeoutError) as exc:
        return RSLDocumentReport(
            url=rsl_url,
            source=source,
            found=False,
            valid=False,
            error=str(exc) or "Request timed out",
        )

    if truncated or byte_length > settings.max_rsl_bytes:
        return RSLDocumentReport(
            url=final_rsl_url,
            source=source,
            found=True,
            valid=False,
            error=f"RSL XML exceeded maximum size limit ({settings.max_rsl_bytes} bytes)",
        )
    return parse_rsl_xml(
        text,
        final_url,
        final_rsl_url,
        source=source,
        max_bytes=settings.max_rsl_bytes,
    )


async def fetch_rsl_well_known(
    client: httpx.AsyncClient,
    root: str,
    final_url: str,
) -> RSLDocumentReport:
    """Probe /.well-known/rsl.xml on the target origin."""
    rsl_url = urljoin(root, ".well-known/rsl.xml")
    return await fetch_rsl_file(client, rsl_url, final_url, source="well_known")


async def fetch_discovered_rsl_policies(
    client: httpx.AsyncClient,
    *,
    root: str,
    final_url: str,
    robots_text: str | None,
    robots_report: RobotsReport | None,
    page_rsl_links: list[tuple[str, Literal["html_link", "http_link_header"]]],
    well_known_rsl: RSLDocumentReport,
) -> list[RSLDocumentReport]:
    """Discover RSL URLs from robots.txt, HTML links, and HTTP Link headers and fetch bounded policies."""
    discovered: list[tuple[str, RSLDiscoverySource]] = []
    seen_urls: set[str] = set()

    raw_robots_licenses: list[str] = []
    if robots_report is not None and robots_report.licenses:
        raw_robots_licenses.extend(robots_report.licenses)
    elif robots_text:
        raw_robots_licenses.extend(RobotsTxtParser(robots_text).licenses)

    for raw_license in raw_robots_licenses:
        resolved = _normalize_policy_url(raw_license, base_url=root)
        if resolved and resolved not in seen_urls:
            seen_urls.add(resolved)
            discovered.append((resolved, "robots_txt"))

    for link_url, link_source in page_rsl_links:
        if link_url not in seen_urls:
            seen_urls.add(link_url)
            discovered.append((link_url, link_source))

    well_known_url = urljoin(root, ".well-known/rsl.xml")
    documents: list[RSLDocumentReport] = []
    well_known_reused = False
    to_fetch: list[tuple[str, RSLDiscoverySource]] = []

    for rsl_url, source in discovered[: settings.max_rsl_documents]:
        if rsl_url == well_known_url or rsl_url == well_known_rsl.url:
            well_known_reused = True
            documents.append(well_known_rsl.model_copy(update={"source": source}))
        else:
            to_fetch.append((rsl_url, source))

    if to_fetch:
        fetched = await asyncio.gather(
            *(
                fetch_rsl_file(client, rsl_url, final_url, source=source)
                for rsl_url, source in to_fetch
            )
        )
        documents.extend(fetched)

    if not well_known_reused:
        documents.append(well_known_rsl)

    return documents


async def verify_tdm_policy_url(
    client: httpx.AsyncClient,
    url: str,
) -> TDMPolicyVerification:
    """Validate and fetch a declared TDM-Policy URL with SSRF protection and media-type checks."""
    try:
        await validate_public_url(url)
        response, text, byte_length, truncated = await _get_text(
            client,
            url,
            validate_redirects=True,
        )
        final_url = str(response.url)
        if final_url != url:
            await validate_public_url(final_url)
    except ValueError as exc:
        return TDMPolicyVerification(url=url, reachable=False, passed=False, error=str(exc))
    except httpx.HTTPStatusError as exc:
        return TDMPolicyVerification(
            url=url,
            reachable=False,
            status_code=int(exc.response.status_code),
            passed=False,
            error=f"HTTP {exc.response.status_code}",
        )
    except (httpx.HTTPError, asyncio.TimeoutError) as exc:
        return TDMPolicyVerification(
            url=url,
            reachable=False,
            passed=False,
            error=str(exc) or "Request timed out",
        )

    status_code = int(getattr(response, "status_code", 200))
    media_type = _normalize_media_type(response.headers.get("content-type"))
    valid_media_type = media_type in ALLOWED_TDM_POLICY_MEDIA_TYPES
    issues: list[str] = []

    if not valid_media_type:
        issues.append(
            f"Unsupported TDM-Policy Content-Type '{media_type or 'unknown'}'."
        )
    if not text.strip():
        issues.append("TDM-Policy document is empty.")
    if truncated:
        issues.append("TDM-Policy document exceeded max_response_bytes and was truncated.")
    elif media_type in JSON_MEDIA_TYPES and text.strip():
        try:
            json.loads(text.lstrip("\ufeff"))
        except (json.JSONDecodeError, TypeError) as exc:
            issues.append(f"Invalid JSON in TDM-Policy document: {exc}")

    passed = valid_media_type and bool(text.strip()) and not truncated and not issues
    return TDMPolicyVerification(
        url=url,
        final_url=final_url,
        reachable=True,
        status_code=status_code,
        content_type=media_type,
        valid_media_type=valid_media_type,
        byte_length=byte_length,
        truncated=truncated,
        passed=passed,
        issues=issues,
    )


async def verify_tdm_policy_urls(
    client: httpx.AsyncClient,
    policy_urls: Sequence[str],
    *,
    max_urls: int | None = None,
    timeout: float | None = None,
) -> list[TDMPolicyVerification]:
    """Verify up to a capped number of declared TDM-Policy URLs within a timeout budget."""
    cap = max_urls if max_urls is not None else settings.max_deep_verification_urls
    deduped: list[str] = []
    for raw in policy_urls:
        if raw and raw not in deduped:
            deduped.append(raw)
        if len(deduped) >= cap:
            break

    if not deduped:
        return []

    budget = timeout if timeout is not None else settings.request_timeout_seconds

    async def _bounded(target_url: str) -> TDMPolicyVerification:
        try:
            return await asyncio.wait_for(verify_tdm_policy_url(client, target_url), timeout=budget)
        except asyncio.TimeoutError:
            return TDMPolicyVerification(
                url=target_url,
                reachable=False,
                passed=False,
                error="Timed out while verifying TDM-Policy URL",
            )

    return list(await asyncio.gather(*(_bounded(u) for u in deduped)))


async def verify_markdown_alternate_url(
    client: httpx.AsyncClient,
    link: MarkdownAlternateLink,
    content_structure: ContentStructureReport,
    html_headings: Sequence[tuple[int, str]],
    *,
    html_snapshot: DOMSnapshot | None = None,
    html_text: str | None = None,
    config: Settings | None = None,
) -> MarkdownAlternateVerification:
    """Validate, fetch, and check Markdown parity for a <link rel="alternate" type="text/markdown"> URL."""
    return await _verify_markdown_alternate_url_impl(
        client,
        link,
        content_structure,
        html_headings,
        html_snapshot=html_snapshot,
        html_text=html_text,
        config=config,
        validate_url=validate_public_url,
        fetch_text=_get_text,
    )


async def verify_markdown_alternates(
    client: httpx.AsyncClient,
    alternate_links: Sequence[MarkdownAlternateLink],
    content_structure: ContentStructureReport,
    html_headings: Sequence[tuple[int, str]],
    *,
    html_snapshot: DOMSnapshot | None = None,
    html_text: str | None = None,
    max_urls: int | None = None,
    timeout: float | None = None,
    config: Settings | None = None,
) -> list[MarkdownAlternateVerification]:
    """Verify up to a capped number of Markdown alternate links within a timeout budget."""
    return await _verify_markdown_alternates_impl(
        client,
        alternate_links,
        content_structure,
        html_headings,
        html_snapshot=html_snapshot,
        html_text=html_text,
        max_urls=max_urls,
        timeout=timeout,
        config=config,
        validate_url=validate_public_url,
        fetch_text=_get_text,
    )


async def check_markdown_delivery(
    client: httpx.AsyncClient,
    final_url: str,
    raw_html: str,
    *,
    response_headers: httpx.Headers | Mapping[str, str] | None = None,
    html_response_headers: httpx.Headers | Mapping[str, str] | None = None,
    content_structure: ContentStructureReport | None = None,
    html_headings: Sequence[tuple[int, str]] | None = None,
    html_snapshot: DOMSnapshot | None = None,
    config: Settings | None = None,
) -> MarkdownDeliveryReport:
    probe = await _probe_markdown_delivery_impl(
        client,
        final_url,
        raw_html,
        response_headers=response_headers,
        html_response_headers=html_response_headers,
        content_structure=content_structure,
        html_headings=html_headings,
        html_snapshot=html_snapshot,
        config=config,
        validate_url=validate_public_url,
        fetch_text=_get_text,
    )
    return probe.report


_DEFAULT_CHECK_MARKDOWN_DELIVERY = check_markdown_delivery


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
    sample_candidates_out: list[str] | None = None,
) -> DiscoveryReport:
    return await _check_discovery_impl(
        client,
        root,
        final_url,
        raw_html,
        declared_sitemaps,
        response_headers=response_headers,
        depth=depth,
        deadline=deadline,
        config=config,
        validate_url=validate_public_url,
        sample_candidates_out=sample_candidates_out,
    )


_AUTH_SCHEME_TOKEN_RE = re.compile(r"^[A-Za-z0-9!#$%&'*+.^_`|~-]+$")
_PAYMENT_HEADER_NAMES = frozenset(
    {
        "payment-required",
        "payment-response",
        "x-payment",
        "x-payment-required",
        "x-payment-response",
        "x-402-payment-required",
        "x-paywall",
        "x-crawl-price",
        "x-toll-price",
        "l402",
    }
)
_PAYMENT_HEADER_PREFIXES = ("payment-", "x-payment-", "x-402-")


def _parse_www_authenticate_schemes(headers: httpx.Headers | Mapping[str, str] | None) -> list[str]:
    if not headers:
        return []
    raw_values: list[str] = []
    if hasattr(headers, "get_list"):
        raw_values.extend(headers.get_list("www-authenticate"))  # type: ignore[attr-defined]
    else:
        for key, value in headers.items():
            if key.lower() == "www-authenticate" and isinstance(value, str):
                raw_values.append(value)

    schemes: list[str] = []
    seen_lower: set[str] = set()
    for raw in raw_values:
        segments: list[str] = []
        buf: list[str] = []
        in_quotes = False
        escape = False
        for ch in raw:
            if escape:
                buf.append(ch)
                escape = False
            elif ch == "\\" and in_quotes:
                buf.append(ch)
                escape = True
            elif ch == '"':
                in_quotes = not in_quotes
                buf.append(ch)
            elif ch == "," and not in_quotes:
                segments.append("".join(buf).strip())
                buf = []
            else:
                buf.append(ch)
        if buf:
            segments.append("".join(buf).strip())

        for segment in segments:
            if not segment:
                continue
            first_token = segment.split(None, 1)[0]
            if "=" in first_token:
                continue
            if _AUTH_SCHEME_TOKEN_RE.match(first_token):
                lower = first_token.lower()
                if lower not in seen_lower:
                    seen_lower.add(lower)
                    schemes.append(first_token)
    return schemes


def _extract_payment_headers(headers: httpx.Headers | Mapping[str, str] | None) -> dict[str, str]:
    if not headers:
        return {}
    payment_headers: dict[str, str] = {}
    items = headers.multi_items() if hasattr(headers, "multi_items") else headers.items()  # type: ignore[attr-defined]
    for key, value in items:
        if not isinstance(value, str):
            continue
        cleaned_val = value.strip()
        if not cleaned_val:
            continue
        key_lower = key.lower()
        if key_lower in _PAYMENT_HEADER_NAMES or key_lower.startswith(_PAYMENT_HEADER_PREFIXES):
            if key_lower in payment_headers:
                payment_headers[key_lower] = f"{payment_headers[key_lower]}, {cleaned_val}"
            else:
                payment_headers[key_lower] = cleaned_val
    return payment_headers


def _merge_waf_barriers(existing: list[WafBarrier], incoming: Iterable[WafBarrier]) -> None:
    for barrier in incoming:
        if barrier not in existing:
            existing.append(barrier)


def _response_body_bytes(response: object, fallback_text: str = "") -> int:
    content = getattr(response, "content", None)
    if isinstance(content, (bytes, bytearray)):
        return len(content)
    return len(fallback_text.encode("utf-8", errors="replace"))


async def _fetch_with_redirect_control(
    client: httpx.AsyncClient,
    url: str,
    *,
    max_redirects: int | None = None,
    headers: Mapping[str, str] | None = None,
) -> tuple[httpx.Response, str, list[httpx.Response], CrawlAccessReport]:
    """Walk redirects hop-by-hop with SSRF validation, loop detection, and WAF inspection."""
    hop_limit = max_redirects if max_redirects is not None else min(MAX_REDIRECT_HOPS, settings.max_redirect_hops)
    current_url = url
    visited_urls: set[str] = {current_url}
    redirect_hops: list[RedirectHop] = []
    hop_responses: list[httpx.Response] = []
    waf_barriers: list[WafBarrier] = []
    redirect_loop = False
    max_hops_exceeded = False
    access_error: str | None = None

    while True:
        try:
            if headers:
                try:
                    response, raw_html, _, _ = await _get_text(client, current_url, headers=headers)
                except TypeError:
                    response, raw_html, _, _ = await _get_text(client, current_url)
            else:
                response, raw_html, _, _ = await _get_text(client, current_url)
        except httpx.HTTPStatusError as exc:
            response = exc.response
            hop_url = str(response.url) if getattr(response, "request", None) is not None else current_url
            location = response.headers.get("location")

            if response.status_code in REDIRECT_STATUS_CODES and location:
                _merge_waf_barriers(waf_barriers, detect_waf_barriers(response))
                next_url = urljoin(hop_url, location.strip())
                redirect_hops.append(
                    RedirectHop(
                        url=hop_url,
                        status_code=int(response.status_code),
                        location=location,
                        x_robots_tag=_extract_x_robots_headers(response.headers),
                    )
                )
                hop_responses.append(response)

                if next_url in visited_urls:
                    redirect_loop = True
                    access_error = f"Redirect loop detected: {next_url}"
                    raw_html, _, _ = _decode_response_text(response)
                    final_url = hop_url
                    break

                if len(redirect_hops) >= hop_limit:
                    max_hops_exceeded = True
                    access_error = f"Exceeded maximum redirect hops ({hop_limit})"
                    raw_html, _, _ = _decode_response_text(response)
                    final_url = hop_url
                    break

                await validate_public_url(next_url)
                visited_urls.add(next_url)
                current_url = next_url
                continue

            raw_html, _, _ = _decode_response_text(response)
            detected = detect_waf_barriers(response, raw_html)
            _merge_waf_barriers(waf_barriers, detected)
            if response.status_code >= 400 and not waf_barriers and response.status_code not in ACCESS_BLOCK_STATUS_CODES:
                raise
            final_url = hop_url
            break

        hop_url = str(response.url) if getattr(response, "url", None) is not None else current_url
        detected = detect_waf_barriers(response, raw_html)
        _merge_waf_barriers(waf_barriers, detected)
        final_url = hop_url
        break

    final_status_code = int(getattr(response, "status_code", 200))
    resp_headers = getattr(response, "headers", None)
    media_type = _normalize_media_type(_get_header(resp_headers, "content-type"))
    is_html = _is_html_response(media_type, raw_html)
    waf_detected = bool(waf_barriers)
    access_gate_type: Literal["auth_required", "payment_required"] | None = None
    if final_status_code == 401:
        access_gate_type = "auth_required"
    elif final_status_code == 402:
        access_gate_type = "payment_required"
    access_gate_detected = access_gate_type is not None
    www_authenticate_schemes = _parse_www_authenticate_schemes(resp_headers)
    payment_headers = _extract_payment_headers(resp_headers)
    retry_after_raw, retry_after_seconds, rate_limit_headers, rate_limit = extract_backoff_headers(
        resp_headers,
        status_code=final_status_code,
    )
    crawl_access = CrawlAccessReport(
        initial_url=url,
        final_url=final_url,
        final_status_code=final_status_code,
        content_type=media_type,
        is_html=is_html,
        redirect_count=len(redirect_hops),
        redirect_hops=redirect_hops,
        redirect_loop=redirect_loop,
        max_hops_exceeded=max_hops_exceeded,
        waf_detected=waf_detected,
        waf_barriers=waf_barriers,
        access_gate_detected=access_gate_detected,
        access_gate_type=access_gate_type,
        www_authenticate_schemes=www_authenticate_schemes,
        payment_headers=payment_headers,
        retry_after_raw=retry_after_raw,
        retry_after_seconds=retry_after_seconds,
        rate_limit_headers=rate_limit_headers,
        rate_limit=rate_limit,
        passed=(
            not redirect_loop
            and not max_hops_exceeded
            and not waf_detected
            and not access_gate_detected
            and final_status_code not in ACCESS_BLOCK_STATUS_CODES
        ),
        error=access_error,
    )
    crawl_access = crawl_access.model_copy(
        update={"findings": build_crawl_access_findings(crawl_access)}
    )
    return response, raw_html, hop_responses, crawl_access


def _crawler_probe_user_agent(agent: str) -> str:
    return CRAWLER_PROBE_USER_AGENTS.get(agent, agent)


async def _probe_crawler_agent(
    client: httpx.AsyncClient,
    url: str,
    agent: str,
    *,
    baseline_status_code: int,
    baseline_final_url: str,
    baseline_body_bytes: int,
    max_redirects: int,
    timeout_seconds: float,
    min_body_size_ratio: float,
) -> CrawlerProbeResult:
    category = AI_AGENT_CATEGORIES.get(agent, _AI_AGENT_CATEGORY_BY_LOWER.get(agent.lower(), "search"))
    user_agent = _crawler_probe_user_agent(agent)

    if timeout_seconds <= 0:
        return CrawlerProbeResult(
            agent=agent,
            category=category,
            user_agent=user_agent,
            parity_passed=False,
            accessible=False,
            timed_out=True,
            error="Crawler probe skipped because audit timeout budget was exhausted",
        )

    async def _execute_probe() -> tuple[httpx.Response, str, list[httpx.Response], CrawlAccessReport]:
        await validate_public_url(url)
        return await _fetch_with_redirect_control(
            client,
            url,
            max_redirects=max_redirects,
            headers={"User-Agent": user_agent},
        )

    try:
        response, probe_html, _, probe_access = await asyncio.wait_for(_execute_probe(), timeout=timeout_seconds)
    except (asyncio.TimeoutError, httpx.TimeoutException):
        return CrawlerProbeResult(
            agent=agent,
            category=category,
            user_agent=user_agent,
            parity_passed=False,
            accessible=False,
            timed_out=True,
            error=f"Crawler probe timed out after {timeout_seconds:.1f}s",
        )
    except ValueError as exc:
        return CrawlerProbeResult(
            agent=agent,
            category=category,
            user_agent=user_agent,
            parity_passed=False,
            accessible=False,
            error=str(exc),
        )
    except httpx.HTTPStatusError as exc:
        err_response = exc.response
        err_status = int(err_response.status_code)
        err_url = str(err_response.url) if getattr(err_response, "request", None) is not None else url
        err_body_bytes = _response_body_bytes(err_response)
        ratio = round(err_body_bytes / baseline_body_bytes, 3) if baseline_body_bytes > 0 else None
        return CrawlerProbeResult(
            agent=agent,
            category=category,
            user_agent=user_agent,
            status_code=err_status,
            final_url=err_url,
            body_bytes=err_body_bytes,
            body_size_ratio=ratio,
            status_parity=err_status == baseline_status_code,
            url_parity=err_url == baseline_final_url,
            body_size_parity=(ratio >= min_body_size_ratio) if ratio is not None else None,
            parity_passed=False,
            accessible=False,
            error=f"HTTP {err_status}",
        )
    except httpx.HTTPError as exc:
        return CrawlerProbeResult(
            agent=agent,
            category=category,
            user_agent=user_agent,
            parity_passed=False,
            accessible=False,
            error=str(exc) or "Crawler probe request failed",
        )

    probe_body_bytes = _response_body_bytes(response, probe_html)
    body_size_ratio = round(probe_body_bytes / baseline_body_bytes, 3) if baseline_body_bytes > 0 else None
    status_parity = probe_access.final_status_code == baseline_status_code
    url_parity = probe_access.final_url == baseline_final_url
    if baseline_body_bytes > 0:
        body_size_parity: bool | None = body_size_ratio is not None and body_size_ratio >= min_body_size_ratio
    else:
        body_size_parity = True

    accessible = (
        probe_access.passed
        and not probe_access.waf_detected
        and 200 <= probe_access.final_status_code < 400
    )
    parity_passed = (
        accessible
        and status_parity
        and url_parity
        and (body_size_parity is not False)
        and probe_access.error is None
    )

    return CrawlerProbeResult(
        agent=agent,
        category=category,
        user_agent=user_agent,
        status_code=probe_access.final_status_code,
        final_url=probe_access.final_url,
        redirect_count=probe_access.redirect_count,
        redirect_loop=probe_access.redirect_loop,
        max_hops_exceeded=probe_access.max_hops_exceeded,
        waf_detected=probe_access.waf_detected,
        waf_barriers=probe_access.waf_barriers,
        body_bytes=probe_body_bytes,
        body_size_ratio=body_size_ratio,
        status_parity=status_parity,
        url_parity=url_parity,
        body_size_parity=body_size_parity,
        parity_passed=parity_passed,
        accessible=accessible,
        timed_out=False,
        error=probe_access.error,
    )


async def _run_crawler_probes(
    client: httpx.AsyncClient,
    url: str,
    baseline_crawl_access: CrawlAccessReport,
    baseline_body_bytes: int,
    *,
    config: Settings | None = None,
    deadline: float | None = None,
) -> tuple[list[CrawlerProbeResult], bool]:
    """Run bounded concurrent per-crawler probes and evaluate parity against baseline fetch."""
    cfg = config if config is not None else settings
    agents = list(dict.fromkeys(agent.strip() for agent in cfg.crawler_probe_agents if agent and agent.strip()))
    if not agents:
        return [], True

    semaphore = asyncio.Semaphore(max(1, cfg.crawler_probe_concurrency))

    async def _bounded_probe(agent: str) -> CrawlerProbeResult:
        async with semaphore:
            per_probe_timeout = cfg.crawler_probe_timeout_seconds
            if deadline is not None:
                remaining = deadline - time.monotonic()
                per_probe_timeout = min(per_probe_timeout, max(0.0, remaining))
            return await _probe_crawler_agent(
                client,
                url,
                agent,
                baseline_status_code=baseline_crawl_access.final_status_code,
                baseline_final_url=baseline_crawl_access.final_url,
                baseline_body_bytes=baseline_body_bytes,
                max_redirects=cfg.crawler_probe_max_redirect_hops,
                timeout_seconds=per_probe_timeout,
                min_body_size_ratio=cfg.crawler_probe_min_body_size_ratio,
            )

    probes = list(await asyncio.gather(*(_bounded_probe(agent) for agent in agents)))
    probe_parity_passed = all(probe.parity_passed for probe in probes)
    return probes, probe_parity_passed


def _extract_llms_sample_candidates(llms_report: LLMsReport) -> list[str]:
    candidates: list[str] = []
    for file_report in llms_report.files:
        if not file_report.found:
            continue
        for link_check in file_report.link_checks:
            if link_check.valid_syntax and link_check.url:
                candidates.append(link_check.url)
    return candidates


async def run_audit(
    url: str,
    *,
    include_deep_verification: bool = False,
    depth: Literal["standard", "deep"] = "standard",
    llms_link_check_mode: LLMsLinkCheckMode = "sampled",
    sample_pages: bool = False,
    max_sample_pages: int | None = None,
) -> AuditResponse:
    audit_start = time.monotonic()
    probe_deadline = audit_start + settings.request_timeout_seconds
    deep_deadline = audit_start + settings.deep_audit_budget_seconds if depth == "deep" else None
    sitemap_sample_candidates: list[str] = []
    await validate_public_url(url)
    timeout = httpx.Timeout(settings.request_timeout_seconds)
    async with httpx.AsyncClient(
        timeout=timeout,
        follow_redirects=False,
        headers={"User-Agent": settings.user_agent},
    ) as client:
        raw_response, raw_html, response_history, crawl_access = await _fetch_with_redirect_control(
            client,
            url,
        )
        baseline_body_bytes = _response_body_bytes(raw_response, raw_html)
        waf_barriers = list(crawl_access.waf_barriers)
        final_url = crawl_access.final_url
        root = _site_root(final_url)
        media_type = crawl_access.content_type
        is_html = crawl_access.is_html
        html_for_parsing = raw_html if is_html else ""

        async def _run_llms_audit(robots_text: str | None) -> LLMsReport:
            if check_llms_file is _DEFAULT_CHECK_LLMS_FILE:
                return await audit_llms(
                    client,
                    final_url,
                    link_check_mode=llms_link_check_mode,
                    response_headers=raw_response.headers,
                    html=html_for_parsing,
                    robots_text=robots_text,
                    validate_url=validate_public_url,
                    fetch_text=_get_text,
                )
            fallback_files = list(
                await asyncio.gather(
                    *(check_llms_file(client, urljoin(root, name)) for name in ("llms.txt", "llms-full.txt"))
                )
            )
            fallback_passed = _evaluate_llms_report_passed(fallback_files)
            return LLMsReport(
                passed=fallback_passed,
                files=fallback_files,
                findings=build_llms_findings(fallback_files, None, fallback_passed),
            )

        async def _robots_discovery_and_llms() -> tuple[RobotsReport, DiscoveryReport, str | None, LLMsReport]:
            robots_kwargs: dict[str, object] = {}
            if response_history:
                robots_kwargs["response_history"] = response_history
            if waf_barriers:
                robots_kwargs["waf_barriers"] = waf_barriers
            if check_robots is _DEFAULT_CHECK_ROBOTS:
                robots_report, robots_text = await _check_robots_with_text(
                    client,
                    final_url,
                    raw_response.headers,
                    html_for_parsing,
                    **robots_kwargs,
                )
            else:
                robots_report = await check_robots(
                    client,
                    final_url,
                    raw_response.headers,
                    html_for_parsing,
                    **robots_kwargs,
                )
                robots_text = None
            async def _run_discovery() -> DiscoveryReport:
                if sample_pages:
                    try:
                        return await check_discovery(
                            client,
                            root,
                            final_url,
                            html_for_parsing,
                            robots_report.sitemaps,
                            response_headers=raw_response.headers,
                            depth=depth,
                            deadline=deep_deadline,
                            sample_candidates_out=sitemap_sample_candidates,
                        )
                    except TypeError:
                        pass
                return await check_discovery(
                    client,
                    root,
                    final_url,
                    html_for_parsing,
                    robots_report.sitemaps,
                    response_headers=raw_response.headers,
                    depth=depth,
                    deadline=deep_deadline,
                )

            discovery_report, llms_report = await asyncio.gather(
                _run_discovery(),
                _run_llms_audit(robots_text),
            )
            return robots_report, discovery_report, robots_text, llms_report

        if not is_html:
            media_label = media_type or "unknown"
            is_direct_markdown = media_type in MARKDOWN_MEDIA_TYPES
            if is_direct_markdown:
                markdown_delivery, content_structure = build_direct_markdown_reports(
                    raw_html,
                    final_url=final_url,
                    status_code=crawl_access.final_status_code,
                    content_type=media_type,
                    byte_length=baseline_body_bytes,
                    truncated=baseline_body_bytes > settings.max_response_bytes,
                    response_headers=raw_response.headers,
                )
            else:
                non_html_structure_msg = (
                    f"Target URL returned non-HTML Content-Type '{media_label}'; "
                    "HTML content structure analysis was skipped."
                )
                content_structure = ContentStructureReport(
                    landmarks={tag: 0 for tag in LANDMARK_TAGS},
                    has_primary_landmark=False,
                    heading_counts={tag: 0 for tag in HEADING_TAGS},
                    h1_count=0,
                    skipped_heading_levels=[],
                    heading_hierarchy_valid=False,
                    list_count=0,
                    data_table_count=0,
                    faq_count=0,
                    total_word_count=0,
                    main_content_word_count=0,
                    content_density=0.0,
                    passed=False,
                    issues=[non_html_structure_msg],
                    chunkability_score=0,
                    score_breakdown={},
                    findings=[
                        ContentStructureFinding(
                            code="non_html_content_type",
                            severity="warning",
                            message=non_html_structure_msg,
                        )
                    ],
                )
                non_html_md_msg = (
                    f"Target URL returned non-HTML Content-Type '{media_label}'; "
                    "Markdown parity checks were skipped."
                )
                markdown_delivery = MarkdownDeliveryReport(
                    probed_url=final_url,
                    status_code=crawl_access.final_status_code,
                    content_type=media_type,
                    serves_markdown=False,
                    passed=False,
                    issues=[non_html_md_msg],
                    findings=[
                        ValidationFinding(
                            code="non_html_content_type",
                            severity="info",
                            message=non_html_md_msg,
                            target=final_url,
                        )
                    ],
                )
            javascript = JavaScriptReport(
                raw_word_count=content_structure.total_word_count if is_direct_markdown else 0,
                rendered_word_count=None,
                raw_to_rendered_ratio=None,
                js_reliant=None,
                rendering_available=False,
                error=(
                    f"Target URL returned non-HTML Content-Type '{media_label}'; "
                    "browser rendering and JavaScript checks were skipped."
                ),
            )
            non_html_schema_msg = (
                f"Target URL returned non-HTML Content-Type '{media_label}'; "
                "schema extraction was skipped."
            )
            schema_report = SchemaReport(
                script_count=0,
                types=[],
                key_entities={entity: False for entity in KEY_ENTITIES},
                invalid_script_count=0,
                passed=False,
                issues=[non_html_schema_msg],
                findings=[
                    ValidationFinding(
                        code="non_html_content_type",
                        severity="info",
                        message=non_html_schema_msg,
                        target=final_url,
                    )
                ],
            )
            non_html_provenance_msg = (
                f"Target URL returned non-HTML Content-Type '{media_label}'; "
                "HTML provenance extraction was skipped."
            )
            non_html_rsl_links = extract_rsl_links("", raw_response.headers, base_url=final_url)
            provenance_report = ProvenanceReport(
                passed=False,
                rsl_license_urls=[link_url for link_url, _ in non_html_rsl_links],
                issues=[non_html_provenance_msg],
                findings=[
                    ValidationFinding(
                        code="non_html_content_type",
                        severity="info",
                        message=non_html_provenance_msg,
                        target=final_url,
                    )
                ],
            )

            robots_discovery_llms_task = _robots_discovery_and_llms()
            tdmrep_task = fetch_tdmrep_file(client, root, final_url)
            ai_txt_task = fetch_ai_txt_file(client, root, final_url)
            rsl_well_known_task = fetch_rsl_well_known(client, root, final_url)
            agent_discovery_task = check_agent_discovery(
                client,
                root,
                final_url,
                response_headers=raw_response.headers,
                depth=depth,
                probe_deadline=probe_deadline,
                deep_deadline=deep_deadline,
                validate_url=validate_public_url,
            )
            crawler_probes_task = _run_crawler_probes(
                client,
                url,
                crawl_access,
                baseline_body_bytes,
                deadline=probe_deadline,
            )
            conditional_probe_task = probe_conditional_revalidation(
                client,
                final_url,
                initial_status_code=crawl_access.final_status_code,
                response_headers=raw_response.headers,
                validate_url=validate_public_url,
                deadline=probe_deadline,
            )
            (
                (robots, discovery, robots_text, llms_report),
                tdmrep_file,
                ai_txt_file,
                rsl_well_known,
                agent_discovery,
                (crawler_probes, probe_parity_passed),
                conditional_probe,
            ) = await asyncio.gather(
                robots_discovery_llms_task,
                tdmrep_task,
                ai_txt_task,
                rsl_well_known_task,
                agent_discovery_task,
                crawler_probes_task,
                conditional_probe_task,
            )

            crawl_access = crawl_access.model_copy(
                update={
                    "crawler_probes": crawler_probes,
                    "probe_parity_passed": probe_parity_passed,
                    "passed": crawl_access.passed and probe_parity_passed,
                }
            )
            crawl_access = crawl_access.model_copy(
                update={"findings": build_crawl_access_findings(crawl_access)}
            )
            if check_robots is _DEFAULT_CHECK_ROBOTS and crawler_probes:
                robots = _apply_crawler_probes_to_robots(robots, crawler_probes)

            rsl_documents = await fetch_discovered_rsl_policies(
                client,
                root=root,
                final_url=final_url,
                robots_text=robots_text,
                robots_report=robots,
                page_rsl_links=non_html_rsl_links,
                well_known_rsl=rsl_well_known,
            )
            ai_policy = build_ai_policy_report(
                final_url=final_url,
                response_headers=raw_response.headers,
                html="",
                robots_text=robots_text,
                robots_report=robots,
                tdmrep_file=tdmrep_file,
                ai_txt_file=ai_txt_file,
                rsl_documents=rsl_documents,
            )

            if include_deep_verification:
                remaining_budget = max(0.1, settings.request_timeout_seconds - (time.monotonic() - audit_start))
                declared_policy_urls: list[str] = []
                if ai_policy.tdm_policy_url:
                    declared_policy_urls.append(ai_policy.tdm_policy_url)
                for sig in ai_policy.tdm_signals:
                    if sig.policy_url and sig.policy_url not in declared_policy_urls:
                        declared_policy_urls.append(sig.policy_url)
                policy_verifications = await verify_tdm_policy_urls(
                    client,
                    declared_policy_urls,
                    timeout=remaining_budget,
                )
                ai_policy_issues = list(ai_policy.issues)
                ai_policy_findings = list(ai_policy.findings)
                for pv in policy_verifications:
                    if not pv.passed:
                        detail = pv.error or "; ".join(pv.issues) or "verification failed"
                        msg = f"TDM-Policy URL '{pv.url}' failed verification: {detail}"
                        ai_policy_issues.append(msg)
                        ai_policy_findings.append(
                            ValidationFinding(
                                code="ai_policy_tdm_policy_verification_failed",
                                severity="error",
                                message=msg,
                                target=pv.url,
                            )
                        )
                ai_policy = ai_policy.model_copy(
                    update={
                        "policy_verifications": policy_verifications,
                        "deep_verification_performed": True,
                        "issues": ai_policy_issues,
                        "findings": ai_policy_findings,
                        "passed": ai_policy.passed and all(pv.passed for pv in policy_verifications),
                    }
                )

            site_sample: SiteSampleSummary | None = None
            if sample_pages:
                site_sample = await run_site_sample(
                    client,
                    primary_urls=[final_url, url],
                    sitemap_urls=sitemap_sample_candidates,
                    llms_urls=_extract_llms_sample_candidates(llms_report),
                    robots_text=robots_text,
                    max_pages=max_sample_pages,
                    rendering_available=False,
                    config=settings,
                    validate_url=validate_public_url,
                    parse_directives_fn=_parse_page_directives,
                    has_blocking_directive_fn=_has_blocking_directive,
                    check_javascript_fn=check_javascript,
                )

            http_freshness = build_http_freshness_report(
                status_code=crawl_access.final_status_code,
                response_headers=raw_response.headers,
                conditional_probe=conditional_probe,
                structured_modified_date=provenance_report.modified_date,
                sitemap_lastmod=discovery.target_lastmod,
                drift_threshold_hours=settings.freshness_drift_threshold_hours,
            )

            summary = build_audit_summary(
                robots=robots,
                crawl_access=crawl_access,
                llms=llms_report,
                javascript=javascript,
                schema_org=schema_report,
                content_structure=content_structure,
                provenance=provenance_report,
                discovery=discovery,
                ai_policy=ai_policy,
                markdown_delivery=markdown_delivery,
                agent_discovery=agent_discovery,
                http_freshness=http_freshness,
                site_sample=site_sample,
            )

            return AuditResponse(
                requested_url=url,
                final_url=final_url,
                robots=robots,
                crawl_access=crawl_access,
                llms=llms_report,
                javascript=javascript,
                schema=schema_report,
                content_structure=content_structure,
                provenance=provenance_report,
                discovery=discovery,
                ai_policy=ai_policy,
                markdown_delivery=markdown_delivery,
                agent_discovery=agent_discovery,
                http_freshness=http_freshness,
                site_sample=site_sample,
                summary=summary,
            )

        async def _javascript_with_snapshot() -> tuple[JavaScriptReport, str | None, DOMSnapshot | None]:
            if check_javascript is _DEFAULT_CHECK_JAVASCRIPT:
                return await _check_javascript_with_snapshot(
                    final_url,
                    raw_html,
                    raw_snapshot=raw_snapshot,
                )
            js_report, js_rendered_html = await check_javascript(
                final_url,
                raw_html,
                raw_snapshot=raw_snapshot,
            )
            return js_report, js_rendered_html, None

        raw_snapshot = build_dom_snapshot(raw_html)
        content_structure = analyze_content_structure(
            raw_snapshot,
            is_gated=crawl_access.access_gate_detected,
            page_url=final_url,
        )
        robots_discovery_llms_task = _robots_discovery_and_llms()
        javascript_task = _javascript_with_snapshot()
        tdmrep_task = fetch_tdmrep_file(client, root, final_url)
        ai_txt_task = fetch_ai_txt_file(client, root, final_url)
        rsl_well_known_task = fetch_rsl_well_known(client, root, final_url)
        agent_discovery_task = check_agent_discovery(
            client,
            root,
            final_url,
            response_headers=raw_response.headers,
            html=raw_html,
            depth=depth,
            probe_deadline=probe_deadline,
            deep_deadline=deep_deadline,
            validate_url=validate_public_url,
        )
        async def _markdown_with_probe() -> tuple[MarkdownDeliveryReport, NegotiatedMarkdownProbe | None]:
            if check_markdown_delivery is _DEFAULT_CHECK_MARKDOWN_DELIVERY:
                probe = await _probe_markdown_delivery_impl(
                    client,
                    final_url,
                    raw_html,
                    html_response_headers=raw_response.headers,
                    content_structure=content_structure,
                    html_headings=raw_snapshot.primary_headings,
                    html_snapshot=raw_snapshot,
                    validate_url=validate_public_url,
                    fetch_text=_get_text,
                )
                return probe.report, probe
            report = await check_markdown_delivery(
                client,
                final_url,
                raw_html,
                html_response_headers=raw_response.headers,
                content_structure=content_structure,
                html_headings=raw_snapshot.primary_headings,
            )
            return report, None

        markdown_task = _markdown_with_probe()
        crawler_probes_task = _run_crawler_probes(
            client,
            url,
            crawl_access,
            baseline_body_bytes,
            deadline=probe_deadline,
        )
        conditional_probe_task = probe_conditional_revalidation(
            client,
            final_url,
            initial_status_code=crawl_access.final_status_code,
            response_headers=raw_response.headers,
            validate_url=validate_public_url,
            deadline=probe_deadline,
        )
        (
            (robots, discovery, robots_text, llms_report),
            (javascript, rendered_html, rendered_snapshot),
            tdmrep_file,
            ai_txt_file,
            rsl_well_known,
            agent_discovery,
            (markdown_delivery, markdown_probe),
            (crawler_probes, probe_parity_passed),
            conditional_probe,
        ) = await asyncio.gather(
            robots_discovery_llms_task,
            javascript_task,
            tdmrep_task,
            ai_txt_task,
            rsl_well_known_task,
            agent_discovery_task,
            markdown_task,
            crawler_probes_task,
            conditional_probe_task,
        )

        crawl_access = crawl_access.model_copy(
            update={
                "crawler_probes": crawler_probes,
                "probe_parity_passed": probe_parity_passed,
                "passed": crawl_access.passed and probe_parity_passed,
            }
        )
        crawl_access = crawl_access.model_copy(
            update={"findings": build_crawl_access_findings(crawl_access)}
        )
        if check_robots is _DEFAULT_CHECK_ROBOTS and crawler_probes:
            robots = _apply_crawler_probes_to_robots(robots, crawler_probes)

        page_rsl_links = extract_rsl_links(raw_html, raw_response.headers, base_url=final_url)
        rsl_documents = await fetch_discovered_rsl_policies(
            client,
            root=root,
            final_url=final_url,
            robots_text=robots_text,
            robots_report=robots,
            page_rsl_links=page_rsl_links,
            well_known_rsl=rsl_well_known,
        )
        ai_policy = build_ai_policy_report(
            final_url=final_url,
            response_headers=raw_response.headers,
            html=raw_html,
            robots_text=robots_text,
            robots_report=robots,
            tdmrep_file=tdmrep_file,
            ai_txt_file=ai_txt_file,
            rsl_documents=rsl_documents,
        )

        schema_report, provenance_report, author_profile_urls = _analyze_page_metadata_with_profiles(
            raw_html,
            base_url=final_url,
            headers=raw_response.headers,
            rendered_html=rendered_html,
        )

        effective_is_gated = crawl_access.access_gate_detected or schema_report.paywall_declared
        content_structure_updated = False
        if schema_report.paywall_declared and not crawl_access.access_gate_detected:
            content_structure = analyze_content_structure(
                raw_snapshot,
                is_gated=True,
                page_url=final_url,
            )
            content_structure_updated = True

        hydration_fields, static_hydration_findings = _build_static_hydration_diagnostics(
            raw_snapshot,
            config=settings,
            include_findings=not javascript.rendering_available,
        )
        if not javascript.hydration_detected and not javascript.empty_spa_shell_detected:
            update_payload: dict[str, object] = dict(hydration_fields)
            if not javascript.rendering_available and not javascript.findings and static_hydration_findings:
                update_payload["findings"] = static_hydration_findings
            javascript = javascript.model_copy(update=update_payload)

        if javascript.rendering_available and rendered_html is not None:
            if rendered_snapshot is None:
                rendered_snapshot = build_dom_snapshot(rendered_html)
            raw_meta_directives = (
                [d for d in robots.page_directives if d.source == "meta"]
                if check_robots is _DEFAULT_CHECK_ROBOTS
                else None
            )
            raw_tdm_meta = (
                next((sig for sig in robots.tdm_signals if sig.source == "html_meta"), None)
                if check_robots is _DEFAULT_CHECK_ROBOTS
                else None
            )
            parity = analyze_render_parity(
                raw_html,
                rendered_html,
                base_url=final_url,
                raw_snapshot=raw_snapshot,
                rendered_snapshot=rendered_snapshot,
                raw_content_structure=content_structure,
                raw_schema=schema_report,
                raw_provenance=provenance_report,
                raw_meta_directives=raw_meta_directives,
                raw_tdm_meta=raw_tdm_meta,
                has_raw_tdm_meta=check_robots is _DEFAULT_CHECK_ROBOTS,
                config=settings,
            )
            parity_passed = parity.parity_passed and (javascript.primary_heading_parity is not False)
            javascript = javascript.model_copy(
                update={
                    "parity_passed": parity_passed,
                    "directive_parity": parity.directive_parity,
                    "metadata_parity": parity.metadata_parity,
                    "schema_parity": parity.schema_parity,
                    "structure_parity": parity.structure_parity,
                    "findings": parity.findings,
                    "js_reliant": bool(javascript.js_reliant or not parity_passed),
                }
            )

        (
            parity_snapshot,
            parity_content_structure,
            parity_html,
            used_rendered_baseline,
        ) = select_markdown_parity_baseline(
            raw_snapshot=raw_snapshot,
            raw_content_structure=content_structure,
            raw_html=raw_html,
            javascript=javascript,
            rendered_snapshot=rendered_snapshot,
            rendered_html=rendered_html,
            is_gated=effective_is_gated,
            page_url=final_url,
        )
        if markdown_probe is not None and (used_rendered_baseline or content_structure_updated):
            markdown_delivery = recompute_markdown_delivery_with_baseline(
                markdown_probe,
                content_structure=parity_content_structure,
                html_headings=parity_snapshot.primary_headings,
                html_snapshot=parity_snapshot,
                html_text=parity_html,
            )

        if depth == "deep":
            provenance_report = await verify_provenance_deep(
                client,
                provenance_report,
                final_url,
                author_profile_urls,
                deadline=deep_deadline,
                validate_url=validate_public_url,
            )

        if include_deep_verification:
            remaining_budget = max(0.1, settings.request_timeout_seconds - (time.monotonic() - audit_start))
            declared_policy_urls: list[str] = []
            if ai_policy.tdm_policy_url:
                declared_policy_urls.append(ai_policy.tdm_policy_url)
            for sig in ai_policy.tdm_signals:
                if sig.policy_url and sig.policy_url not in declared_policy_urls:
                    declared_policy_urls.append(sig.policy_url)

            policy_verifications, alternate_verifications = await asyncio.gather(
                verify_tdm_policy_urls(
                    client,
                    declared_policy_urls,
                    timeout=remaining_budget,
                ),
                verify_markdown_alternates(
                    client,
                    markdown_delivery.alternate_links,
                    parity_content_structure,
                    parity_snapshot.primary_headings,
                    html_snapshot=parity_snapshot,
                    html_text=parity_html,
                    timeout=remaining_budget,
                ),
            )

            ai_policy_issues = list(ai_policy.issues)
            ai_policy_findings = list(ai_policy.findings)
            for pv in policy_verifications:
                if not pv.passed:
                    detail = pv.error or "; ".join(pv.issues) or "verification failed"
                    msg = f"TDM-Policy URL '{pv.url}' failed verification: {detail}"
                    ai_policy_issues.append(msg)
                    ai_policy_findings.append(
                        ValidationFinding(
                            code="ai_policy_tdm_policy_verification_failed",
                            severity="error",
                            message=msg,
                            target=pv.url,
                        )
                    )
            ai_policy = ai_policy.model_copy(
                update={
                    "policy_verifications": policy_verifications,
                    "deep_verification_performed": True,
                    "issues": ai_policy_issues,
                    "findings": ai_policy_findings,
                    "passed": ai_policy.passed and all(pv.passed for pv in policy_verifications),
                }
            )

            md_issues = list(markdown_delivery.issues)
            md_findings = list(markdown_delivery.findings)
            for av in alternate_verifications:
                if not av.passed:
                    detail = av.error or "; ".join(av.issues) or "verification failed"
                    msg = f"Markdown alternate '{av.url}' failed verification: {detail}"
                    md_issues.append(msg)
                    md_findings.append(
                        ValidationFinding(
                            code="markdown_alternate_verification_failed",
                            severity="warning",
                            message=msg,
                            target=av.url,
                        )
                    )
            md_parity = markdown_delivery.parity
            if md_parity is None:
                for av in alternate_verifications:
                    if av.passed and av.parity is not None:
                        md_parity = av.parity
                        break
            if md_parity is None:
                for av in alternate_verifications:
                    if av.parity is not None:
                        md_parity = av.parity
                        break
            negotiated_passed = markdown_delivery.negotiated_passed
            alternate_passed = any(av.passed for av in alternate_verifications)
            delivery_mode = _compute_delivery_mode(negotiated_passed, alternate_passed)
            markdown_delivery = markdown_delivery.model_copy(
                update={
                    "parity": md_parity,
                    "alternate_verifications": alternate_verifications,
                    "deep_verification_performed": True,
                    "delivery_mode": delivery_mode,
                    "negotiated_passed": negotiated_passed,
                    "alternate_passed": alternate_passed,
                    "passed": negotiated_passed or alternate_passed,
                    "issues": md_issues,
                    "findings": md_findings,
                }
            )

        site_sample: SiteSampleSummary | None = None
        if sample_pages:
            site_sample = await run_site_sample(
                client,
                primary_urls=[final_url, url],
                sitemap_urls=sitemap_sample_candidates,
                llms_urls=_extract_llms_sample_candidates(llms_report),
                robots_text=robots_text,
                max_pages=max_sample_pages,
                rendering_available=bool(javascript.rendering_available),
                config=settings,
                validate_url=validate_public_url,
                parse_directives_fn=_parse_page_directives,
                has_blocking_directive_fn=_has_blocking_directive,
                check_javascript_fn=check_javascript,
            )

        http_freshness = build_http_freshness_report(
            status_code=crawl_access.final_status_code,
            response_headers=raw_response.headers,
            conditional_probe=conditional_probe,
            structured_modified_date=provenance_report.modified_date,
            sitemap_lastmod=discovery.target_lastmod,
            drift_threshold_hours=settings.freshness_drift_threshold_hours,
        )

    summary = build_audit_summary(
        robots=robots,
        crawl_access=crawl_access,
        llms=llms_report,
        javascript=javascript,
        schema_org=schema_report,
        content_structure=content_structure,
        provenance=provenance_report,
        discovery=discovery,
        ai_policy=ai_policy,
        markdown_delivery=markdown_delivery,
        agent_discovery=agent_discovery,
        http_freshness=http_freshness,
        site_sample=site_sample,
    )

    return AuditResponse(
        requested_url=url,
        final_url=final_url,
        robots=robots,
        crawl_access=crawl_access,
        llms=llms_report,
        javascript=javascript,
        schema=schema_report,
        content_structure=content_structure,
        provenance=provenance_report,
        discovery=discovery,
        ai_policy=ai_policy,
        markdown_delivery=markdown_delivery,
        agent_discovery=agent_discovery,
        http_freshness=http_freshness,
        site_sample=site_sample,
        summary=summary,
    )
