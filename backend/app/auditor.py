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
from markdown_it import MarkdownIt
from playwright.async_api import Error as PlaywrightError
from playwright.async_api import TimeoutError as PlaywrightTimeoutError
from playwright.async_api import async_playwright

from .agent_discovery import check_agent_discovery
from .ai_policy import (
    AI_AGENT_CATEGORIES,
    build_ai_policy_report,
    is_blocking_max_snippet,
    is_expired_unavailable_after,
    parse_ai_txt,
    parse_content_signals_from_headers,
    parse_content_signals_from_robots,
    parse_content_usage_from_headers,
    parse_content_usage_from_robots,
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
    RedirectHop,
    RobotsReport,
    SchemaReport,
    TDMPolicyVerification,
    TDMRepFileReport,
    TDMSignal,
    WafBarrier,
)
from .provenance import (
    analyze_provenance,
    extract_provenance,
    verify_provenance_deep,
)
from .render_parity import analyze_render_parity
from .robots_parser import RobotsTxtParser
from .security import validate_public_url
from .token_budget import BPE_ENCODING_NAME, classify_token_budget_tier, count_bpe_tokens
from .waf import ACCESS_BLOCK_STATUS_CODES, detect_waf_barriers

AI_AGENTS = tuple(AI_AGENT_CATEGORIES)
_AI_AGENT_CATEGORY_BY_LOWER = {name.lower(): category for name, category in AI_AGENT_CATEGORIES.items()}
CRAWLER_PROBE_USER_AGENTS: dict[str, str] = {
    "Googlebot": "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
    "OAI-SearchBot": "OAI-SearchBot/1.0; +https://openai.com/searchbot",
    "PerplexityBot": (
        "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; "
        "PerplexityBot/1.0; +https://perplexity.ai/perplexitybot)"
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
ALLOWED_LLMS_MEDIA_TYPES = frozenset(
    {"text/plain", "text/markdown", "text/x-markdown", "application/octet-stream"}
)
MARKDOWN_MEDIA_TYPES = frozenset({"text/markdown", "text/x-markdown"})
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
        _, text, _, _ = await _get_text(client, url, validate_redirects=True)
        cleaned_text = text.lstrip("\ufeff")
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
        crawl_delays = parser.crawl_delays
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
                redirect_count=len(redirect_hops),
                redirect_hops=redirect_hops,
                waf_detected=waf_detected,
                waf_barriers=barriers,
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
        if 400 <= status_code <= 499:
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


def _is_llms_full_url(url: str) -> bool:
    path = urlsplit(url).path.rstrip("/").lower()
    return path.endswith("/llms-full.txt") or path == "llms-full.txt"


@dataclass
class _ParsedLLMsLink:
    url: str
    valid_syntax: bool
    has_description: bool = False
    error: str | None = None


@dataclass
class _LLMsMarkdownAnalysis:
    has_h1: bool = False
    has_blockquote_summary: bool = False
    section_count: int = 0
    link_count: int = 0
    invalid_link_count: int = 0
    described_link_count: int = 0
    body_word_count: int = 0
    body_paragraph_count: int = 0
    valid_links: list[str] = field(default_factory=list)
    parsed_links: list[_ParsedLLMsLink] = field(default_factory=list)


@dataclass
class _LinkProbeResult:
    reachable: bool
    status_code: int | None = None
    error: str | None = None
    ssrf_blocked: bool = False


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


def _analyze_llms_markdown(text: str, base_url: str | None = None) -> _LLMsMarkdownAnalysis:
    parser = MarkdownIt()
    # Allow AST parsing of all link schemes (e.g. javascript:, data:) so our
    # validator explicitly flags unsupported schemes instead of silently dropping them.
    parser.validateLink = lambda _url: True  # type: ignore[method-assign]
    tokens = parser.parse(text)
    analysis = _LLMsMarkdownAnalysis()
    blockquote_depth = 0
    list_item_depth = 0
    in_heading = False
    in_paragraph = False
    paragraph_has_words = False
    seen_valid_links: set[str] = set()

    for token in tokens:
        if token.type == "heading_open":
            in_heading = True
            if token.tag == "h1":
                analysis.has_h1 = True
            elif token.tag == "h2":
                analysis.section_count += 1
        elif token.type == "heading_close":
            in_heading = False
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
                open_link_stack: list[_ParsedLLMsLink] = []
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
                        analysis.parsed_links.append(entry)
                        open_link_stack.append(entry)
                    elif child.type == "link_close":
                        entry = open_link_stack.pop() if open_link_stack else None
                        if list_item_depth > 0 and _has_list_link_description(children, idx):
                            analysis.described_link_count += 1
                            if entry is not None:
                                entry.has_description = True

    return analysis


async def _probe_llms_link(
    client: httpx.AsyncClient,
    url: str,
    *,
    timeout: float,
    max_redirects: int,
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
            await validate_public_url(current_url)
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


async def _probe_llms_links(
    client: httpx.AsyncClient,
    urls: Sequence[str],
    *,
    mode: LLMsLinkCheckMode = "sampled",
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
            result = await _probe_llms_link(
                client,
                target_url,
                timeout=step_timeout,
                max_redirects=max_redirects,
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
            record = LLMsLinkCheck(
                url=parsed.url,
                valid_syntax=True,
                has_description=parsed.has_description,
                reachable=probe.reachable if probe is not None else None,
                status_code=probe.status_code if probe is not None else None,
                error=probe.error if probe is not None else None,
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


def _evaluate_llms_report_passed(llms_files: Sequence[LLMsFileReport]) -> bool:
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


async def check_llms_file(
    client: httpx.AsyncClient,
    url: str,
    *,
    link_check_mode: LLMsLinkCheckMode = "sampled",
) -> LLMsFileReport:
    try:
        response, text, byte_length, truncated = await _get_text(client, url, validate_redirects=True)
        media_type = _normalize_media_type(response.headers.get("content-type"))
        is_full = _is_llms_full_url(url)
        estimated_tokens = _estimate_tokens(text)
        token_budget = (
            settings.llms_full_txt_token_budget if is_full else settings.llms_txt_token_budget
        )
        token_budget_tier = classify_token_budget_tier(estimated_tokens, token_budget)
        exceeds_token_budget = estimated_tokens > token_budget
        issues: list[str] = []

        if media_type in HTML_MEDIA_TYPES:
            issues.append(f"Returned {media_type} instead of Markdown or plain text")
        elif media_type is not None and media_type not in ALLOWED_LLMS_MEDIA_TYPES:
            issues.append(f"Unsupported Content-Type '{media_type}'; expected Markdown or plain text")
        elif _looks_like_html(text):
            issues.append("Returned HTML document instead of Markdown or plain text")

        if issues:
            if exceeds_token_budget:
                issues.append(
                    f"Exact token count ({estimated_tokens:,}, {BPE_ENCODING_NAME}) exceeds recommended budget "
                    f"({token_budget:,} tokens)"
                )
            return LLMsFileReport(
                url=url,
                found=True,
                valid_markdown=False,
                has_h1=False,
                content_type=media_type,
                byte_length=byte_length,
                truncated=truncated,
                link_check_mode=link_check_mode,
                estimated_tokens=estimated_tokens,
                token_encoding=BPE_ENCODING_NAME,
                token_budget_tier=token_budget_tier,
                exceeds_token_budget=exceeds_token_budget,
                issues=issues,
            )

        base_url = str(getattr(response, "url", "") or url)
        analysis = _analyze_llms_markdown(text, base_url=base_url)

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

        probe_results, ssrf_blocked_count, probed_truncated = await _probe_llms_links(
            client,
            analysis.valid_links,
            mode=link_check_mode,
        )
        checked_link_count = len(probe_results)
        broken_link_count = sum(1 for result in probe_results.values() if not result.reachable)
        link_checks, reported_truncated = _build_llms_link_checks(analysis.parsed_links, probe_results)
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

        if exceeds_token_budget:
            issues.append(
                f"Exact token count ({estimated_tokens:,}, {BPE_ENCODING_NAME}) exceeds recommended budget "
                f"({token_budget:,} tokens)"
            )

        return LLMsFileReport(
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
            estimated_tokens=estimated_tokens,
            token_encoding=BPE_ENCODING_NAME,
            token_budget_tier=token_budget_tier,
            exceeds_token_budget=exceeds_token_budget,
            issues=issues,
        )
    except ValueError as exc:
        return LLMsFileReport(
            url=url,
            found=False,
            valid_markdown=False,
            has_h1=False,
            link_check_mode=link_check_mode,
            error=str(exc),
        )
    except httpx.HTTPStatusError as exc:
        return LLMsFileReport(
            url=url,
            found=False,
            valid_markdown=False,
            has_h1=False,
            link_check_mode=link_check_mode,
            error=f"HTTP {exc.response.status_code}",
        )
    except httpx.HTTPError as exc:
        return LLMsFileReport(
            url=url,
            found=False,
            valid_markdown=False,
            has_h1=False,
            link_check_mode=link_check_mode,
            error=str(exc),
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

  const formatStartTag = (el) => {
    const tag = el.tagName.toLowerCase();
    let attrs = "";
    for (const attr of Array.from(el.attributes || [])) {
      attrs += ` ${attr.name}="${escapeAttr(attr.value)}"`;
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

  if (typeof rootEl.getHTML === "function") {
    const shadowRoots = [];
    collectOpenShadowRoots(rootEl, shadowRoots);
    const inner = rootEl.getHTML({ serializableShadowRoots: true, shadowRoots });
    return `${doctypePrefix()}${formatStartTag(rootEl)}${inner}</html>`;
  }

  const VOID_TAGS = new Set([
    "area", "base", "br", "col", "embed", "hr", "img", "input",
    "link", "meta", "param", "source", "track", "wbr",
  ]);
  const RAW_TEXT_TAGS = new Set(["script", "style"]);

  const serializeNode = (node) => {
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
    const startTag = formatStartTag(node);
    if (VOID_TAGS.has(tag)) {
      return startTag;
    }
    let inner = "";
    if (node.shadowRoot && node.shadowRoot.mode === "open") {
      let shadowInner = "";
      for (const child of Array.from(node.shadowRoot.childNodes || [])) {
        shadowInner += serializeNode(child);
      }
      inner += `<template shadowrootmode="open">${shadowInner}</template>`;
    }
    if (RAW_TEXT_TAGS.has(tag)) {
      inner += node.textContent || "";
    } else if (tag === "template" && node.content) {
      for (const child of Array.from(node.content.childNodes || [])) {
        inner += serializeNode(child);
      }
    } else {
      for (const child of Array.from(node.childNodes || [])) {
        inner += serializeNode(child);
      }
    }
    return `${startTag}${inner}</${tag}>`;
  };

  return `${doctypePrefix()}${serializeNode(rootEl)}`;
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


def _normalize_heading_text(text: str) -> str:
    cleaned = _HEADING_NORM_RE.sub("", text.lower())
    return " ".join(cleaned.split())


def _extract_markdown_text_and_headings(markdown_text: str) -> tuple[int, list[str]]:
    """Parse Markdown with MarkdownIt to extract visible word count and heading texts."""
    tokens = MarkdownIt().parse(markdown_text)
    word_count = 0
    headings: list[str] = []
    in_heading = False

    for token in tokens:
        if token.type == "heading_open":
            in_heading = True
        elif token.type == "heading_close":
            in_heading = False
        elif token.type == "inline":
            if token.children:
                parts = [
                    child.content
                    for child in token.children
                    if child.type in {"text", "code_inline"} and child.content
                ]
                visible = " ".join(parts).strip()
            else:
                visible = token.content.strip()
            if visible:
                word_count += len(WORD_RE.findall(visible))
                if in_heading:
                    headings.append(visible)
        elif token.type in {"fence", "code_block"} and token.content:
            word_count += len(WORD_RE.findall(token.content))

    return word_count, headings


def analyze_markdown_parity(
    markdown_text: str,
    content_structure: ContentStructureReport,
    html_headings: Sequence[tuple[int, str]],
    *,
    source: Literal["negotiated", "alternate"],
    source_url: str,
    truncated: bool = False,
    config: Settings | None = None,
) -> MarkdownParityReport:
    """Compare Markdown content against HTML structure for word-count and heading overlap parity."""
    cfg = config if config is not None else settings
    html_word_count = (
        content_structure.main_content_word_count
        if content_structure.main_content_word_count > 0
        else content_structure.total_word_count
    )
    html_heading_count = len(html_headings)

    unique_html_headings: dict[str, str] = {}
    for _, heading_text in html_headings:
        norm = _normalize_heading_text(heading_text)
        if norm and norm not in unique_html_headings:
            unique_html_headings[norm] = heading_text.strip()

    issues: list[str] = []
    is_empty = not markdown_text.strip()
    is_html_disguised = (not is_empty) and _looks_like_html(markdown_text)

    if is_empty:
        markdown_word_count = 0
        md_headings: list[str] = []
        issues.append("Markdown response is empty.")
    elif is_html_disguised:
        markdown_word_count = 0
        md_headings = []
        issues.append("Markdown response appears to be HTML disguised as Markdown.")
    else:
        markdown_word_count, md_headings = _extract_markdown_text_and_headings(markdown_text)

    word_count_ratio: float | None = (
        round(markdown_word_count / html_word_count, 3) if html_word_count > 0 else None
    )
    severely_truncated = truncated or (
        html_word_count > 0
        and word_count_ratio is not None
        and word_count_ratio < cfg.min_markdown_word_ratio
    )
    if truncated:
        issues.append("Markdown response exceeded max_response_bytes and was truncated.")
    elif severely_truncated and not is_empty and not is_html_disguised:
        issues.append(
            f"Markdown content is severely truncated compared to HTML "
            f"(word ratio {word_count_ratio:.2f} < {cfg.min_markdown_word_ratio:.2f})."
        )

    md_heading_norms = {
        norm for h in md_headings if (norm := _normalize_heading_text(h))
    }
    matched_heading_count = sum(1 for norm in unique_html_headings if norm in md_heading_norms)
    missing_headings = [
        orig for norm, orig in unique_html_headings.items() if norm not in md_heading_norms
    ][:10]
    heading_overlap_ratio: float | None = (
        round(matched_heading_count / len(unique_html_headings), 3)
        if unique_html_headings
        else None
    )
    if (
        not is_empty
        and not is_html_disguised
        and heading_overlap_ratio is not None
        and heading_overlap_ratio < cfg.min_markdown_heading_overlap
    ):
        issues.append(
            f"Low heading overlap between HTML and Markdown "
            f"({matched_heading_count}/{len(unique_html_headings)} headings matched)."
        )

    passed = (
        not is_empty
        and not is_html_disguised
        and not severely_truncated
        and (
            heading_overlap_ratio is None
            or heading_overlap_ratio >= cfg.min_markdown_heading_overlap
        )
    )
    return MarkdownParityReport(
        source=source,
        source_url=source_url,
        html_word_count=html_word_count,
        markdown_word_count=markdown_word_count,
        word_count_ratio=word_count_ratio,
        html_heading_count=html_heading_count,
        markdown_heading_count=len(md_headings),
        matched_heading_count=matched_heading_count,
        heading_overlap_ratio=heading_overlap_ratio,
        missing_headings=missing_headings,
        is_empty=is_empty,
        is_html_disguised=is_html_disguised,
        severely_truncated=severely_truncated,
        passed=passed,
        issues=issues,
    )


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
    config: Settings | None = None,
) -> MarkdownAlternateVerification:
    """Validate, fetch, and check Markdown parity for a <link rel="alternate" type="text/markdown"> URL."""
    url = link.url
    try:
        await validate_public_url(url)
        try:
            response, text, byte_length, truncated = await _get_text(
                client,
                url,
                validate_redirects=True,
                headers={"Accept": "text/markdown, text/plain;q=0.9, */*;q=0.1"},
            )
        except TypeError:
            response, text, byte_length, truncated = await _get_text(
                client,
                url,
                validate_redirects=True,
            )
        final_url = str(response.url)
        if final_url != url:
            await validate_public_url(final_url)
    except ValueError as exc:
        return MarkdownAlternateVerification(url=url, reachable=False, passed=False, error=str(exc))
    except httpx.HTTPStatusError as exc:
        return MarkdownAlternateVerification(
            url=url,
            reachable=False,
            status_code=int(exc.response.status_code),
            passed=False,
            error=f"HTTP {exc.response.status_code}",
        )
    except (httpx.HTTPError, asyncio.TimeoutError) as exc:
        return MarkdownAlternateVerification(
            url=url,
            reachable=False,
            passed=False,
            error=str(exc) or "Request timed out",
        )

    status_code = int(getattr(response, "status_code", 200))
    media_type = _normalize_media_type(response.headers.get("content-type"))
    serves_markdown = media_type in MARKDOWN_MEDIA_TYPES
    valid_markdown = False
    issues: list[str] = []

    if not serves_markdown:
        if media_type in HTML_MEDIA_TYPES or _looks_like_html(text):
            issues.append("Alternate Markdown link returned HTML instead of text/markdown")
        else:
            issues.append(
                f"Alternate Markdown link returned '{media_type or 'unknown'}' instead of text/markdown"
            )
    else:
        if _looks_like_html(text):
            issues.append("Alternate Markdown link returned HTML disguised as text/markdown")
        elif not text.strip():
            issues.append("Alternate Markdown link returned an empty document")
        else:
            tokens = MarkdownIt().parse(text)
            valid_markdown = bool(tokens)
            if not valid_markdown:
                issues.append("Alternate Markdown response did not parse into valid Markdown tokens")

    parity = analyze_markdown_parity(
        text,
        content_structure,
        html_headings,
        source="alternate",
        source_url=final_url,
        truncated=truncated,
        config=config,
    )
    if not parity.passed:
        for parity_issue in parity.issues:
            if (
                parity_issue not in issues
                and not (parity.is_empty and any("empty" in i.lower() for i in issues))
                and not (parity.is_html_disguised and any("html" in i.lower() for i in issues))
            ):
                issues.append(parity_issue)

    passed = serves_markdown and valid_markdown and parity.passed
    return MarkdownAlternateVerification(
        url=url,
        final_url=final_url,
        reachable=True,
        status_code=status_code,
        content_type=media_type,
        serves_markdown=serves_markdown,
        valid_markdown=valid_markdown,
        byte_length=byte_length,
        truncated=truncated,
        parity=parity,
        passed=passed,
        issues=issues,
    )


async def verify_markdown_alternates(
    client: httpx.AsyncClient,
    alternate_links: Sequence[MarkdownAlternateLink],
    content_structure: ContentStructureReport,
    html_headings: Sequence[tuple[int, str]],
    *,
    max_urls: int | None = None,
    timeout: float | None = None,
    config: Settings | None = None,
) -> list[MarkdownAlternateVerification]:
    """Verify up to a capped number of Markdown alternate links within a timeout budget."""
    cap = max_urls if max_urls is not None else settings.max_deep_verification_urls
    deduped: list[MarkdownAlternateLink] = []
    seen: set[str] = set()
    for link in alternate_links:
        if link.url and link.url not in seen:
            seen.add(link.url)
            deduped.append(link)
        if len(deduped) >= cap:
            break

    if not deduped:
        return []

    budget = timeout if timeout is not None else settings.request_timeout_seconds

    async def _bounded(link: MarkdownAlternateLink) -> MarkdownAlternateVerification:
        try:
            return await asyncio.wait_for(
                verify_markdown_alternate_url(
                    client,
                    link,
                    content_structure,
                    html_headings,
                    config=config,
                ),
                timeout=budget,
            )
        except asyncio.TimeoutError:
            return MarkdownAlternateVerification(
                url=link.url,
                reachable=False,
                passed=False,
                error="Timed out while verifying Markdown alternate URL",
            )

    return list(await asyncio.gather(*(_bounded(link) for link in deduped)))


def _compute_delivery_mode(
    negotiated_passed: bool,
    alternate_passed: bool,
) -> Literal["negotiated", "alternate", "both", "none"]:
    if negotiated_passed and alternate_passed:
        return "both"
    if negotiated_passed:
        return "negotiated"
    if alternate_passed:
        return "alternate"
    return "none"


async def check_markdown_delivery(
    client: httpx.AsyncClient,
    final_url: str,
    raw_html: str,
    *,
    response_headers: httpx.Headers | Mapping[str, str] | None = None,
    html_response_headers: httpx.Headers | Mapping[str, str] | None = None,
    content_structure: ContentStructureReport | None = None,
    html_headings: Sequence[tuple[int, str]] | None = None,
    config: Settings | None = None,
) -> MarkdownDeliveryReport:
    effective_html_headers = (
        html_response_headers if html_response_headers is not None else response_headers
    )
    html_vary_accept: bool | None = (
        _has_vary_accept(effective_html_headers)
        if effective_html_headers is not None
        else None
    )
    alternate_links = extract_markdown_alternates(
        raw_html,
        final_url,
        response_headers=effective_html_headers,
    )
    try:
        await validate_public_url(final_url)
        try:
            response, text, byte_length, truncated = await _get_text(
                client,
                final_url,
                validate_redirects=True,
                headers={"Accept": "text/markdown"},
            )
        except TypeError:
            response, text, byte_length, truncated = await _get_text(
                client,
                final_url,
                validate_redirects=True,
            )
        probed_final_url = str(response.url)
        if probed_final_url != final_url:
            await validate_public_url(probed_final_url)
    except ValueError as exc:
        return MarkdownDeliveryReport(
            probed_url=final_url,
            html_vary_accept=html_vary_accept,
            alternate_links=alternate_links,
            delivery_mode="none",
            negotiated_passed=False,
            alternate_passed=False,
            passed=False,
            error=str(exc),
        )
    except httpx.HTTPStatusError as exc:
        status_code = int(exc.response.status_code)
        if status_code == 406:
            resp_headers = getattr(exc.response, "headers", None)
            resp_url = getattr(exc.response, "url", None)
            return MarkdownDeliveryReport(
                probed_url=str(resp_url) if resp_url is not None else final_url,
                status_code=406,
                content_type=_normalize_media_type(resp_headers.get("content-type")) if resp_headers else None,
                serves_markdown=False,
                valid_markdown=False,
                vary_accept=_has_vary_accept(resp_headers) if resp_headers else False,
                html_vary_accept=html_vary_accept,
                alternate_links=alternate_links,
                delivery_mode="none",
                negotiated_passed=False,
                alternate_passed=False,
                passed=False,
                issues=[
                    "Server returned HTTP 406 Not Acceptable for Accept: text/markdown "
                    "(content negotiation for Markdown is not supported)"
                ],
                error=None,
            )
        return MarkdownDeliveryReport(
            probed_url=final_url,
            status_code=status_code,
            html_vary_accept=html_vary_accept,
            alternate_links=alternate_links,
            delivery_mode="none",
            negotiated_passed=False,
            alternate_passed=False,
            passed=False,
            error=f"HTTP {status_code}",
        )
    except httpx.HTTPError as exc:
        return MarkdownDeliveryReport(
            probed_url=final_url,
            html_vary_accept=html_vary_accept,
            alternate_links=alternate_links,
            delivery_mode="none",
            negotiated_passed=False,
            alternate_passed=False,
            passed=False,
            error=str(exc),
        )

    status_code = int(getattr(response, "status_code", 200))
    media_type = _normalize_media_type(response.headers.get("content-type"))
    vary_accept = _has_vary_accept(response.headers)
    issues: list[str] = []

    markdown_tokens: int | None = None
    raw_tokens = _get_header(response.headers, "x-markdown-tokens")
    if raw_tokens is not None and raw_tokens.strip():
        try:
            parsed_tokens = int(raw_tokens.strip())
            if parsed_tokens >= 0:
                markdown_tokens = parsed_tokens
            else:
                issues.append(f"Invalid x-markdown-tokens header value: '{raw_tokens.strip()}'")
        except ValueError:
            issues.append(f"Invalid x-markdown-tokens header value: '{raw_tokens.strip()}'")

    serves_markdown = media_type in MARKDOWN_MEDIA_TYPES
    valid_markdown = False
    parity: MarkdownParityReport | None = None

    if not serves_markdown:
        if media_type in HTML_MEDIA_TYPES or _looks_like_html(text):
            issues.append("Server returned HTML fallback instead of Markdown for Accept: text/markdown")
        else:
            issues.append(
                f"Server returned '{media_type or 'unknown'}' instead of text/markdown for Accept: text/markdown"
            )
    else:
        if _looks_like_html(text):
            issues.append("Returned HTML document disguised as text/markdown")
        elif not text.strip():
            issues.append("Returned empty Markdown document")
        else:
            tokens = MarkdownIt().parse(text)
            valid_markdown = bool(tokens)
            if not valid_markdown:
                issues.append("Markdown response did not parse into valid Markdown tokens")

        if not vary_accept:
            issues.append("Missing Vary: Accept header on Markdown response")
        if html_vary_accept is False:
            issues.append(
                "Missing Vary: Accept header on baseline HTML response "
                "(risk of cache poisoning when negotiating Markdown)"
            )

        cs = content_structure
        headings = html_headings
        if cs is None and raw_html:
            snapshot = build_dom_snapshot(raw_html)
            cs = analyze_content_structure(snapshot, config=config, page_url=probed_final_url)
            headings = snapshot.primary_headings
        if cs is not None:
            parity = analyze_markdown_parity(
                text,
                cs,
                headings if headings is not None else (),
                source="negotiated",
                source_url=probed_final_url,
                truncated=truncated,
                config=config,
            )
            if not parity.passed:
                for parity_issue in parity.issues:
                    if (
                        parity_issue not in issues
                        and not (parity.is_empty and any("empty" in i.lower() for i in issues))
                        and not (parity.is_html_disguised and any("disguised" in i.lower() for i in issues))
                    ):
                        issues.append(parity_issue)

    negotiated_passed = (
        valid_markdown
        and vary_accept
        and (html_vary_accept is not False)
        and (parity is None or parity.passed)
    )
    delivery_mode = _compute_delivery_mode(negotiated_passed, False)
    return MarkdownDeliveryReport(
        probed_url=probed_final_url,
        status_code=status_code,
        content_type=media_type,
        serves_markdown=serves_markdown,
        valid_markdown=valid_markdown,
        vary_accept=vary_accept,
        html_vary_accept=html_vary_accept,
        markdown_tokens=markdown_tokens,
        byte_length=byte_length,
        truncated=truncated,
        alternate_links=alternate_links,
        parity=parity,
        delivery_mode=delivery_mode,
        negotiated_passed=negotiated_passed,
        alternate_passed=False,
        passed=negotiated_passed,
        issues=issues,
    )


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
        passed=(
            not redirect_loop
            and not max_hops_exceeded
            and not waf_detected
            and not access_gate_detected
            and final_status_code not in ACCESS_BLOCK_STATUS_CODES
        ),
        error=access_error,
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


async def run_audit(
    url: str,
    *,
    include_deep_verification: bool = False,
    depth: Literal["standard", "deep"] = "standard",
    llms_link_check_mode: LLMsLinkCheckMode = "sampled",
) -> AuditResponse:
    audit_start = time.monotonic()
    probe_deadline = audit_start + settings.request_timeout_seconds
    deep_deadline = audit_start + settings.deep_audit_budget_seconds if depth == "deep" else None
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

        async def _robots_and_discovery() -> tuple[RobotsReport, DiscoveryReport, str | None]:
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
            discovery_report = await check_discovery(
                client,
                root,
                final_url,
                html_for_parsing,
                robots_report.sitemaps,
                response_headers=raw_response.headers,
                depth=depth,
                deadline=deep_deadline,
            )
            return robots_report, discovery_report, robots_text

        if not is_html:
            media_label = media_type or "unknown"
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
            javascript = JavaScriptReport(
                raw_word_count=0,
                rendered_word_count=None,
                raw_to_rendered_ratio=None,
                js_reliant=None,
                rendering_available=False,
                error=(
                    f"Target URL returned non-HTML Content-Type '{media_label}'; "
                    "browser rendering and JavaScript checks were skipped."
                ),
            )
            schema_report = SchemaReport(
                script_count=0,
                types=[],
                key_entities={entity: False for entity in KEY_ENTITIES},
                invalid_script_count=0,
                passed=False,
                issues=[
                    f"Target URL returned non-HTML Content-Type '{media_label}'; "
                    "schema extraction was skipped."
                ],
            )
            provenance_report = ProvenanceReport(
                passed=False,
                issues=[
                    f"Target URL returned non-HTML Content-Type '{media_label}'; "
                    "HTML provenance extraction was skipped."
                ],
            )
            markdown_delivery = MarkdownDeliveryReport(
                probed_url=final_url,
                status_code=crawl_access.final_status_code,
                content_type=media_type,
                serves_markdown=media_type in MARKDOWN_MEDIA_TYPES,
                passed=False,
                issues=[
                    f"Target URL returned non-HTML Content-Type '{media_label}'; "
                    "Markdown parity checks were skipped."
                ],
            )

            robots_discovery_task = _robots_and_discovery()
            llms_tasks = [check_llms_file(client, urljoin(root, name)) for name in ("llms.txt", "llms-full.txt")]
            tdmrep_task = fetch_tdmrep_file(client, root, final_url)
            ai_txt_task = fetch_ai_txt_file(client, root, final_url)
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
            (
                (robots, discovery, robots_text),
                llms_txt,
                llms_full_txt,
                tdmrep_file,
                ai_txt_file,
                agent_discovery,
                (crawler_probes, probe_parity_passed),
            ) = await asyncio.gather(
                robots_discovery_task,
                *llms_tasks,
                tdmrep_task,
                ai_txt_task,
                agent_discovery_task,
                crawler_probes_task,
            )

            crawl_access = crawl_access.model_copy(
                update={
                    "crawler_probes": crawler_probes,
                    "probe_parity_passed": probe_parity_passed,
                    "passed": crawl_access.passed and probe_parity_passed,
                }
            )
            if check_robots is _DEFAULT_CHECK_ROBOTS and crawler_probes:
                robots = _apply_crawler_probes_to_robots(robots, crawler_probes)

            ai_policy = build_ai_policy_report(
                final_url=final_url,
                response_headers=raw_response.headers,
                html="",
                robots_text=robots_text,
                robots_report=robots,
                tdmrep_file=tdmrep_file,
                ai_txt_file=ai_txt_file,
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
                for pv in policy_verifications:
                    if not pv.passed:
                        detail = pv.error or "; ".join(pv.issues) or "verification failed"
                        ai_policy_issues.append(f"TDM-Policy URL '{pv.url}' failed verification: {detail}")
                ai_policy = ai_policy.model_copy(
                    update={
                        "policy_verifications": policy_verifications,
                        "deep_verification_performed": True,
                        "issues": ai_policy_issues,
                        "passed": ai_policy.passed and all(pv.passed for pv in policy_verifications),
                    }
                )

            llms_files = [llms_txt, llms_full_txt]
            return AuditResponse(
                requested_url=url,
                final_url=final_url,
                robots=robots,
                crawl_access=crawl_access,
                llms=LLMsReport(passed=_evaluate_llms_report_passed(llms_files), files=llms_files),
                javascript=javascript,
                schema=schema_report,
                content_structure=content_structure,
                provenance=provenance_report,
                discovery=discovery,
                ai_policy=ai_policy,
                markdown_delivery=markdown_delivery,
                agent_discovery=agent_discovery,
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
        robots_discovery_task = _robots_and_discovery()
        llms_tasks = [check_llms_file(client, urljoin(root, name)) for name in ("llms.txt", "llms-full.txt")]
        javascript_task = _javascript_with_snapshot()
        tdmrep_task = fetch_tdmrep_file(client, root, final_url)
        ai_txt_task = fetch_ai_txt_file(client, root, final_url)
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
        markdown_task = check_markdown_delivery(
            client,
            final_url,
            raw_html,
            html_response_headers=raw_response.headers,
            content_structure=content_structure,
            html_headings=raw_snapshot.primary_headings,
        )
        crawler_probes_task = _run_crawler_probes(
            client,
            url,
            crawl_access,
            baseline_body_bytes,
            deadline=probe_deadline,
        )
        (
            (robots, discovery, robots_text),
            llms_txt,
            llms_full_txt,
            (javascript, rendered_html, rendered_snapshot),
            tdmrep_file,
            ai_txt_file,
            agent_discovery,
            markdown_delivery,
            (crawler_probes, probe_parity_passed),
        ) = await asyncio.gather(
            robots_discovery_task,
            *llms_tasks,
            javascript_task,
            tdmrep_task,
            ai_txt_task,
            agent_discovery_task,
            markdown_task,
            crawler_probes_task,
        )

        crawl_access = crawl_access.model_copy(
            update={
                "crawler_probes": crawler_probes,
                "probe_parity_passed": probe_parity_passed,
                "passed": crawl_access.passed and probe_parity_passed,
            }
        )
        if check_robots is _DEFAULT_CHECK_ROBOTS and crawler_probes:
            robots = _apply_crawler_probes_to_robots(robots, crawler_probes)

        ai_policy = build_ai_policy_report(
            final_url=final_url,
            response_headers=raw_response.headers,
            html=raw_html,
            robots_text=robots_text,
            robots_report=robots,
            tdmrep_file=tdmrep_file,
            ai_txt_file=ai_txt_file,
        )

        schema_report, provenance_report, author_profile_urls = _analyze_page_metadata_with_profiles(
            raw_html,
            base_url=final_url,
            headers=raw_response.headers,
            rendered_html=rendered_html,
        )

        if schema_report.paywall_declared and not crawl_access.access_gate_detected:
            content_structure = analyze_content_structure(
                raw_snapshot,
                is_gated=True,
                page_url=final_url,
            )

        if javascript.rendering_available and rendered_html is not None:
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
                    content_structure,
                    raw_snapshot.primary_headings,
                    timeout=remaining_budget,
                ),
            )

            ai_policy_issues = list(ai_policy.issues)
            for pv in policy_verifications:
                if not pv.passed:
                    detail = pv.error or "; ".join(pv.issues) or "verification failed"
                    ai_policy_issues.append(f"TDM-Policy URL '{pv.url}' failed verification: {detail}")
            ai_policy = ai_policy.model_copy(
                update={
                    "policy_verifications": policy_verifications,
                    "deep_verification_performed": True,
                    "issues": ai_policy_issues,
                    "passed": ai_policy.passed and all(pv.passed for pv in policy_verifications),
                }
            )

            md_issues = list(markdown_delivery.issues)
            for av in alternate_verifications:
                if not av.passed:
                    detail = av.error or "; ".join(av.issues) or "verification failed"
                    md_issues.append(f"Markdown alternate '{av.url}' failed verification: {detail}")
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
                }
            )

    llms_files = [llms_txt, llms_full_txt]
    return AuditResponse(
        requested_url=url,
        final_url=final_url,
        robots=robots,
        crawl_access=crawl_access,
        llms=LLMsReport(passed=_evaluate_llms_report_passed(llms_files), files=llms_files),
        javascript=javascript,
        schema=schema_report,
        content_structure=content_structure,
        provenance=provenance_report,
        discovery=discovery,
        ai_policy=ai_policy,
        markdown_delivery=markdown_delivery,
        agent_discovery=agent_discovery,
    )
