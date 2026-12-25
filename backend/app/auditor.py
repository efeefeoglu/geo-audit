import asyncio
import json
import re
import time
import xml.etree.ElementTree as ET
from collections.abc import Iterable, Mapping, Sequence
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from typing import Literal
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

import httpx
from bs4 import BeautifulSoup
from markdown_it import MarkdownIt
from playwright.async_api import Error as PlaywrightError
from playwright.async_api import TimeoutError as PlaywrightTimeoutError
from playwright.async_api import async_playwright
from protego import Protego

from .ai_policy import (
    AI_AGENT_CATEGORIES,
    build_ai_policy_report,
    parse_content_signals_from_headers,
    parse_content_signals_from_robots,
    parse_tdm_from_headers,
    parse_tdm_from_html,
    parse_tdmrep_json,
)
from .config import Settings, settings
from .content_structure import analyze_content_structure
from .dom_snapshot import DOMSnapshot, WORD_RE, build_dom_snapshot
from .models import (
    AIPolicyReport,
    AgentRule,
    AuditResponse,
    ContentStructureReport,
    CrawlAccessReport,
    DiscoveryReport,
    EntityCheck,
    FeedLink,
    HreflangLink,
    JavaScriptReport,
    LLMsFileReport,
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
from .robots_parser import RobotsTxtParser
from .security import validate_public_url
from .waf import detect_waf_barriers

AI_AGENTS = tuple(AI_AGENT_CATEGORIES)
_AI_AGENT_CATEGORY_BY_LOWER = {name.lower(): category for name, category in AI_AGENT_CATEGORIES.items()}
_EXTRA_ROBOT_META_NAMES = frozenset({"googlebot", "bingbot", "applebot", "duckduckbot", "slurp", "yandex", "baiduspider"})
TRACKED_PAGE_DIRECTIVES = frozenset({"noindex", "noai", "noimageai", "nosnippet", "none"})
BLOCKING_SEARCH_DIRECTIVES = frozenset({"noindex", "noai", "none"})
BLOCKING_TRAINING_DIRECTIVES = frozenset({"noindex", "noai", "noimageai", "none"})
_DIRECTIVE_PARAM_PREFIXES = frozenset({"max-snippet", "max-image-preview", "max-video-preview", "unavailable_after"})
KEY_ENTITIES = (
    "Organization",
    "WebSite",
    "Article",
    "NewsArticle",
    "TechArticle",
    "BlogPosting",
    "Product",
    "FAQPage",
    "HowTo",
    "Person",
    "SoftwareApplication",
    "BreadcrumbList",
)
ENTITY_REQUIRED_PROPERTIES: dict[str, tuple[str, ...]] = {
    "Organization": ("name", "url"),
    "WebSite": ("name", "url"),
    "Article": ("headline", "author", "datePublished"),
    "NewsArticle": ("headline", "author", "datePublished"),
    "TechArticle": ("headline", "author", "datePublished"),
    "BlogPosting": ("headline", "author", "datePublished"),
    "Product": ("name", "offers"),
    "FAQPage": ("mainEntity",),
    "HowTo": ("name", "step"),
    "Person": ("name",),
    "SoftwareApplication": ("name", "applicationCategory"),
    "BreadcrumbList": ("itemListElement",),
}
ENTITY_LINK_FIELDS = ("@id", "sameAs", "publisher", "author")
ALLOWED_LLMS_MEDIA_TYPES = frozenset(
    {"text/plain", "text/markdown", "text/x-markdown", "application/octet-stream"}
)
MARKDOWN_MEDIA_TYPES = frozenset({"text/markdown", "text/x-markdown"})
HTML_MEDIA_TYPES = frozenset({"text/html", "application/xhtml+xml"})
JSON_MEDIA_TYPES = frozenset({"application/json", "application/ld+json", "application/odrl+json"})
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
FEED_MEDIA_TYPES = frozenset({"application/rss+xml", "application/atom+xml", "application/feed+json"})
REDIRECT_STATUS_CODES = frozenset({301, 302, 303, 307, 308})
MAX_REDIRECT_HOPS = 10
MAX_SITEMAP_REDIRECTS = 5
UNSAFE_XML_PATTERN = re.compile(r"<!\s*(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)
NON_VISIBLE_TAGS = ("script", "style", "noscript", "template", "svg")
PRIMARY_JS_RELIANCE_THRESHOLD = 0.5
RENDERING_UNAVAILABLE_MESSAGE = (
    "Browser rendering is unavailable in this deployment; "
    "JavaScript reliance could not be evaluated."
)
_ISO_DATE_ONLY_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_ISO_DATE_PREFIX_RE = re.compile(r"^\d{4}-\d{2}-\d{2}(?:[T\s].*)?$")
_BCP47_RE = re.compile(
    r"^[A-Za-z]{2,3}(?:-[A-Za-z]{3}){0,3}"
    r"(?:-[A-Za-z]{4})?"
    r"(?:-(?:[A-Za-z]{2}|\d{3}))?"
    r"(?:-(?:[A-Za-z0-9]{5,8}|\d[A-Za-z0-9]{3}))*"
    r"(?:-[0-9A-WY-Za-wy-z](?:-[A-Za-z0-9]{2,8})+)*"
    r"(?:-x(?:-[A-Za-z0-9]{1,8})+)?$"
)
_TRACKING_QUERY_PARAMS = frozenset(
    {
        "utm",
        "fbclid",
        "gclid",
        "dclid",
        "msclkid",
        "yclid",
        "mc_cid",
        "mc_eid",
        "igshid",
        "_ga",
        "_gl",
    }
)
_GENERIC_AUTHOR_NAMES = frozenset(
    {
        "admin",
        "administrator",
        "staff",
        "team",
        "editor",
        "editors",
        "editorial",
        "editorial team",
        "author",
        "user",
        "guest",
        "anonymous",
        "webmaster",
        "site admin",
        "support",
        "marketing",
        "content team",
        "newsroom",
    }
)


def _site_root(url: str) -> str:
    parts = urlsplit(url)
    return urlunsplit((parts.scheme, parts.netloc, "/", "", ""))


def _body_word_count(html: str) -> int:
    return build_dom_snapshot(html).total_word_count


def _decode_response_text(response: httpx.Response) -> tuple[str, int, bool]:
    raw_content = response.content
    byte_length = len(raw_content)
    truncated = byte_length > settings.max_response_bytes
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


def _parse_page_directives(
    response_headers: httpx.Headers | Mapping[str, str] | None = None,
    html: str = "",
    response_history: Iterable[httpx.Response] | None = None,
) -> list[PageDirective]:
    directives: list[PageDirective] = []
    seen: set[tuple[str, str, str | None]] = set()

    def _add(
        source: Literal["x-robots-tag", "meta"],
        directive: str,
        target: str | None,
        hop_url: str | None = None,
    ) -> None:
        normalized_dir = directive.strip().lower()
        if normalized_dir not in TRACKED_PAGE_DIRECTIVES:
            return
        normalized_target = target.strip() if target else None
        if normalized_target and normalized_target.lower() in {"*", "all", "robots"}:
            normalized_target = None
        key = (source, normalized_dir, normalized_target)
        if key not in seen:
            seen.add(key)
            directives.append(
                PageDirective(
                    source=source,
                    directive=normalized_dir,
                    target=normalized_target,
                    hop_url=hop_url,
                )
            )

    def _parse_x_robots_values(header_values: Iterable[str], hop_url: str | None = None) -> None:
        for header_value in header_values:
            current_target: str | None = None
            for part in header_value.split(","):
                segment = part.strip()
                if not segment:
                    continue
                if ":" in segment:
                    left, right = segment.split(":", 1)
                    candidate = left.strip()
                    if candidate and " " not in candidate and candidate.lower() not in _DIRECTIVE_PARAM_PREFIXES:
                        current_target = candidate
                        segment = right.strip()
                    else:
                        continue
                for token in segment.split():
                    _add("x-robots-tag", token, current_target, hop_url=hop_url)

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
            for token in re.split(r"[\s,]+", content):
                if token:
                    _add("meta", token, target)

    return directives


def _has_blocking_directive(
    directives: list[PageDirective],
    category: Literal["search", "training"],
) -> bool:
    blocking = BLOCKING_SEARCH_DIRECTIVES if category == "search" else BLOCKING_TRAINING_DIRECTIVES
    for item in directives:
        if item.directive not in blocking:
            continue
        if item.target is None:
            return True
        if _AI_AGENT_CATEGORY_BY_LOWER.get(item.target.lower()) == category:
            return True
    return False


def _evaluate_robots_pass(
    agents: list[AgentRule],
    directives: list[PageDirective],
    waf_barriers: list[WafBarrier] | None = None,
) -> tuple[bool, bool, bool]:
    if waf_barriers:
        return False, False, False
    search_allowed = all(agent.status == "allowed" for agent in agents if agent.category == "search")
    training_allowed = all(agent.status == "allowed" for agent in agents if agent.category == "training")
    search_passed = search_allowed and not _has_blocking_directive(directives, "search")
    training_passed = training_allowed and not _has_blocking_directive(directives, "training")
    return search_passed, search_passed, training_passed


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
) -> tuple[RobotsReport, str | None]:
    root = _site_root(target_url)
    url = urljoin(root, "robots.txt")
    history_list = list(response_history) if response_history else []
    redirect_hops = _extract_redirect_hops(history_list)
    barriers = list(waf_barriers) if waf_barriers else []
    waf_detected = bool(barriers)
    page_directives = _parse_page_directives(response_headers, html, response_history=history_list)
    header_content_signals, header_malformed_content_signals = parse_content_signals_from_headers(response_headers)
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
        protego_parser = Protego.parse(cleaned_text)
        rule_inspector = RobotsTxtParser(cleaned_text)
        agents: list[AgentRule] = []
        for agent in AI_AGENTS:
            allowed = protego_parser.can_fetch(target_url, agent)
            match = rule_inspector.evaluate(agent, target_url)
            matched_rule = match.matched_rule if match.allowed == allowed else None
            matched_group = match.matched_group if match.allowed == allowed else None
            agents.append(
                AgentRule(
                    agent=agent,
                    status="allowed" if allowed else "blocked",
                    category=AI_AGENT_CATEGORIES[agent],
                    matched_rule=matched_rule,
                    matched_group=matched_group,
                )
            )
        sitemaps = [entry.strip() for entry in protego_parser.sitemaps if entry and entry.strip()]
        passed, search_passed, training_passed = _evaluate_robots_pass(agents, page_directives, barriers)
        return (
            RobotsReport(
                url=url,
                found=True,
                passed=passed,
                agents=agents,
                evaluated_url=target_url,
                search_passed=search_passed,
                training_passed=training_passed,
                page_directives=page_directives,
                content_signals=content_signals,
                malformed_content_signals=malformed_content_signals,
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
        if exc.response.status_code == 404:
            agents = [
                AgentRule(agent=agent, status="allowed", category=AI_AGENT_CATEGORIES[agent])
                for agent in AI_AGENTS
            ]
            passed, search_passed, training_passed = _evaluate_robots_pass(agents, page_directives, barriers)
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
                error=f"HTTP {exc.response.status_code}",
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
) -> RobotsReport:
    report, _ = await _check_robots_with_text(
        client,
        target_url,
        response_headers,
        html,
        response_history=response_history,
        waf_barriers=waf_barriers,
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


def _analyze_llms_markdown(text: str) -> tuple[bool, bool, int, int]:
    tokens = MarkdownIt().parse(text)
    has_h1 = False
    has_blockquote_summary = False
    section_count = 0
    link_count = 0
    blockquote_depth = 0

    for token in tokens:
        if token.type == "heading_open":
            if token.tag == "h1":
                has_h1 = True
            elif token.tag == "h2":
                section_count += 1
        elif token.type == "blockquote_open":
            blockquote_depth += 1
        elif token.type == "blockquote_close":
            blockquote_depth = max(0, blockquote_depth - 1)
        elif token.type == "inline":
            if blockquote_depth > 0 and token.content.strip():
                has_blockquote_summary = True
            if token.children:
                for child in token.children:
                    if child.type == "link_open" and child.attrGet("href"):
                        link_count += 1

    return has_h1, has_blockquote_summary, section_count, link_count


async def check_llms_file(client: httpx.AsyncClient, url: str) -> LLMsFileReport:
    try:
        response, text, byte_length, truncated = await _get_text(client, url, validate_redirects=True)
        media_type = _normalize_media_type(response.headers.get("content-type"))
        issues: list[str] = []

        if media_type in HTML_MEDIA_TYPES:
            issues.append(f"Returned {media_type} instead of Markdown or plain text")
        elif media_type is not None and media_type not in ALLOWED_LLMS_MEDIA_TYPES:
            issues.append(f"Unsupported Content-Type '{media_type}'; expected Markdown or plain text")
        elif _looks_like_html(text):
            issues.append("Returned HTML document instead of Markdown or plain text")

        if issues:
            return LLMsFileReport(
                url=url,
                found=True,
                valid_markdown=False,
                has_h1=False,
                content_type=media_type,
                byte_length=byte_length,
                truncated=truncated,
                issues=issues,
            )

        has_h1, has_blockquote_summary, section_count, link_count = _analyze_llms_markdown(text)
        is_full = _is_llms_full_url(url)

        if not has_h1:
            issues.append("Missing H1 title heading")

        if is_full:
            valid_markdown = has_h1
        else:
            if not has_blockquote_summary and section_count == 0:
                issues.append("Missing blockquote summary or H2 section headings")
            if link_count == 0:
                issues.append("Missing Markdown links")
            valid_markdown = has_h1 and (has_blockquote_summary or section_count > 0) and link_count > 0

        return LLMsFileReport(
            url=url,
            found=True,
            valid_markdown=valid_markdown,
            has_h1=has_h1,
            content_type=media_type,
            byte_length=byte_length,
            truncated=truncated,
            has_blockquote_summary=has_blockquote_summary,
            section_count=section_count,
            link_count=link_count,
            issues=issues,
        )
    except ValueError as exc:
        return LLMsFileReport(url=url, found=False, valid_markdown=False, has_h1=False, error=str(exc))
    except httpx.HTTPStatusError as exc:
        return LLMsFileReport(url=url, found=False, valid_markdown=False, has_h1=False, error=f"HTTP {exc.response.status_code}")
    except httpx.HTTPError as exc:
        return LLMsFileReport(url=url, found=False, valid_markdown=False, has_h1=False, error=str(exc))


def _is_jsonld_script_type(value: object) -> bool:
    return isinstance(value, str) and value.split(";", 1)[0].strip().lower() == "application/ld+json"


def _is_schema_org_url(value: str) -> bool:
    candidate = value.strip()
    if not candidate:
        return False
    parts = urlsplit(candidate)
    valid_scheme = parts.scheme.lower() in ("http", "https") or (parts.scheme == "" and candidate.startswith("//"))
    return valid_scheme and parts.netloc.lower() in ("schema.org", "www.schema.org")


def _has_valid_schema_context(context: object) -> bool:
    if isinstance(context, str):
        return _is_schema_org_url(context)
    if isinstance(context, list):
        return any(_has_valid_schema_context(item) for item in context)
    if isinstance(context, dict):
        vocab = context.get("@vocab")
        if isinstance(vocab, str) and _is_schema_org_url(vocab):
            return True
        for val in context.values():
            if isinstance(val, str) and _is_schema_org_url(val):
                return True
            if isinstance(val, dict):
                nested_id = val.get("@id")
                if isinstance(nested_id, str) and _is_schema_org_url(nested_id):
                    return True
    return False


def _block_has_valid_context(data: object) -> bool:
    if isinstance(data, dict):
        return _has_valid_schema_context(data.get("@context"))
    if isinstance(data, list):
        return bool(data) and all(isinstance(item, dict) and _has_valid_schema_context(item.get("@context")) for item in data)
    return False


def _has_non_empty_value(value: object) -> bool:
    if value is None:
        return False
    if isinstance(value, str):
        return bool(value.strip())
    if isinstance(value, (list, dict)):
        return len(value) > 0
    return True


def _node_types(node: dict[str, object]) -> list[str]:
    item_type = node.get("@type")
    if isinstance(item_type, str):
        return [item_type]
    if isinstance(item_type, list):
        return [item for item in item_type if isinstance(item, str)]
    return []


def _walk_nodes(value: object) -> Iterable[dict[str, object]]:
    if isinstance(value, dict):
        yield value
        for child in value.values():
            yield from _walk_nodes(child)
    elif isinstance(value, list):
        for child in value:
            yield from _walk_nodes(child)


def _walk_types(value: object) -> Iterable[str]:
    for node in _walk_nodes(value):
        yield from _node_types(node)


def _extract_types_from_html(html: str) -> set[str]:
    scripts = BeautifulSoup(html, "html.parser").find_all("script", type=_is_jsonld_script_type)
    types: set[str] = set()
    for script in scripts:
        try:
            types.update(_walk_types(json.loads(script.string or script.get_text())))
        except (json.JSONDecodeError, TypeError):
            continue
    return types


def _append_unique(items: list[str], value: str) -> None:
    cleaned = value.strip()
    if cleaned and cleaned not in items:
        items.append(cleaned)


def _get_header(headers: Mapping[str, str] | None, name: str) -> str | None:
    if not headers:
        return None
    target = name.lower()
    for key, value in headers.items():
        if key.lower() == target and isinstance(value, str):
            return value
    return None


def _parse_http_date(value: str | None) -> str | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        dt = parsedate_to_datetime(value.strip())
    except (TypeError, ValueError, IndexError, OverflowError):
        return None
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    else:
        dt = dt.astimezone(timezone.utc)
    return dt.isoformat().replace("+00:00", "Z")


def _parse_iso_date(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    cleaned = value.strip()
    if not cleaned or not _ISO_DATE_PREFIX_RE.match(cleaned):
        return None
    if _ISO_DATE_ONLY_RE.match(cleaned):
        try:
            datetime.fromisoformat(cleaned)
        except ValueError:
            return None
        return cleaned
    try:
        dt = datetime.fromisoformat(cleaned)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    else:
        dt = dt.astimezone(timezone.utc)
    return dt.isoformat().replace("+00:00", "Z")


def _normalize_http_url(value: object, base_url: str = "") -> str | None:
    if not isinstance(value, str):
        return None
    cleaned = value.strip()
    if not cleaned or any(ch.isspace() for ch in cleaned):
        return None
    parsed = urlsplit(cleaned)
    if parsed.scheme:
        if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
            return None
        return cleaned
    if not base_url:
        return None
    resolved = urljoin(base_url, cleaned)
    resolved_parts = urlsplit(resolved)
    if resolved_parts.scheme.lower() not in ("http", "https") or not resolved_parts.netloc:
        return None
    return resolved


def _rel_tokens(rel_attr: object) -> set[str]:
    if isinstance(rel_attr, list):
        return {token.strip().lower() for token in rel_attr if isinstance(token, str)}
    if isinstance(rel_attr, str):
        return {token.strip().lower() for token in rel_attr.split() if token.strip()}
    return set()


def _normalize_url_for_comparison(url: str) -> str:
    parts = urlsplit(url.strip())
    scheme = parts.scheme.lower()
    hostname = (parts.hostname or "").lower()
    try:
        port = parts.port
    except ValueError:
        port = None

    if (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
        port = None

    if ":" in hostname and not hostname.startswith("["):
        host_part = f"[{hostname}]"
    else:
        host_part = hostname
    netloc = f"{host_part}:{port}" if port is not None else host_part

    path = parts.path or "/"
    if path != "/":
        path = path.rstrip("/") or "/"

    filtered_params = [
        (k, v)
        for k, v in parse_qsl(parts.query, keep_blank_values=True)
        if not (k.lower().startswith("utm_") or k.lower() in _TRACKING_QUERY_PARAMS)
    ]
    filtered_params.sort()
    query = urlencode(filtered_params, doseq=True)
    return urlunsplit((scheme, netloc, path, query, ""))


def _url_origin(url: str) -> tuple[str, str, int | None]:
    parts = urlsplit(url.strip())
    scheme = parts.scheme.lower()
    hostname = (parts.hostname or "").lower()
    try:
        port = parts.port
    except ValueError:
        port = None
    if port is None:
        if scheme == "http":
            port = 80
        elif scheme == "https":
            port = 443
    return scheme, hostname, port


def _classify_canonical(
    canonical_url: str | None,
    final_url: str,
) -> tuple[
    Literal["match", "normalized_match", "same_origin_mismatch", "cross_origin_mismatch", "missing"] | None,
    bool | None,
    str | None,
]:
    if not canonical_url:
        return "missing", False, 'Missing canonical URL (<link rel="canonical">).'
    if not final_url:
        return None, None, None
    if canonical_url.strip() == final_url.strip():
        return "match", True, None
    if _normalize_url_for_comparison(canonical_url) == _normalize_url_for_comparison(final_url):
        return "normalized_match", True, None
    if _url_origin(canonical_url) == _url_origin(final_url):
        return (
            "same_origin_mismatch",
            False,
            f"Canonical URL ({canonical_url}) differs from final URL ({final_url}) on the same origin.",
        )
    return (
        "cross_origin_mismatch",
        False,
        f"Canonical URL ({canonical_url}) points to a different origin than final URL ({final_url}).",
    )


def _is_valid_bcp47(tag: str, *, allow_x_default: bool = False) -> bool:
    cleaned = tag.strip()
    if not cleaned:
        return False
    if allow_x_default and cleaned.lower() == "x-default":
        return True
    return bool(_BCP47_RE.match(cleaned))


def _primary_lang_subtag(tag: str) -> str:
    return tag.strip().split("-", 1)[0].lower()


def _parse_utc_datetime(iso_value: str | None, *, end_of_day_for_date_only: bool = False) -> datetime | None:
    if not iso_value:
        return None
    cleaned = iso_value.strip()
    if _ISO_DATE_ONLY_RE.match(cleaned):
        try:
            dt = datetime.fromisoformat(cleaned).replace(tzinfo=timezone.utc)
        except ValueError:
            return None
        if end_of_day_for_date_only:
            return dt.replace(hour=23, minute=59, second=59)
        return dt
    normalized = cleaned[:-1] + "+00:00" if cleaned.endswith(("Z", "z")) else cleaned
    try:
        dt = datetime.fromisoformat(normalized)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _is_valid_grounding_ref(value: object, base_url: str = "") -> bool:
    if isinstance(value, list):
        return any(_is_valid_grounding_ref(item, base_url=base_url) for item in value)
    if not isinstance(value, str):
        return False
    cleaned = value.strip()
    if not cleaned or any(ch.isspace() for ch in cleaned):
        return False
    parts = urlsplit(cleaned)
    if parts.scheme:
        return parts.scheme.lower() in {"http", "https"} and bool(parts.netloc)
    if cleaned.startswith(("/", "#")) and base_url:
        return _normalize_http_url(cleaned, base_url=base_url) is not None
    return False


def _collect_id_names(
    value: object,
    id_names: dict[str, list[str]],
    id_nodes: dict[str, dict[str, object]] | None = None,
) -> None:
    if isinstance(value, dict):
        node_id = value.get("@id")
        node_name = value.get("name")
        if isinstance(node_id, str) and node_id.strip():
            cleaned_id = node_id.strip()
            if id_nodes is not None and cleaned_id not in id_nodes:
                id_nodes[cleaned_id] = value
            names = id_names.setdefault(cleaned_id, [])
            if isinstance(node_name, str):
                _append_unique(names, node_name)
            elif isinstance(node_name, list):
                for item in node_name:
                    if isinstance(item, str):
                        _append_unique(names, item)
        for child in value.values():
            _collect_id_names(child, id_names, id_nodes)
    elif isinstance(value, list):
        for child in value:
            _collect_id_names(child, id_names, id_nodes)


def _node_has_author_grounding(
    node: Mapping[str, object],
    id_nodes: Mapping[str, Mapping[str, object]],
    base_url: str = "",
) -> bool:
    for field in ("url", "sameAs", "@id"):
        if _is_valid_grounding_ref(node.get(field), base_url=base_url):
            return True
    node_id = node.get("@id")
    if isinstance(node_id, str) and node_id.strip() in id_nodes:
        referenced = id_nodes[node_id.strip()]
        if referenced is not node:
            for field in ("url", "sameAs", "@id"):
                if _is_valid_grounding_ref(referenced.get(field), base_url=base_url):
                    return True
    return False


def _extract_grounded_author_names(
    value: object,
    id_names: Mapping[str, list[str]],
    id_nodes: Mapping[str, Mapping[str, object]],
    base_url: str = "",
) -> Iterable[str]:
    if isinstance(value, dict):
        if _node_has_author_grounding(value, id_nodes, base_url=base_url):
            yield from _extract_party_names(value, id_names)
    elif isinstance(value, list):
        for item in value:
            yield from _extract_grounded_author_names(item, id_names, id_nodes, base_url=base_url)


def _extract_party_names(value: object, id_names: Mapping[str, list[str]]) -> Iterable[str]:
    if isinstance(value, str):
        if value.strip():
            yield value.strip()
    elif isinstance(value, dict):
        name = value.get("name")
        found_direct = False
        if isinstance(name, str) and name.strip():
            found_direct = True
            yield name.strip()
        elif isinstance(name, list):
            for item in name:
                if isinstance(item, str) and item.strip():
                    found_direct = True
                    yield item.strip()
        if not found_direct:
            node_id = value.get("@id")
            if isinstance(node_id, str) and node_id.strip() in id_names:
                yield from id_names[node_id.strip()]
    elif isinstance(value, list):
        for item in value:
            yield from _extract_party_names(item, id_names)


def _extract_first_iso_date(value: object) -> str | None:
    if isinstance(value, list):
        for item in value:
            parsed = _parse_iso_date(item)
            if parsed:
                return parsed
        return None
    return _parse_iso_date(value)


def _walk_jsonld(
    value: object,
    id_names: Mapping[str, list[str]],
    types: set[str],
    authors: list[str],
    publishers: list[str],
    same_as: list[str],
    entity_ids: list[str],
    dates: dict[str, str | None],
    *,
    id_nodes: Mapping[str, Mapping[str, object]] | None = None,
    grounded_authors: list[str] | None = None,
    base_url: str = "",
) -> None:
    if isinstance(value, dict):
        item_type = value.get("@type")
        if isinstance(item_type, str):
            types.add(item_type)
        elif isinstance(item_type, list):
            types.update(item for item in item_type if isinstance(item, str))

        node_id = value.get("@id")
        if isinstance(node_id, str):
            _append_unique(entity_ids, node_id)

        if "author" in value:
            for name in _extract_party_names(value["author"], id_names):
                _append_unique(authors, name)
            if grounded_authors is not None:
                for name in _extract_grounded_author_names(
                    value["author"],
                    id_names,
                    id_nodes or {},
                    base_url=base_url,
                ):
                    _append_unique(grounded_authors, name)

        if "publisher" in value:
            for name in _extract_party_names(value["publisher"], id_names):
                _append_unique(publishers, name)

        if dates["published"] is None and "datePublished" in value:
            dates["published"] = _extract_first_iso_date(value["datePublished"])

        if dates["modified"] is None and "dateModified" in value:
            dates["modified"] = _extract_first_iso_date(value["dateModified"])

        if "sameAs" in value:
            same_as_val = value["sameAs"]
            candidates = same_as_val if isinstance(same_as_val, list) else [same_as_val]
            for candidate in candidates:
                normalized = _normalize_http_url(candidate)
                if normalized:
                    _append_unique(same_as, normalized)

        for child in value.values():
            _walk_jsonld(
                child,
                id_names,
                types,
                authors,
                publishers,
                same_as,
                entity_ids,
                dates,
                id_nodes=id_nodes,
                grounded_authors=grounded_authors,
                base_url=base_url,
            )
    elif isinstance(value, list):
        for child in value:
            _walk_jsonld(
                child,
                id_names,
                types,
                authors,
                publishers,
                same_as,
                entity_ids,
                dates,
                id_nodes=id_nodes,
                grounded_authors=grounded_authors,
                base_url=base_url,
            )


def _analyze_page_metadata(
    html: str,
    base_url: str = "",
    headers: Mapping[str, str] | None = None,
    rendered_html: str | None = None,
) -> tuple[SchemaReport, ProvenanceReport]:
    soup = BeautifulSoup(html, "html.parser")
    types: set[str] = set()
    script_count = 0
    invalid = 0
    valid_context_count = 0
    entity_checks: list[EntityCheck] = []
    has_entity_links = False
    issues: list[str] = []

    canonical_url: str | None = None
    html_lang: str | None = None
    og_locale: str | None = None
    hreflang_links: list[HreflangLink] = []
    seen_hreflang: set[tuple[str, str]] = set()
    jsonld_authors: list[str] = []
    html_authors: list[str] = []
    jsonld_grounded_authors: list[str] = []
    html_grounded_authors: list[str] = []
    publishers: list[str] = []
    same_as: list[str] = []
    entity_ids: list[str] = []
    jsonld_dates: dict[str, str | None] = {"published": None, "modified": None}
    meta_published_date: str | None = None
    meta_modified_date: str | None = None
    time_date: str | None = None
    provenance_issues: list[str] = []

    html_tag = soup.find("html")
    if html_tag is not None:
        raw_lang = html_tag.get("lang")
        if isinstance(raw_lang, str) and raw_lang.strip():
            html_lang = raw_lang.strip()

    raw_content_language = _get_header(headers, "content-language")
    content_language = (
        raw_content_language.strip()
        if isinstance(raw_content_language, str) and raw_content_language.strip()
        else None
    )

    for tag in soup.find_all(["link", "meta", "a", "time", "script"]):
        name = tag.name
        if name == "link":
            rel_tokens = _rel_tokens(tag.get("rel"))
            if canonical_url is None and "canonical" in rel_tokens:
                canonical_url = _normalize_http_url(tag.get("href"), base_url=base_url)
            if "alternate" in rel_tokens:
                raw_hreflang = tag.get("hreflang")
                if isinstance(raw_hreflang, str) and raw_hreflang.strip():
                    resolved_href = _normalize_http_url(tag.get("href"), base_url=base_url)
                    if resolved_href:
                        cleaned_hreflang = raw_hreflang.strip()
                        dedup_key = (cleaned_hreflang.lower(), resolved_href)
                        if dedup_key not in seen_hreflang:
                            seen_hreflang.add(dedup_key)
                            valid_tag = _is_valid_bcp47(cleaned_hreflang, allow_x_default=True)
                            hreflang_links.append(
                                HreflangLink(
                                    hreflang=cleaned_hreflang,
                                    url=resolved_href,
                                    valid_tag=valid_tag,
                                )
                            )
                            if not valid_tag:
                                provenance_issues.append(
                                    f"Invalid BCP-47 hreflang tag '{cleaned_hreflang}'."
                                )
        elif name == "meta":
            meta_name = (tag.get("name") or "").strip().lower()
            meta_prop = (tag.get("property") or "").strip().lower()
            content = tag.get("content")
            if meta_name == "author" and isinstance(content, str):
                _append_unique(html_authors, content)
            if og_locale is None and (meta_prop == "og:locale" or meta_name == "og:locale"):
                if isinstance(content, str) and content.strip():
                    og_locale = content.strip()
            if meta_published_date is None and (meta_prop == "article:published_time" or meta_name == "article:published_time"):
                meta_published_date = _parse_iso_date(content)
            if meta_modified_date is None and (meta_prop == "article:modified_time" or meta_name == "article:modified_time"):
                meta_modified_date = _parse_iso_date(content)
        elif name == "a":
            if "author" in _rel_tokens(tag.get("rel")):
                author_text = tag.get_text(" ", strip=True)
                _append_unique(html_authors, author_text)
                if author_text and _normalize_http_url(tag.get("href"), base_url=base_url):
                    _append_unique(html_grounded_authors, author_text)
        elif name == "time":
            if time_date is None:
                time_date = _parse_iso_date(tag.get("datetime"))
        elif name == "script":
            if _is_jsonld_script_type(tag.get("type")):
                script_count += 1
                try:
                    parsed = json.loads(tag.string or tag.get_text())
                except (json.JSONDecodeError, TypeError):
                    invalid += 1
                    issues.append(f"JSON-LD block #{script_count} contains invalid JSON.")
                    continue

                if _block_has_valid_context(parsed):
                    valid_context_count += 1
                else:
                    issues.append(f"JSON-LD block #{script_count} is missing a valid schema.org @context.")

                id_names: dict[str, list[str]] = {}
                id_nodes: dict[str, dict[str, object]] = {}
                _collect_id_names(parsed, id_names, id_nodes)
                _walk_jsonld(
                    parsed,
                    id_names,
                    types,
                    jsonld_authors,
                    publishers,
                    same_as,
                    entity_ids,
                    jsonld_dates,
                    id_nodes=id_nodes,
                    grounded_authors=jsonld_grounded_authors,
                    base_url=base_url,
                )

                for node in _walk_nodes(parsed):
                    node_has_links = any(_has_non_empty_value(node.get(field)) for field in ENTITY_LINK_FIELDS)
                    if node_has_links:
                        has_entity_links = True

                    for entity_type in _node_types(node):
                        types.add(entity_type)
                        required_fields = ENTITY_REQUIRED_PROPERTIES.get(entity_type)
                        if required_fields is not None:
                            missing = [field for field in required_fields if not _has_non_empty_value(node.get(field))]
                            entity_checks.append(
                                EntityCheck(
                                    entity_type=entity_type,
                                    complete=len(missing) == 0,
                                    missing_properties=missing,
                                    has_entity_links=node_has_links,
                                )
                            )
                            if missing:
                                issues.append(f"{entity_type} is missing required properties: {', '.join(missing)}.")

    if script_count == 0:
        issues.append("No JSON-LD structured data blocks were found in raw HTML.")
    elif not entity_checks:
        issues.append("No supported Schema.org entity types were found in JSON-LD markup.")

    rendered_only_types: list[str] | None = None
    if rendered_html is not None:
        rendered_types = _extract_types_from_html(rendered_html)
        rendered_only_types = sorted(rendered_types - types)
        if rendered_only_types:
            issues.append(
                f"Rendered-only JSON-LD types detected after JavaScript execution: {', '.join(rendered_only_types)}."
            )

    schema_passed = (
        script_count > 0
        and invalid == 0
        and valid_context_count == script_count
        and any(check.complete for check in entity_checks)
    )

    authors: list[str] = []
    for author in (*jsonld_authors, *html_authors):
        _append_unique(authors, author)

    grounded_authors: list[str] = []
    for author in (*jsonld_grounded_authors, *html_grounded_authors):
        _append_unique(grounded_authors, author)

    for author in authors:
        if author.strip().lower() in _GENERIC_AUTHOR_NAMES:
            provenance_issues.append(f"Generic placeholder author name detected: '{author}'.")

    canonical_status, canonical_matches_final_url, canonical_issue = _classify_canonical(
        canonical_url,
        base_url,
    )
    if canonical_issue:
        provenance_issues.append(canonical_issue)

    # Locale and multilingual validation
    html_lang_valid = False
    if html_lang is None:
        provenance_issues.append("Missing <html lang> attribute.")
    elif _is_valid_bcp47(html_lang):
        html_lang_valid = True
    else:
        provenance_issues.append(f"Invalid BCP-47 language tag in <html lang>: '{html_lang}'.")

    if content_language is not None:
        cl_tokens = [tok.strip() for tok in content_language.split(",") if tok.strip()]
        valid_cl_primaries: set[str] = set()
        for tok in cl_tokens:
            if _is_valid_bcp47(tok):
                valid_cl_primaries.add(_primary_lang_subtag(tok))
            else:
                provenance_issues.append(
                    f"Invalid BCP-47 language tag in Content-Language header: '{tok}'."
                )
        if html_lang_valid and valid_cl_primaries:
            assert html_lang is not None
            if _primary_lang_subtag(html_lang) not in valid_cl_primaries:
                provenance_issues.append(
                    f"Language mismatch: <html lang=\"{html_lang}\"> conflicts with Content-Language header \"{content_language}\"."
                )

    if og_locale is not None and not _is_valid_bcp47(og_locale.replace("_", "-")):
        provenance_issues.append(f"Invalid locale tag in og:locale: '{og_locale}'.")

    if hreflang_links and (base_url or canonical_url):
        self_targets = {
            _normalize_url_for_comparison(u)
            for u in (base_url, canonical_url)
            if u
        }
        has_self_hreflang = any(
            _normalize_url_for_comparison(link.url) in self_targets
            for link in hreflang_links
        )
        if not has_self_hreflang:
            provenance_issues.append(
                "hreflang alternate set does not include a self-referencing entry for this page."
            )

    published_date = jsonld_dates["published"] or meta_published_date or time_date
    modified_date = jsonld_dates["modified"] or meta_modified_date
    last_modified = _parse_http_date(_get_header(headers, "last-modified"))

    # Temporal ordering and future date validation
    dates_valid = True
    published_dt = _parse_utc_datetime(published_date)
    modified_dt_for_order = _parse_utc_datetime(modified_date, end_of_day_for_date_only=True)
    if published_dt is not None and modified_dt_for_order is not None and modified_dt_for_order < published_dt:
        dates_valid = False
        provenance_issues.append(
            f"modified_date ({modified_date}) precedes published_date ({published_date})."
        )

    future_limit = datetime.now(timezone.utc) + timedelta(hours=24)
    for label, raw_date in (
        ("published_date", published_date),
        ("modified_date", modified_date),
        ("last_modified", last_modified),
    ):
        dt = _parse_utc_datetime(raw_date)
        if dt is not None and dt > future_limit:
            dates_valid = False
            provenance_issues.append(
                f"{label} ({raw_date}) is more than 24 hours in the future."
            )

    canonical_ok = canonical_url is not None and canonical_status not in ("missing", "cross_origin_mismatch")
    provenance_passed = bool(
        canonical_ok
        and (authors or publishers)
        and (published_date or modified_date or last_modified)
        and dates_valid
    )

    schema_report = SchemaReport(
        script_count=script_count,
        types=sorted(types),
        key_entities={entity: entity in types for entity in KEY_ENTITIES},
        invalid_script_count=invalid,
        passed=schema_passed,
        valid_context_count=valid_context_count,
        entity_checks=entity_checks,
        has_entity_links=has_entity_links,
        rendered_only_types=rendered_only_types,
        issues=issues,
    )
    provenance_report = ProvenanceReport(
        passed=provenance_passed,
        canonical_url=canonical_url,
        canonical_status=canonical_status,
        canonical_matches_final_url=canonical_matches_final_url,
        html_lang=html_lang,
        content_language=content_language,
        og_locale=og_locale,
        hreflang_links=hreflang_links,
        authors=authors,
        grounded_authors=grounded_authors,
        publishers=publishers,
        published_date=published_date,
        modified_date=modified_date,
        last_modified=last_modified,
        dates_valid=dates_valid,
        same_as=same_as,
        entity_ids=entity_ids,
        issues=provenance_issues,
    )
    return schema_report, provenance_report


def extract_schema(html: str, rendered_html: str | None = None) -> SchemaReport:
    schema_report, _ = _analyze_page_metadata(html, rendered_html=rendered_html)
    return schema_report


def extract_provenance(
    html: str,
    base_url: str = "",
    headers: Mapping[str, str] | None = None,
) -> ProvenanceReport:
    _, provenance_report = _analyze_page_metadata(html, base_url=base_url, headers=headers)
    return provenance_report


async def render_html(url: str) -> str:
    try:
        async with async_playwright() as playwright:
            browser = await playwright.chromium.launch(headless=True)
            try:
                page = await browser.new_page()
                await page.goto(url, wait_until="networkidle", timeout=settings.browser_timeout_ms)
                return await page.content()
            finally:
                await browser.close()
    except PlaywrightTimeoutError as exc:
        raise RuntimeError("The browser timed out while rendering the page") from exc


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
    )


def _local_tag(tag: str) -> str:
    return tag.rsplit("}", 1)[-1].lower()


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


def _parse_sitemap_xml_details(
    xml_text: str,
) -> tuple[bool, Literal["urlset", "sitemapindex"] | None, int, str | None, datetime | None, list[str], str | None]:
    """Safely parse a sitemap XML document and extract <loc> entries.

    Returns (sitemap_valid, sitemap_type, url_count, latest_lastmod, latest_dt, locs, error).
    """
    cleaned = xml_text.lstrip("\ufeff").strip()
    if not cleaned:
        return False, None, 0, None, None, [], "Sitemap XML is empty"

    if UNSAFE_XML_PATTERN.search(cleaned):
        return False, None, 0, None, None, [], "XML DTD and entity declarations are not allowed"

    try:
        root = ET.fromstring(cleaned)
    except ET.ParseError as exc:
        return False, None, 0, None, None, [], f"Malformed XML: {exc}"

    root_tag = _local_tag(root.tag)
    if root_tag == "urlset":
        entry_tag = "url"
        sitemap_type: Literal["urlset", "sitemapindex"] = "urlset"
    elif root_tag == "sitemapindex":
        entry_tag = "sitemap"
        sitemap_type = "sitemapindex"
    else:
        return False, None, 0, None, None, [], f"Unsupported sitemap root element: {root_tag}"

    url_count = 0
    latest_dt: datetime | None = None
    latest_raw: str | None = None
    locs: list[str] = []

    for child in root:
        if _local_tag(child.tag) != entry_tag:
            continue
        has_loc = False
        for field in child:
            field_tag = _local_tag(field.tag)
            text = (field.text or "").strip()
            if not text:
                continue
            if field_tag == "loc" and not has_loc:
                url_count += 1
                locs.append(text)
                has_loc = True
            elif field_tag == "lastmod":
                parsed_dt = _parse_lastmod(text)
                if parsed_dt is not None and (latest_dt is None or parsed_dt > latest_dt):
                    latest_dt = parsed_dt
                    latest_raw = text

    return True, sitemap_type, url_count, latest_raw, latest_dt, locs, None


def parse_sitemap_xml(xml_text: str) -> tuple[bool, str | None, int, str | None, str | None]:
    """Safely parse a sitemap XML document.

    Returns (sitemap_valid, sitemap_type, url_count, latest_lastmod, error).
    """
    valid, sitemap_type, url_count, latest_raw, _, _, error = _parse_sitemap_xml_details(xml_text)
    return valid, sitemap_type, url_count, latest_raw, error


def extract_feeds(html: str, final_url: str) -> list[FeedLink]:
    head = BeautifulSoup(html, "html.parser").head
    if head is None:
        return []

    feeds: list[FeedLink] = []
    seen_urls: set[str] = set()
    for link in head.find_all("link"):
        raw_rel = link.get("rel")
        if isinstance(raw_rel, str):
            rel_tokens = {token.lower() for token in raw_rel.split()}
        elif isinstance(raw_rel, list):
            rel_tokens = {str(token).lower() for token in raw_rel}
        else:
            continue
        if "alternate" not in rel_tokens:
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

    return feeds


def extract_markdown_alternates(html: str, final_url: str) -> list[MarkdownAlternateLink]:
    head = BeautifulSoup(html, "html.parser").head
    if head is None:
        return []

    links: list[MarkdownAlternateLink] = []
    seen_urls: set[str] = set()
    for link in head.find_all("link"):
        rel_tokens = _rel_tokens(link.get("rel"))
        if "alternate" not in rel_tokens:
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
        links.append(MarkdownAlternateLink(url=resolved_url, type=media_type, title=title))

    return links


def _has_vary_accept(headers: httpx.Headers | Mapping[str, str] | None) -> bool:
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


async def check_markdown_delivery(
    client: httpx.AsyncClient,
    final_url: str,
    raw_html: str,
    *,
    content_structure: ContentStructureReport | None = None,
    html_headings: Sequence[tuple[int, str]] | None = None,
    config: Settings | None = None,
) -> MarkdownDeliveryReport:
    alternate_links = extract_markdown_alternates(raw_html, final_url)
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
            alternate_links=alternate_links,
            passed=False,
            error=str(exc),
        )
    except httpx.HTTPStatusError as exc:
        return MarkdownDeliveryReport(
            probed_url=final_url,
            status_code=int(exc.response.status_code),
            alternate_links=alternate_links,
            passed=False,
            error=f"HTTP {exc.response.status_code}",
        )
    except httpx.HTTPError as exc:
        return MarkdownDeliveryReport(
            probed_url=final_url,
            alternate_links=alternate_links,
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

        cs = content_structure
        headings = html_headings
        if cs is None and raw_html:
            snapshot = build_dom_snapshot(raw_html)
            cs = analyze_content_structure(snapshot, config=config)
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

    passed = valid_markdown and vary_accept and (parity is None or parity.passed)
    return MarkdownDeliveryReport(
        probed_url=probed_final_url,
        status_code=status_code,
        content_type=media_type,
        serves_markdown=serves_markdown,
        valid_markdown=valid_markdown,
        vary_accept=vary_accept,
        markdown_tokens=markdown_tokens,
        byte_length=byte_length,
        truncated=truncated,
        alternate_links=alternate_links,
        parity=parity,
        passed=passed,
        issues=issues,
    )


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


async def _probe_feed(client: httpx.AsyncClient, feed: FeedLink) -> FeedLink:
    try:
        current_url = feed.url
        await validate_public_url(current_url)

        async def _send_with_redirects(method: Literal["HEAD", "GET"]) -> httpx.Response:
            nonlocal current_url
            redirects = 0
            while True:
                if method == "HEAD":
                    resp = await client.head(current_url, follow_redirects=False)
                else:
                    async with client.stream("GET", current_url, follow_redirects=False) as stream_resp:
                        resp = stream_resp
                if not resp.is_redirect:
                    return resp
                location = resp.headers.get("location")
                if not location:
                    return resp
                redirects += 1
                if redirects > MAX_SITEMAP_REDIRECTS:
                    raise httpx.TooManyRedirects("Exceeded maximum feed redirects", request=resp.request)
                next_url = urljoin(str(resp.url), location)
                await validate_public_url(next_url)
                current_url = next_url

        response = await _send_with_redirects("HEAD")
        if response.status_code in (405, 501):
            response = await _send_with_redirects("GET")

        status_code = int(response.status_code)
        content_type = _normalize_media_type(response.headers.get("content-type"))
        reachable = 200 <= status_code < 300
        error = None if reachable else f"HTTP {status_code}"
        return feed.model_copy(
            update={
                "reachable": reachable,
                "status_code": status_code,
                "content_type": content_type,
                "error": error,
            }
        )
    except ValueError as exc:
        return feed.model_copy(update={"reachable": False, "error": str(exc)})
    except (httpx.HTTPError, asyncio.TimeoutError) as exc:
        return feed.model_copy(update={"reachable": False, "error": str(exc) or "Request failed"})


async def _probe_feeds(
    client: httpx.AsyncClient,
    feeds: list[FeedLink],
    *,
    max_feeds: int,
) -> list[FeedLink]:
    if not feeds or max_feeds <= 0:
        return feeds
    to_probe = feeds[:max_feeds]
    remaining = feeds[max_feeds:]
    probed = list(await asyncio.gather(*(_probe_feed(client, feed) for feed in to_probe)))
    return [*probed, *remaining]


async def _fetch_and_parse_sitemap(
    client: httpx.AsyncClient,
    sitemap_url: str,
) -> tuple[
    str,
    bool,
    bool,
    Literal["urlset", "sitemapindex"] | None,
    int,
    str | None,
    datetime | None,
    list[str],
    str | None,
]:
    try:
        await validate_public_url(sitemap_url)
        response, xml_text, _, _ = await _get_text(client, sitemap_url, validate_redirects=True)
        final_sitemap_url = str(response.url)
        if final_sitemap_url != sitemap_url:
            await validate_public_url(final_sitemap_url)
    except ValueError as exc:
        return sitemap_url, False, False, None, 0, None, None, [], str(exc)
    except httpx.HTTPStatusError as exc:
        return sitemap_url, False, False, None, 0, None, None, [], f"HTTP {exc.response.status_code}"
    except httpx.HTTPError as exc:
        return sitemap_url, False, False, None, 0, None, None, [], str(exc)

    valid, sitemap_type, url_count, latest_raw, latest_dt, locs, parse_error = _parse_sitemap_xml_details(xml_text)
    return final_sitemap_url, True, valid, sitemap_type, url_count, latest_raw, latest_dt, locs, parse_error


async def check_discovery(
    client: httpx.AsyncClient,
    root: str,
    final_url: str,
    raw_html: str,
    declared_sitemaps: list[str],
    response_headers: httpx.Headers | Mapping[str, str] | None = None,
    *,
    config: Settings | None = None,
) -> DiscoveryReport:
    cfg = config if config is not None else settings
    extracted_feeds = extract_feeds(raw_html, final_url)
    markdown_alternates = extract_markdown_alternates(raw_html, final_url)
    vary_accept = _has_vary_accept(response_headers)

    feeds = await _probe_feeds(client, extracted_feeds, max_feeds=cfg.max_feeds_to_check)
    reachable_feed_count = sum(1 for feed in feeds if feed.reachable is True)

    issues: list[str] = []
    for feed in feeds:
        if feed.reachable is False:
            detail = feed.error or (f"HTTP {feed.status_code}" if feed.status_code is not None else "unreachable")
            issues.append(f"Feed '{feed.url}' is unreachable ({detail}).")

    if declared_sitemaps:
        deduped_sitemaps: list[str] = []
        for entry in declared_sitemaps:
            resolved = urljoin(root, entry)
            if resolved not in deduped_sitemaps:
                deduped_sitemaps.append(resolved)
        sitemap_source: Literal["robots", "default"] = "robots"
    else:
        deduped_sitemaps = [urljoin(root, "sitemap.xml")]
        sitemap_source = "default"

    capped = len(deduped_sitemaps) > cfg.max_sitemaps_to_check
    top_candidates = deduped_sitemaps[: cfg.max_sitemaps_to_check]
    primary_sitemap_url = top_candidates[0]
    normalized_final_url = _normalize_url_for_comparison(final_url)

    sitemaps_checked = 0
    sitemap_found = False
    sitemap_valid = False
    primary_sitemap_type: Literal["urlset", "sitemapindex"] | None = None
    urlset_url_count = 0
    fallback_index_count = 0
    latest_dt: datetime | None = None
    latest_lastmod: str | None = None
    first_error: str | None = None
    matched_final_url = False
    inspected_any_urlset = False
    incomplete_search = capped

    visited_sitemaps: set[str] = set()
    child_candidates: list[str] = []

    for candidate in top_candidates:
        if candidate in visited_sitemaps:
            continue
        visited_sitemaps.add(candidate)
        sitemaps_checked += 1
        (
            resolved_url,
            found,
            valid,
            s_type,
            count,
            lastmod_raw,
            lastmod_dt,
            locs,
            err,
        ) = await _fetch_and_parse_sitemap(client, candidate)
        visited_sitemaps.add(resolved_url)

        if found:
            sitemap_found = True
        if err:
            if first_error is None:
                first_error = err
            issues.append(f"Sitemap '{candidate}' error: {err}")
            incomplete_search = True
            continue
        if valid:
            if not sitemap_valid:
                primary_sitemap_url = resolved_url
                primary_sitemap_type = s_type
            sitemap_valid = True
            if lastmod_dt is not None and (latest_dt is None or lastmod_dt > latest_dt):
                latest_dt = lastmod_dt
                latest_lastmod = lastmod_raw
            elif latest_lastmod is None and lastmod_raw is not None:
                latest_lastmod = lastmod_raw

            if s_type == "urlset":
                inspected_any_urlset = True
                urlset_url_count += count
                if not matched_final_url:
                    for loc in locs:
                        if _normalize_url_for_comparison(loc) == normalized_final_url:
                            matched_final_url = True
                            break
            elif s_type == "sitemapindex":
                fallback_index_count += count
                for child_loc in locs:
                    resolved_child = urljoin(resolved_url, child_loc)
                    if resolved_child not in visited_sitemaps and resolved_child not in child_candidates:
                        child_candidates.append(resolved_child)

    if child_candidates and not matched_final_url:
        prioritized_children = [
            url
            for _, url in sorted(
                enumerate(child_candidates),
                key=lambda pair: _child_sitemap_priority(pair[1], final_url, pair[0]),
            )
        ]
        if len(prioritized_children) > cfg.max_sitemap_index_children:
            incomplete_search = True
        children_to_check = prioritized_children[: cfg.max_sitemap_index_children]

        for child_url in children_to_check:
            if matched_final_url:
                break
            if child_url in visited_sitemaps:
                continue
            visited_sitemaps.add(child_url)
            sitemaps_checked += 1
            (
                resolved_child_url,
                found,
                valid,
                s_type,
                count,
                lastmod_raw,
                lastmod_dt,
                locs,
                err,
            ) = await _fetch_and_parse_sitemap(client, child_url)
            visited_sitemaps.add(resolved_child_url)

            if err:
                issues.append(f"Child sitemap '{child_url}' error: {err}")
                incomplete_search = True
                continue
            if valid:
                if lastmod_dt is not None and (latest_dt is None or lastmod_dt > latest_dt):
                    latest_dt = lastmod_dt
                    latest_lastmod = lastmod_raw
                elif latest_lastmod is None and lastmod_raw is not None:
                    latest_lastmod = lastmod_raw

                if s_type == "urlset":
                    inspected_any_urlset = True
                    urlset_url_count += count
                    for loc in locs:
                        if _normalize_url_for_comparison(loc) == normalized_final_url:
                            matched_final_url = True
                            break
                elif s_type == "sitemapindex":
                    # Nested sitemapindex is not recursively crawled beyond one level
                    incomplete_search = True

    if matched_final_url:
        final_url_in_sitemap: bool | None = True
    elif incomplete_search or not inspected_any_urlset:
        final_url_in_sitemap = None
    else:
        final_url_in_sitemap = False
        issues.append(f"Audited URL ({final_url}) was not found in inspected sitemaps.")

    total_url_count = urlset_url_count if urlset_url_count > 0 else fallback_index_count
    passed = sitemap_valid and total_url_count > 0
    return DiscoveryReport(
        sitemap_url=primary_sitemap_url,
        sitemap_source=sitemap_source,
        sitemap_found=sitemap_found,
        sitemap_valid=sitemap_valid,
        sitemap_type=primary_sitemap_type,
        url_count=total_url_count,
        latest_lastmod=latest_lastmod,
        sitemaps_checked=sitemaps_checked,
        final_url_in_sitemap=final_url_in_sitemap,
        feeds=feeds,
        reachable_feed_count=reachable_feed_count,
        markdown_alternates=markdown_alternates,
        vary_accept=vary_accept,
        passed=passed,
        issues=issues,
        error=None if sitemap_valid else first_error,
    )


def _merge_waf_barriers(existing: list[WafBarrier], incoming: Iterable[WafBarrier]) -> None:
    for barrier in incoming:
        if barrier not in existing:
            existing.append(barrier)


async def _fetch_with_redirect_control(
    client: httpx.AsyncClient,
    url: str,
    *,
    max_redirects: int | None = None,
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
            if response.status_code >= 400 and not waf_barriers:
                raise
            final_url = hop_url
            break

        hop_url = str(response.url) if getattr(response, "url", None) is not None else current_url
        detected = detect_waf_barriers(response, raw_html)
        _merge_waf_barriers(waf_barriers, detected)
        final_url = hop_url
        break

    waf_detected = bool(waf_barriers)
    crawl_access = CrawlAccessReport(
        initial_url=url,
        final_url=final_url,
        final_status_code=int(getattr(response, "status_code", 200)),
        redirect_count=len(redirect_hops),
        redirect_hops=redirect_hops,
        redirect_loop=redirect_loop,
        max_hops_exceeded=max_hops_exceeded,
        waf_detected=waf_detected,
        waf_barriers=waf_barriers,
        passed=not redirect_loop and not max_hops_exceeded and not waf_detected,
        error=access_error,
    )
    return response, raw_html, hop_responses, crawl_access


async def run_audit(url: str, *, include_deep_verification: bool = False) -> AuditResponse:
    audit_start = time.monotonic()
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
        waf_barriers = list(crawl_access.waf_barriers)
        final_url = crawl_access.final_url
        root = _site_root(final_url)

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
                    raw_html,
                    **robots_kwargs,
                )
            else:
                robots_report = await check_robots(
                    client,
                    final_url,
                    raw_response.headers,
                    raw_html,
                    **robots_kwargs,
                )
                robots_text = None
            discovery_report = await check_discovery(
                client,
                root,
                final_url,
                raw_html,
                robots_report.sitemaps,
                response_headers=raw_response.headers,
            )
            return robots_report, discovery_report, robots_text

        raw_snapshot = build_dom_snapshot(raw_html)
        content_structure = analyze_content_structure(raw_snapshot)
        robots_discovery_task = _robots_and_discovery()
        llms_tasks = [check_llms_file(client, urljoin(root, name)) for name in ("llms.txt", "llms-full.txt")]
        javascript_task = check_javascript(final_url, raw_html, raw_snapshot=raw_snapshot)
        tdmrep_task = fetch_tdmrep_file(client, root, final_url)
        markdown_task = check_markdown_delivery(
            client,
            final_url,
            raw_html,
            content_structure=content_structure,
            html_headings=raw_snapshot.primary_headings,
        )
        (
            (robots, discovery, robots_text),
            llms_txt,
            llms_full_txt,
            (javascript, rendered_html),
            tdmrep_file,
            markdown_delivery,
        ) = await asyncio.gather(
            robots_discovery_task,
            *llms_tasks,
            javascript_task,
            tdmrep_task,
            markdown_task,
        )

        ai_policy = build_ai_policy_report(
            final_url=final_url,
            response_headers=raw_response.headers,
            html=raw_html,
            robots_text=robots_text,
            robots_report=robots,
            tdmrep_file=tdmrep_file,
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
                    if av.parity is not None:
                        md_parity = av.parity
                        break
            markdown_delivery = markdown_delivery.model_copy(
                update={
                    "parity": md_parity,
                    "alternate_verifications": alternate_verifications,
                    "deep_verification_performed": True,
                    "issues": md_issues,
                }
            )

    llms_files = [llms_txt, llms_full_txt]
    schema_report, provenance_report = _analyze_page_metadata(
        raw_html,
        base_url=final_url,
        headers=raw_response.headers,
        rendered_html=rendered_html,
    )
    return AuditResponse(
        requested_url=url,
        final_url=final_url,
        robots=robots,
        crawl_access=crawl_access,
        llms=LLMsReport(passed=any(item.valid_markdown for item in llms_files), files=llms_files),
        javascript=javascript,
        schema=schema_report,
        content_structure=content_structure,
        provenance=provenance_report,
        discovery=discovery,
        ai_policy=ai_policy,
        markdown_delivery=markdown_delivery,
    )
