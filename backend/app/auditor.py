import asyncio
import json
import re
from collections.abc import Iterable, Mapping
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Literal
from urllib.parse import urljoin, urlsplit, urlunsplit
from urllib.robotparser import RobotFileParser

import httpx
from bs4 import BeautifulSoup
from markdown_it import MarkdownIt
from playwright.async_api import Error as PlaywrightError
from playwright.async_api import TimeoutError as PlaywrightTimeoutError
from playwright.async_api import async_playwright

from .config import settings
from .models import (
    AgentRule,
    AuditResponse,
    JavaScriptReport,
    LLMsFileReport,
    LLMsReport,
    PageDirective,
    ProvenanceReport,
    RobotsReport,
    SchemaReport,
)
from .security import validate_public_url

AI_AGENT_CATEGORIES: dict[str, Literal["search", "training"]] = {
    "OAI-SearchBot": "search",
    "ChatGPT-User": "search",
    "PerplexityBot": "search",
    "Perplexity-User": "search",
    "Claude-SearchBot": "search",
    "Claude-User": "search",
    "Amazonbot": "search",
    "GPTBot": "training",
    "ClaudeBot": "training",
    "Google-Extended": "training",
    "Applebot-Extended": "training",
    "Meta-ExternalAgent": "training",
    "CCBot": "training",
}
AI_AGENTS = tuple(AI_AGENT_CATEGORIES)
_AI_AGENT_CATEGORY_BY_LOWER = {name.lower(): category for name, category in AI_AGENT_CATEGORIES.items()}
_EXTRA_ROBOT_META_NAMES = frozenset({"googlebot", "bingbot", "applebot", "duckduckbot", "slurp", "yandex", "baiduspider"})
TRACKED_PAGE_DIRECTIVES = frozenset({"noindex", "noai", "noimageai", "nosnippet", "none"})
BLOCKING_SEARCH_DIRECTIVES = frozenset({"noindex", "noai", "none"})
BLOCKING_TRAINING_DIRECTIVES = frozenset({"noindex", "noai", "noimageai", "none"})
_DIRECTIVE_PARAM_PREFIXES = frozenset({"max-snippet", "max-image-preview", "max-video-preview", "unavailable_after"})
KEY_ENTITIES = ("Organization", "WebSite", "Article", "Product", "Person")
RENDERING_UNAVAILABLE_MESSAGE = (
    "Browser rendering is unavailable in this deployment; "
    "JavaScript reliance could not be evaluated."
)
_ISO_DATE_ONLY_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_ISO_DATE_PREFIX_RE = re.compile(r"^\d{4}-\d{2}-\d{2}(?:[T\s].*)?$")


def _site_root(url: str) -> str:
    parts = urlsplit(url)
    return urlunsplit((parts.scheme, parts.netloc, "/", "", ""))


def _body_word_count(html: str) -> int:
    body = BeautifulSoup(html, "html.parser").body
    return len(re.findall(r"\b[\w'-]+\b", body.get_text(" ", strip=True) if body else ""))


async def _get_text(client: httpx.AsyncClient, url: str) -> tuple[httpx.Response, str]:
    response = await client.get(url)
    response.raise_for_status()
    content = response.content[: settings.max_response_bytes]
    return response, content.decode(response.encoding or "utf-8", errors="replace")


def _extract_x_robots_headers(response_headers: httpx.Headers | Mapping[str, str] | None) -> list[str]:
    if not response_headers:
        return []
    if hasattr(response_headers, "get_list"):
        return list(response_headers.get_list("x-robots-tag"))
    return [value for key, value in response_headers.items() if key.lower() == "x-robots-tag"]


def _parse_page_directives(
    response_headers: httpx.Headers | Mapping[str, str] | None = None,
    html: str = "",
) -> list[PageDirective]:
    directives: list[PageDirective] = []
    seen: set[tuple[str, str, str | None]] = set()

    def _add(source: Literal["x-robots-tag", "meta"], directive: str, target: str | None) -> None:
        normalized_dir = directive.strip().lower()
        if normalized_dir not in TRACKED_PAGE_DIRECTIVES:
            return
        normalized_target = target.strip() if target else None
        if normalized_target and normalized_target.lower() in {"*", "all", "robots"}:
            normalized_target = None
        key = (source, normalized_dir, normalized_target)
        if key not in seen:
            seen.add(key)
            directives.append(PageDirective(source=source, directive=normalized_dir, target=normalized_target))

    for header_value in _extract_x_robots_headers(response_headers):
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
                _add("x-robots-tag", token, current_target)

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
) -> tuple[bool, bool, bool]:
    search_allowed = all(agent.status == "allowed" for agent in agents if agent.category == "search")
    training_allowed = all(agent.status == "allowed" for agent in agents if agent.category == "training")
    search_passed = search_allowed and not _has_blocking_directive(directives, "search")
    training_passed = training_allowed and not _has_blocking_directive(directives, "training")
    return search_passed, search_passed, training_passed


async def check_robots(
    client: httpx.AsyncClient,
    target_url: str,
    response_headers: httpx.Headers | Mapping[str, str] | None = None,
    html: str = "",
) -> RobotsReport:
    root = _site_root(target_url)
    url = urljoin(root, "robots.txt")
    page_directives = _parse_page_directives(response_headers, html)
    try:
        _, text = await _get_text(client, url)
        parser = RobotFileParser()
        parser.set_url(url)
        parser.parse(text.splitlines())
        agents = [
            AgentRule(
                agent=agent,
                status="allowed" if parser.can_fetch(agent, target_url) else "blocked",
                category=AI_AGENT_CATEGORIES[agent],
            )
            for agent in AI_AGENTS
        ]
        passed, search_passed, training_passed = _evaluate_robots_pass(agents, page_directives)
        return RobotsReport(
            url=url,
            found=True,
            passed=passed,
            agents=agents,
            evaluated_url=target_url,
            search_passed=search_passed,
            training_passed=training_passed,
            page_directives=page_directives,
        )
    except httpx.HTTPStatusError as exc:
        if exc.response.status_code == 404:
            agents = [
                AgentRule(agent=agent, status="allowed", category=AI_AGENT_CATEGORIES[agent])
                for agent in AI_AGENTS
            ]
            passed, search_passed, training_passed = _evaluate_robots_pass(agents, page_directives)
            return RobotsReport(
                url=url,
                found=False,
                passed=passed,
                agents=agents,
                evaluated_url=target_url,
                search_passed=search_passed,
                training_passed=training_passed,
                page_directives=page_directives,
            )
        agents = [
            AgentRule(agent=agent, status="unknown", category=AI_AGENT_CATEGORIES[agent])
            for agent in AI_AGENTS
        ]
        return RobotsReport(
            url=url,
            found=False,
            passed=False,
            agents=agents,
            evaluated_url=target_url,
            search_passed=False,
            training_passed=False,
            page_directives=page_directives,
            error=f"HTTP {exc.response.status_code}",
        )
    except httpx.HTTPError as exc:
        agents = [
            AgentRule(agent=agent, status="unknown", category=AI_AGENT_CATEGORIES[agent])
            for agent in AI_AGENTS
        ]
        return RobotsReport(
            url=url,
            found=False,
            passed=False,
            agents=agents,
            evaluated_url=target_url,
            search_passed=False,
            training_passed=False,
            page_directives=page_directives,
            error=str(exc),
        )


async def check_llms_file(client: httpx.AsyncClient, url: str) -> LLMsFileReport:
    try:
        _, text = await _get_text(client, url)
        tokens = MarkdownIt().parse(text)
        has_h1 = any(token.type == "heading_open" and token.tag == "h1" for token in tokens)
        return LLMsFileReport(url=url, found=True, valid_markdown=has_h1, has_h1=has_h1)
    except httpx.HTTPStatusError as exc:
        return LLMsFileReport(url=url, found=False, valid_markdown=False, has_h1=False, error=f"HTTP {exc.response.status_code}")
    except httpx.HTTPError as exc:
        return LLMsFileReport(url=url, found=False, valid_markdown=False, has_h1=False, error=str(exc))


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


def _collect_id_names(value: object, id_names: dict[str, list[str]]) -> None:
    if isinstance(value, dict):
        node_id = value.get("@id")
        node_name = value.get("name")
        if isinstance(node_id, str) and node_id.strip():
            names = id_names.setdefault(node_id.strip(), [])
            if isinstance(node_name, str):
                _append_unique(names, node_name)
            elif isinstance(node_name, list):
                for item in node_name:
                    if isinstance(item, str):
                        _append_unique(names, item)
        for child in value.values():
            _collect_id_names(child, id_names)
    elif isinstance(value, list):
        for child in value:
            _collect_id_names(child, id_names)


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
            _walk_jsonld(child, id_names, types, authors, publishers, same_as, entity_ids, dates)
    elif isinstance(value, list):
        for child in value:
            _walk_jsonld(child, id_names, types, authors, publishers, same_as, entity_ids, dates)


def _analyze_page_metadata(
    html: str,
    base_url: str = "",
    headers: Mapping[str, str] | None = None,
) -> tuple[SchemaReport, ProvenanceReport]:
    soup = BeautifulSoup(html, "html.parser")
    types: set[str] = set()
    script_count = 0
    invalid = 0

    canonical_url: str | None = None
    jsonld_authors: list[str] = []
    html_authors: list[str] = []
    publishers: list[str] = []
    same_as: list[str] = []
    entity_ids: list[str] = []
    jsonld_dates: dict[str, str | None] = {"published": None, "modified": None}
    meta_published_date: str | None = None
    meta_modified_date: str | None = None
    time_date: str | None = None

    for tag in soup.find_all(["link", "meta", "a", "time", "script"]):
        name = tag.name
        if name == "link":
            if canonical_url is None and "canonical" in _rel_tokens(tag.get("rel")):
                canonical_url = _normalize_http_url(tag.get("href"), base_url=base_url)
        elif name == "meta":
            meta_name = (tag.get("name") or "").strip().lower()
            meta_prop = (tag.get("property") or "").strip().lower()
            content = tag.get("content")
            if meta_name == "author" and isinstance(content, str):
                _append_unique(html_authors, content)
            if meta_published_date is None and (meta_prop == "article:published_time" or meta_name == "article:published_time"):
                meta_published_date = _parse_iso_date(content)
            if meta_modified_date is None and (meta_prop == "article:modified_time" or meta_name == "article:modified_time"):
                meta_modified_date = _parse_iso_date(content)
        elif name == "a":
            if "author" in _rel_tokens(tag.get("rel")):
                _append_unique(html_authors, tag.get_text(" ", strip=True))
        elif name == "time":
            if time_date is None:
                time_date = _parse_iso_date(tag.get("datetime"))
        elif name == "script":
            script_type = tag.get("type")
            if isinstance(script_type, str) and script_type.split(";", 1)[0].strip().lower() == "application/ld+json":
                script_count += 1
                try:
                    parsed = json.loads(tag.string or tag.get_text())
                except (json.JSONDecodeError, TypeError):
                    invalid += 1
                    continue
                id_names: dict[str, list[str]] = {}
                _collect_id_names(parsed, id_names)
                _walk_jsonld(parsed, id_names, types, jsonld_authors, publishers, same_as, entity_ids, jsonld_dates)

    authors: list[str] = []
    for author in (*jsonld_authors, *html_authors):
        _append_unique(authors, author)

    published_date = jsonld_dates["published"] or meta_published_date or time_date
    modified_date = jsonld_dates["modified"] or meta_modified_date
    last_modified = _parse_http_date(_get_header(headers, "last-modified"))

    passed = bool(
        canonical_url
        and (authors or publishers)
        and (published_date or modified_date or last_modified)
    )

    schema_report = SchemaReport(
        script_count=script_count,
        types=sorted(types),
        key_entities={entity: entity in types for entity in KEY_ENTITIES},
        invalid_script_count=invalid,
    )
    provenance_report = ProvenanceReport(
        passed=passed,
        canonical_url=canonical_url,
        authors=authors,
        publishers=publishers,
        published_date=published_date,
        modified_date=modified_date,
        last_modified=last_modified,
        same_as=same_as,
        entity_ids=entity_ids,
    )
    return schema_report, provenance_report


def extract_schema(html: str) -> SchemaReport:
    schema_report, _ = _analyze_page_metadata(html)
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


async def check_javascript(url: str, raw_html: str) -> JavaScriptReport:
    """Compare raw and rendered content without failing the entire audit.

    Browser binaries are not available in every serverless runtime. The other
    audit checks remain useful in that environment, so return an explicit
    partial result instead of allowing Playwright's launch error to become an
    opaque HTTP 500 response.
    """
    raw_words = _body_word_count(raw_html)
    try:
        rendered_html = await render_html(url)
    except (PlaywrightError, RuntimeError, OSError):
        return JavaScriptReport(
            raw_word_count=raw_words,
            rendered_word_count=None,
            raw_to_rendered_ratio=None,
            js_reliant=None,
            rendering_available=False,
            error=RENDERING_UNAVAILABLE_MESSAGE,
        )

    rendered_words = _body_word_count(rendered_html)
    ratio = raw_words / rendered_words if rendered_words else 1.0
    return JavaScriptReport(
        raw_word_count=raw_words,
        rendered_word_count=rendered_words,
        raw_to_rendered_ratio=round(ratio, 3),
        js_reliant=rendered_words > 0 and ratio < 0.2,
    )


async def run_audit(url: str) -> AuditResponse:
    await validate_public_url(url)
    timeout = httpx.Timeout(settings.request_timeout_seconds)
    async with httpx.AsyncClient(timeout=timeout, follow_redirects=True, headers={"User-Agent": settings.user_agent}) as client:
        raw_response, raw_html = await _get_text(client, url)
        final_url = str(raw_response.url)
        await validate_public_url(final_url)
        root = _site_root(final_url)
        robots_task = check_robots(client, final_url, raw_response.headers, raw_html)
        llms_tasks = [check_llms_file(client, urljoin(root, name)) for name in ("llms.txt", "llms-full.txt")]
        javascript_task = check_javascript(final_url, raw_html)
        robots, *rest = await asyncio.gather(robots_task, *llms_tasks, javascript_task)

    llms_files = rest[:-1]
    javascript = rest[-1]
    schema_report, provenance_report = _analyze_page_metadata(
        raw_html,
        base_url=final_url,
        headers=raw_response.headers,
    )
    return AuditResponse(
        requested_url=url,
        final_url=final_url,
        robots=robots,
        llms=LLMsReport(passed=any(item.valid_markdown for item in llms_files), files=llms_files),
        javascript=javascript,
        schema=schema_report,
        provenance=provenance_report,
    )
