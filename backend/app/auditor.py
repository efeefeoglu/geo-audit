import asyncio
import json
import re
from collections.abc import Iterable, Mapping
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
KEY_ENTITIES = ("Organization", "WebSite", "Article", "Product")
RENDERING_UNAVAILABLE_MESSAGE = (
    "Browser rendering is unavailable in this deployment; "
    "JavaScript reliance could not be evaluated."
)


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


def _walk_types(value: object) -> Iterable[str]:
    if isinstance(value, dict):
        item_type = value.get("@type")
        if isinstance(item_type, str):
            yield item_type
        elif isinstance(item_type, list):
            yield from (item for item in item_type if isinstance(item, str))
        for child in value.values():
            yield from _walk_types(child)
    elif isinstance(value, list):
        for child in value:
            yield from _walk_types(child)


def extract_schema(html: str) -> SchemaReport:
    scripts = BeautifulSoup(html, "html.parser").find_all("script", type="application/ld+json")
    types: set[str] = set()
    invalid = 0
    for script in scripts:
        try:
            types.update(_walk_types(json.loads(script.string or script.get_text())))
        except (json.JSONDecodeError, TypeError):
            invalid += 1
    return SchemaReport(script_count=len(scripts), types=sorted(types), key_entities={name: name in types for name in KEY_ENTITIES}, invalid_script_count=invalid)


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
    return AuditResponse(
        requested_url=url,
        final_url=final_url,
        robots=robots,
        llms=LLMsReport(passed=any(item.valid_markdown for item in llms_files), files=llms_files),
        javascript=javascript,
        schema=extract_schema(raw_html),
    )
