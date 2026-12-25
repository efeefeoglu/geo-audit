import asyncio
import json
import re
from collections.abc import Iterable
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
    RobotsReport,
    SchemaReport,
)
from .security import validate_public_url

AI_AGENTS = ("OAI-SearchBot", "PerplexityBot", "ClaudeBot", "GPTBot", "ChatGPT-User")
KEY_ENTITIES = ("Organization", "WebSite", "Article", "Product")
ALLOWED_LLMS_MEDIA_TYPES = frozenset(
    {"text/plain", "text/markdown", "text/x-markdown", "application/octet-stream"}
)
HTML_MEDIA_TYPES = frozenset({"text/html", "application/xhtml+xml"})
HTML_BODY_PREFIX_RE = re.compile(
    r"^\s*(?:<!doctype\s+html\b|<html\b|<head\b|<body\b|<h1\b|<div\b|<section\b|<main\b|<meta\b|<title\b)",
    re.IGNORECASE,
)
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


async def _get_text(client: httpx.AsyncClient, url: str) -> tuple[httpx.Response, str, int, bool]:
    response = await client.get(url)
    response.raise_for_status()
    raw_content = response.content
    byte_length = len(raw_content)
    truncated = byte_length > settings.max_response_bytes
    content = raw_content[: settings.max_response_bytes]
    return response, content.decode(response.encoding or "utf-8", errors="replace"), byte_length, truncated


async def check_robots(client: httpx.AsyncClient, root: str) -> RobotsReport:
    url = urljoin(root, "robots.txt")
    try:
        _, text, _, _ = await _get_text(client, url)
        parser = RobotFileParser()
        parser.set_url(url)
        parser.parse(text.splitlines())
        agents = [
            AgentRule(agent=agent, status="allowed" if parser.can_fetch(agent, root) else "blocked")
            for agent in AI_AGENTS
        ]
        return RobotsReport(url=url, found=True, passed=all(a.status == "allowed" for a in agents), agents=agents)
    except httpx.HTTPStatusError as exc:
        if exc.response.status_code == 404:
            agents = [AgentRule(agent=agent, status="allowed") for agent in AI_AGENTS]
            return RobotsReport(url=url, found=False, passed=True, agents=agents)
        return RobotsReport(url=url, found=False, passed=False, agents=[AgentRule(agent=a, status="unknown") for a in AI_AGENTS], error=f"HTTP {exc.response.status_code}")
    except httpx.HTTPError as exc:
        return RobotsReport(url=url, found=False, passed=False, agents=[AgentRule(agent=a, status="unknown") for a in AI_AGENTS], error=str(exc))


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
        response, text, byte_length, truncated = await _get_text(client, url)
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
        raw_response, raw_html, _, _ = await _get_text(client, url)
        final_url = str(raw_response.url)
        await validate_public_url(final_url)
        root = _site_root(final_url)
        robots_task = check_robots(client, root)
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
