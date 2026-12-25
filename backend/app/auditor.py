import asyncio
import json
import re
import xml.etree.ElementTree as ET
from collections.abc import Iterable
from datetime import datetime, timezone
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
    DiscoveryReport,
    FeedLink,
    JavaScriptReport,
    LLMsFileReport,
    LLMsReport,
    RobotsReport,
    SchemaReport,
)
from .security import validate_public_url

AI_AGENTS = ("OAI-SearchBot", "PerplexityBot", "ClaudeBot", "GPTBot", "ChatGPT-User")
KEY_ENTITIES = ("Organization", "WebSite", "Article", "Product")
FEED_MEDIA_TYPES = frozenset({"application/rss+xml", "application/atom+xml", "application/feed+json"})
MAX_SITEMAP_REDIRECTS = 5
UNSAFE_XML_PATTERN = re.compile(r"<!\s*(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)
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


async def _get_text(
    client: httpx.AsyncClient,
    url: str,
    *,
    validate_redirects: bool = False,
) -> tuple[httpx.Response, str]:
    if not validate_redirects:
        response = await client.get(url)
    else:
        current_url = url
        response = await client.get(current_url, follow_redirects=False)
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
            response = await client.get(current_url, follow_redirects=False)

    response.raise_for_status()
    content = response.content[: settings.max_response_bytes]
    return response, content.decode(response.encoding or "utf-8", errors="replace")


async def check_robots(client: httpx.AsyncClient, root: str) -> RobotsReport:
    url = urljoin(root, "robots.txt")
    try:
        _, text = await _get_text(client, url)
        parser = RobotFileParser()
        parser.set_url(url)
        parser.parse(text.splitlines())
        agents = [
            AgentRule(agent=agent, status="allowed" if parser.can_fetch(agent, root) else "blocked")
            for agent in AI_AGENTS
        ]
        sitemaps = [entry.strip() for entry in (parser.site_maps() or []) if entry and entry.strip()]
        return RobotsReport(
            url=url,
            found=True,
            passed=all(a.status == "allowed" for a in agents),
            agents=agents,
            sitemaps=sitemaps,
        )
    except httpx.HTTPStatusError as exc:
        if exc.response.status_code == 404:
            agents = [AgentRule(agent=agent, status="allowed") for agent in AI_AGENTS]
            return RobotsReport(url=url, found=False, passed=True, agents=agents)
        return RobotsReport(url=url, found=False, passed=False, agents=[AgentRule(agent=a, status="unknown") for a in AI_AGENTS], error=f"HTTP {exc.response.status_code}")
    except httpx.HTTPError as exc:
        return RobotsReport(url=url, found=False, passed=False, agents=[AgentRule(agent=a, status="unknown") for a in AI_AGENTS], error=str(exc))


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


def parse_sitemap_xml(xml_text: str) -> tuple[bool, str | None, int, str | None, str | None]:
    """Safely parse a sitemap XML document.

    Returns (sitemap_valid, sitemap_type, url_count, latest_lastmod, error).
    """
    cleaned = xml_text.lstrip("\ufeff").strip()
    if not cleaned:
        return False, None, 0, None, "Sitemap XML is empty"
    if UNSAFE_XML_PATTERN.search(cleaned):
        return False, None, 0, None, "XML DTD and entity declarations are not allowed"

    try:
        root = ET.fromstring(cleaned)
    except ET.ParseError as exc:
        return False, None, 0, None, f"Malformed XML: {exc}"

    root_tag = _local_tag(root.tag)
    if root_tag == "urlset":
        entry_tag = "url"
    elif root_tag == "sitemapindex":
        entry_tag = "sitemap"
    else:
        return False, None, 0, None, f"Unsupported sitemap root element: {root_tag}"

    url_count = 0
    latest_dt: datetime | None = None
    latest_raw: str | None = None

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
                has_loc = True
            elif field_tag == "lastmod":
                parsed_dt = _parse_lastmod(text)
                if parsed_dt is not None and (latest_dt is None or parsed_dt > latest_dt):
                    latest_dt = parsed_dt
                    latest_raw = text

    return True, root_tag, url_count, latest_raw, None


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


async def check_discovery(
    client: httpx.AsyncClient,
    root: str,
    final_url: str,
    raw_html: str,
    declared_sitemaps: list[str],
) -> DiscoveryReport:
    feeds = extract_feeds(raw_html, final_url)
    if declared_sitemaps:
        sitemap_url = urljoin(root, declared_sitemaps[0])
        sitemap_source = "robots"
    else:
        sitemap_url = urljoin(root, "sitemap.xml")
        sitemap_source = "default"

    try:
        await validate_public_url(sitemap_url)
        response, xml_text = await _get_text(client, sitemap_url, validate_redirects=True)
        final_sitemap_url = str(response.url)
        if final_sitemap_url != sitemap_url:
            await validate_public_url(final_sitemap_url)
    except ValueError as exc:
        return DiscoveryReport(
            sitemap_url=sitemap_url,
            sitemap_source=sitemap_source,
            sitemap_found=False,
            sitemap_valid=False,
            feeds=feeds,
            passed=False,
            error=str(exc),
        )
    except httpx.HTTPStatusError as exc:
        return DiscoveryReport(
            sitemap_url=sitemap_url,
            sitemap_source=sitemap_source,
            sitemap_found=False,
            sitemap_valid=False,
            feeds=feeds,
            passed=False,
            error=f"HTTP {exc.response.status_code}",
        )
    except httpx.HTTPError as exc:
        return DiscoveryReport(
            sitemap_url=sitemap_url,
            sitemap_source=sitemap_source,
            sitemap_found=False,
            sitemap_valid=False,
            feeds=feeds,
            passed=False,
            error=str(exc),
        )

    sitemap_valid, sitemap_type, url_count, latest_lastmod, parse_error = parse_sitemap_xml(xml_text)
    passed = sitemap_valid and url_count > 0
    return DiscoveryReport(
        sitemap_url=final_sitemap_url,
        sitemap_source=sitemap_source,
        sitemap_found=True,
        sitemap_valid=sitemap_valid,
        sitemap_type=sitemap_type,
        url_count=url_count,
        latest_lastmod=latest_lastmod,
        feeds=feeds,
        passed=passed,
        error=parse_error,
    )


async def run_audit(url: str) -> AuditResponse:
    await validate_public_url(url)
    timeout = httpx.Timeout(settings.request_timeout_seconds)
    async with httpx.AsyncClient(timeout=timeout, follow_redirects=True, headers={"User-Agent": settings.user_agent}) as client:
        raw_response, raw_html = await _get_text(client, url)
        final_url = str(raw_response.url)
        await validate_public_url(final_url)
        root = _site_root(final_url)

        async def _robots_and_discovery() -> tuple[RobotsReport, DiscoveryReport]:
            robots_report = await check_robots(client, root)
            discovery_report = await check_discovery(client, root, final_url, raw_html, robots_report.sitemaps)
            return robots_report, discovery_report

        robots_discovery_task = _robots_and_discovery()
        llms_tasks = [check_llms_file(client, urljoin(root, name)) for name in ("llms.txt", "llms-full.txt")]
        javascript_task = check_javascript(final_url, raw_html)
        (robots, discovery), *rest = await asyncio.gather(robots_discovery_task, *llms_tasks, javascript_task)

    llms_files = rest[:-1]
    javascript = rest[-1]
    return AuditResponse(
        requested_url=url,
        final_url=final_url,
        robots=robots,
        llms=LLMsReport(passed=any(item.valid_markdown for item in llms_files), files=llms_files),
        javascript=javascript,
        schema=extract_schema(raw_html),
        discovery=discovery,
    )
