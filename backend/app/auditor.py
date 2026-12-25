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
    EntityCheck,
    JavaScriptReport,
    LLMsFileReport,
    LLMsReport,
    RobotsReport,
    SchemaReport,
)
from .security import validate_public_url

AI_AGENTS = ("OAI-SearchBot", "PerplexityBot", "ClaudeBot", "GPTBot", "ChatGPT-User")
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
        return RobotsReport(url=url, found=True, passed=all(a.status == "allowed" for a in agents), agents=agents)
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


def extract_schema(html: str, rendered_html: str | None = None) -> SchemaReport:
    scripts = BeautifulSoup(html, "html.parser").find_all("script", type=_is_jsonld_script_type)
    types: set[str] = set()
    invalid = 0
    valid_context_count = 0
    entity_checks: list[EntityCheck] = []
    has_entity_links = False
    issues: list[str] = []

    for index, script in enumerate(scripts, start=1):
        try:
            parsed = json.loads(script.string or script.get_text())
        except (json.JSONDecodeError, TypeError):
            invalid += 1
            issues.append(f"JSON-LD block #{index} contains invalid JSON.")
            continue

        if _block_has_valid_context(parsed):
            valid_context_count += 1
        else:
            issues.append(f"JSON-LD block #{index} is missing a valid schema.org @context.")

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

    if len(scripts) == 0:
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

    passed = (
        len(scripts) > 0
        and invalid == 0
        and valid_context_count == len(scripts)
        and any(check.complete for check in entity_checks)
    )

    return SchemaReport(
        script_count=len(scripts),
        types=sorted(types),
        key_entities={name: name in types for name in KEY_ENTITIES},
        invalid_script_count=invalid,
        passed=passed,
        valid_context_count=valid_context_count,
        entity_checks=entity_checks,
        has_entity_links=has_entity_links,
        rendered_only_types=rendered_only_types,
        issues=issues,
    )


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


async def check_javascript(url: str, raw_html: str) -> tuple[JavaScriptReport, str | None]:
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
        return (
            JavaScriptReport(
                raw_word_count=raw_words,
                rendered_word_count=None,
                raw_to_rendered_ratio=None,
                js_reliant=None,
                rendering_available=False,
                error=RENDERING_UNAVAILABLE_MESSAGE,
            ),
            None,
        )

    rendered_words = _body_word_count(rendered_html)
    ratio = raw_words / rendered_words if rendered_words else 1.0
    return (
        JavaScriptReport(
            raw_word_count=raw_words,
            rendered_word_count=rendered_words,
            raw_to_rendered_ratio=round(ratio, 3),
            js_reliant=rendered_words > 0 and ratio < 0.2,
        ),
        rendered_html,
    )


async def run_audit(url: str) -> AuditResponse:
    await validate_public_url(url)
    timeout = httpx.Timeout(settings.request_timeout_seconds)
    async with httpx.AsyncClient(timeout=timeout, follow_redirects=True, headers={"User-Agent": settings.user_agent}) as client:
        raw_response, raw_html = await _get_text(client, url)
        final_url = str(raw_response.url)
        await validate_public_url(final_url)
        root = _site_root(final_url)
        robots_task = check_robots(client, root)
        llms_tasks = [check_llms_file(client, urljoin(root, name)) for name in ("llms.txt", "llms-full.txt")]
        javascript_task = check_javascript(final_url, raw_html)
        robots, *rest = await asyncio.gather(robots_task, *llms_tasks, javascript_task)

    llms_files = rest[:-1]
    javascript, rendered_html = rest[-1]
    return AuditResponse(
        requested_url=url,
        final_url=final_url,
        robots=robots,
        llms=LLMsReport(passed=any(item.valid_markdown for item in llms_files), files=llms_files),
        javascript=javascript,
        schema=extract_schema(raw_html, rendered_html=rendered_html),
    )
