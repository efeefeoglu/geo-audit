import asyncio
import json
import re
from collections.abc import Iterable, Mapping
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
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
    ProvenanceReport,
    RobotsReport,
    SchemaReport,
)
from .security import validate_public_url

AI_AGENTS = ("OAI-SearchBot", "PerplexityBot", "ClaudeBot", "GPTBot", "ChatGPT-User")
KEY_ENTITIES = ("Organization", "WebSite", "Article", "Product", "Person")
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
_ISO_DATE_ONLY_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_ISO_DATE_PREFIX_RE = re.compile(r"^\d{4}-\d{2}-\d{2}(?:[T\s].*)?$")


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
