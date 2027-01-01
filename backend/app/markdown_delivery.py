"""Modular Markdown delivery, AST extraction, offline BPE token measurement, and parity analysis."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass
import re
from typing import Literal

import httpx
from bs4 import Tag
from markdown_it import MarkdownIt

from .config import Settings, settings
from .content_structure import analyze_content_structure
from .discovery import extract_markdown_alternates, has_vary_accept as _has_vary_accept
from .dom_snapshot import (
    DOMSnapshot,
    HEADING_TAGS,
    LANDMARK_TAGS,
    WORD_RE,
    build_dom_snapshot,
    get_visible_text,
    is_excluded_node,
)
from .models import (
    ContentStructureFinding,
    ContentStructureReport,
    JavaScriptReport,
    MarkdownAlternateLink,
    MarkdownAlternateVerification,
    MarkdownDeliveryReport,
    MarkdownParityReport,
    ValidationFinding,
)
from .security import validate_public_url
from .token_budget import BPE_ENCODING_NAME, count_bpe_tokens

MARKDOWN_MEDIA_TYPES = frozenset({"text/markdown", "text/x-markdown"})
HTML_MEDIA_TYPES = frozenset({"text/html", "application/xhtml+xml"})
_HEADING_NORM_RE = re.compile(r"[^\w\s]")
_HTML_BODY_PREFIX_RE = re.compile(
    r"^\s*(?:<!doctype\s+html\b|<html\b|<head\b|<body\b|<h1\b|<div\b|<section\b|<main\b|<meta\b|<title\b)",
    re.IGNORECASE,
)
_DECORATIVE_TABLE_ROLES = frozenset({"presentation", "none"})

ValidateUrlFn = Callable[[str], Awaitable[None]]
FetchTextFn = Callable[..., Awaitable[tuple[httpx.Response, str, int, bool]]]


@dataclass(frozen=True)
class MarkdownASTStats:
    word_count: int = 0
    headings: tuple[tuple[int, str], ...] = ()
    table_count: int = 0
    code_block_count: int = 0
    code_blocks_with_language_count: int = 0
    link_count: int = 0
    list_count: int = 0
    blockquote_count: int = 0
    paragraph_word_counts: tuple[int, ...] = ()
    has_tokens: bool = False

    @property
    def heading_texts(self) -> list[str]:
        return [text for _, text in self.headings]


@dataclass(frozen=True)
class HTMLStructuralCounts:
    table_count: int = 0
    code_block_count: int = 0
    link_count: int = 0


@dataclass(frozen=True)
class TokenMetrics:
    actual_markdown_tokens: int
    html_tokens: int | None
    token_reduction_ratio: float | None
    token_encoding: str
    token_header_drift: bool
    token_header_drift_ratio: float | None


@dataclass(frozen=True)
class NegotiatedMarkdownProbe:
    report: MarkdownDeliveryReport
    probed_final_url: str
    status_code: int | None = None
    media_type: str | None = None
    vary_accept: bool = False
    html_vary_accept: bool | None = None
    markdown_tokens: int | None = None
    header_issues: tuple[str, ...] = ()
    byte_length: int | None = None
    truncated: bool = False
    alternate_links: tuple[MarkdownAlternateLink, ...] = ()
    markdown_text: str | None = None
    serves_markdown: bool = False


def _normalize_media_type(content_type: str | None) -> str | None:
    if not content_type:
        return None
    media = content_type.split(";", 1)[0].strip().lower()
    return media or None


def _get_header(
    headers: httpx.Headers | Mapping[str, str] | None,
    name: str,
) -> str | None:
    if not headers:
        return None
    target = name.lower()
    if isinstance(headers, httpx.Headers):
        return headers.get(target)
    for key, value in headers.items():
        if key.lower() == target:
            return value
    return None


def _looks_like_html(text: str) -> bool:
    return bool(_HTML_BODY_PREFIX_RE.match(text))


def _normalize_heading_text(text: str) -> str:
    cleaned = _HEADING_NORM_RE.sub("", text.lower())
    return " ".join(cleaned.split())


def _compute_delivery_mode(
    negotiated_passed: bool,
    alternate_passed: bool,
    *,
    is_direct: bool = False,
) -> Literal["negotiated", "alternate", "both", "direct", "none"]:
    if is_direct:
        return "direct"
    if negotiated_passed and alternate_passed:
        return "both"
    if negotiated_passed:
        return "negotiated"
    if alternate_passed:
        return "alternate"
    return "none"


def _parse_x_markdown_tokens(
    headers: httpx.Headers | Mapping[str, str] | None,
) -> tuple[int | None, list[str]]:
    issues: list[str] = []
    raw_tokens = _get_header(headers, "x-markdown-tokens")
    if raw_tokens is None or not raw_tokens.strip():
        return None, issues
    try:
        parsed_tokens = int(raw_tokens.strip())
        if parsed_tokens >= 0:
            return parsed_tokens, issues
        issues.append(f"Invalid x-markdown-tokens header value: '{raw_tokens.strip()}'")
    except ValueError:
        issues.append(f"Invalid x-markdown-tokens header value: '{raw_tokens.strip()}'")
    return None, issues


def extract_markdown_ast_stats(markdown_text: str) -> MarkdownASTStats:
    """Parse Markdown (with GFM tables enabled) to extract words, headings, and structural counts."""
    if not markdown_text or not markdown_text.strip():
        return MarkdownASTStats()

    tokens = MarkdownIt().enable("table").parse(markdown_text)
    word_count = 0
    headings: list[tuple[int, str]] = []
    table_count = 0
    code_block_count = 0
    code_blocks_with_language_count = 0
    link_count = 0
    list_count = 0
    blockquote_count = 0
    paragraph_word_counts: list[int] = []

    current_heading_level: int | None = None
    in_paragraph = False
    current_paragraph_words = 0

    for token in tokens:
        if token.type == "heading_open":
            try:
                current_heading_level = int(token.tag[1])
            except (IndexError, ValueError):
                current_heading_level = 1
        elif token.type == "heading_close":
            current_heading_level = None
        elif token.type == "paragraph_open":
            in_paragraph = True
            current_paragraph_words = 0
        elif token.type == "paragraph_close":
            if current_paragraph_words > 0:
                paragraph_word_counts.append(current_paragraph_words)
            in_paragraph = False
            current_paragraph_words = 0
        elif token.type == "table_open":
            table_count += 1
        elif token.type in {"bullet_list_open", "ordered_list_open"}:
            list_count += 1
        elif token.type == "blockquote_open":
            blockquote_count += 1
        elif token.type == "fence":
            code_block_count += 1
            if token.info and token.info.strip():
                code_blocks_with_language_count += 1
            if token.content:
                word_count += len(WORD_RE.findall(token.content))
        elif token.type == "code_block":
            code_block_count += 1
            if token.content:
                word_count += len(WORD_RE.findall(token.content))
        elif token.type == "inline":
            if token.children:
                parts: list[str] = []
                for child in token.children:
                    if child.type == "link_open":
                        link_count += 1
                    elif child.type in {"text", "code_inline"} and child.content:
                        parts.append(child.content)
                visible = " ".join(parts).strip()
            else:
                visible = token.content.strip()
            if visible:
                words = len(WORD_RE.findall(visible))
                word_count += words
                if in_paragraph:
                    current_paragraph_words += words
                if current_heading_level is not None:
                    headings.append((current_heading_level, visible))

    return MarkdownASTStats(
        word_count=word_count,
        headings=tuple(headings),
        table_count=table_count,
        code_block_count=code_block_count,
        code_blocks_with_language_count=code_blocks_with_language_count,
        link_count=link_count,
        list_count=list_count,
        blockquote_count=blockquote_count,
        paragraph_word_counts=tuple(paragraph_word_counts),
        has_tokens=bool(tokens),
    )


def _extract_markdown_text_and_headings(markdown_text: str) -> tuple[int, list[str]]:
    """Parse Markdown with MarkdownIt to extract visible word count and heading texts."""
    stats = extract_markdown_ast_stats(markdown_text)
    return stats.word_count, stats.heading_texts


def _role_tokens(tag: Tag) -> set[str]:
    raw_role = tag.get("role")
    if isinstance(raw_role, str):
        return {token.lower() for token in raw_role.split()}
    if isinstance(raw_role, list):
        return {str(token).strip().lower() for token in raw_role}
    return set()


def extract_html_structural_counts(snapshot: DOMSnapshot | None) -> HTMLStructuralCounts:
    """Count primary-content tables, code blocks, and links in a DOMSnapshot."""
    if snapshot is None:
        return HTMLStructuralCounts()

    primary_excluded = snapshot.primary_excluded_tags

    table_count = sum(
        1
        for table in snapshot.iter_primary_elements("table")
        if not (_role_tokens(table) & _DECORATIVE_TABLE_ROLES)
    )

    code_block_count = 0
    for pre in snapshot.iter_primary_elements("pre"):
        has_code = any(
            not is_excluded_node(code, excluded_tags=primary_excluded)
            for code in pre.find_all("code")
        )
        if has_code or bool(get_visible_text(pre, primary_excluded)):
            code_block_count += 1

    link_count = 0
    for anchor in snapshot.iter_primary_elements("a"):
        raw_href = anchor.get("href")
        if not isinstance(raw_href, str):
            continue
        href = raw_href.strip()
        if not href or href == "#" or href.lower().startswith("javascript:"):
            continue
        link_count += 1

    return HTMLStructuralCounts(
        table_count=table_count,
        code_block_count=code_block_count,
        link_count=link_count,
    )


def compute_token_metrics(
    markdown_text: str,
    html_text: str | None = None,
    declared_tokens: int | None = None,
    *,
    config: Settings | None = None,
) -> TokenMetrics:
    """Compute exact offline cl100k_base BPE token counts, savings ratio, and header drift."""
    cfg = config if config is not None else settings
    actual_markdown_tokens = count_bpe_tokens(markdown_text)
    html_tokens = count_bpe_tokens(html_text) if html_text and html_text.strip() else None

    token_reduction_ratio: float | None = (
        round((html_tokens - actual_markdown_tokens) / html_tokens, 3)
        if html_tokens is not None and html_tokens > 0
        else None
    )

    token_header_drift = False
    token_header_drift_ratio: float | None = None
    if declared_tokens is not None:
        if actual_markdown_tokens > 0:
            token_header_drift_ratio = round(
                abs(declared_tokens - actual_markdown_tokens) / actual_markdown_tokens,
                3,
            )
        else:
            token_header_drift_ratio = 0.0 if declared_tokens == 0 else 1.0
        token_header_drift = token_header_drift_ratio > cfg.markdown_token_header_drift_tolerance

    return TokenMetrics(
        actual_markdown_tokens=actual_markdown_tokens,
        html_tokens=html_tokens,
        token_reduction_ratio=token_reduction_ratio,
        token_encoding=BPE_ENCODING_NAME,
        token_header_drift=token_header_drift,
        token_header_drift_ratio=token_header_drift_ratio,
    )


def analyze_markdown_parity(
    markdown_text: str,
    content_structure: ContentStructureReport,
    html_headings: Sequence[tuple[int, str]],
    *,
    source: Literal["negotiated", "alternate"],
    source_url: str,
    truncated: bool = False,
    html_snapshot: DOMSnapshot | None = None,
    html_text: str | None = None,
    config: Settings | None = None,
) -> MarkdownParityReport:
    """Compare Markdown content against HTML baseline for word, heading, structural, and token parity."""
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

    if html_snapshot is not None:
        html_counts = extract_html_structural_counts(html_snapshot)
    else:
        html_counts = HTMLStructuralCounts(
            table_count=content_structure.total_table_count or content_structure.data_table_count,
            code_block_count=content_structure.code_block_count,
            link_count=content_structure.external_citation_link_count,
        )

    issues: list[str] = []
    is_empty = not markdown_text.strip()
    is_html_disguised = (not is_empty) and _looks_like_html(markdown_text)

    if is_empty:
        stats = MarkdownASTStats()
        issues.append("Markdown response is empty.")
    elif is_html_disguised:
        stats = MarkdownASTStats()
        issues.append("Markdown response appears to be HTML disguised as Markdown.")
    else:
        stats = extract_markdown_ast_stats(markdown_text)

    markdown_word_count = stats.word_count
    md_headings = stats.heading_texts

    token_metrics = compute_token_metrics(
        markdown_text if not is_html_disguised else "",
        html_text,
        config=cfg,
    )
    actual_markdown_tokens: int | None = (
        None if is_html_disguised else token_metrics.actual_markdown_tokens
    )
    html_tokens = token_metrics.html_tokens
    token_reduction_ratio = None if is_html_disguised else token_metrics.token_reduction_ratio

    word_count_ratio: float | None = (
        round(markdown_word_count / html_word_count, 3) if html_word_count > 0 else None
    )

    zero_baseline_failed = (
        html_word_count == 0
        and not unique_html_headings
        and not is_empty
        and not is_html_disguised
        and markdown_word_count < cfg.min_markdown_zero_baseline_words
    )

    severely_truncated = (
        truncated
        or zero_baseline_failed
        or (
            html_word_count > 0
            and word_count_ratio is not None
            and word_count_ratio < cfg.min_markdown_word_ratio
        )
    )
    is_bloated = (
        not is_empty
        and not is_html_disguised
        and html_word_count > 0
        and word_count_ratio is not None
        and word_count_ratio > cfg.max_markdown_word_ratio
    )

    if truncated:
        issues.append("Markdown response exceeded max_response_bytes and was truncated.")
    elif zero_baseline_failed:
        issues.append(
            f"HTML baseline has no extractable text or headings and Markdown contains only "
            f"{markdown_word_count} word(s) (minimum {cfg.min_markdown_zero_baseline_words} required)."
        )
    elif severely_truncated and not is_empty and not is_html_disguised:
        issues.append(
            f"Markdown content is severely truncated compared to HTML "
            f"(word ratio {word_count_ratio:.2f} < {cfg.min_markdown_word_ratio:.2f})."
        )

    if is_bloated and word_count_ratio is not None:
        issues.append(
            f"Markdown content is excessively bloated compared to HTML "
            f"(word ratio {word_count_ratio:.2f} > {cfg.max_markdown_word_ratio:.2f})."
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

    table_retention_ratio: float | None = (
        round(stats.table_count / html_counts.table_count, 3)
        if html_counts.table_count > 0
        else None
    )
    code_block_retention_ratio: float | None = (
        round(stats.code_block_count / html_counts.code_block_count, 3)
        if html_counts.code_block_count > 0
        else None
    )
    link_retention_ratio: float | None = (
        round(stats.link_count / html_counts.link_count, 3)
        if html_counts.link_count > 0
        else None
    )

    if not is_empty and not is_html_disguised:
        if html_counts.table_count > 0 and stats.table_count < html_counts.table_count:
            issues.append(
                f"Markdown dropped primary HTML tables "
                f"({stats.table_count}/{html_counts.table_count} tables preserved)."
            )
        if html_counts.code_block_count > 0 and stats.code_block_count < html_counts.code_block_count:
            issues.append(
                f"Markdown dropped primary HTML code blocks "
                f"({stats.code_block_count}/{html_counts.code_block_count} code blocks preserved)."
            )
        if html_counts.link_count > 0 and stats.link_count < html_counts.link_count:
            issues.append(
                f"Markdown dropped primary HTML links "
                f"({stats.link_count}/{html_counts.link_count} links preserved)."
            )

    passed = (
        not is_empty
        and not is_html_disguised
        and not severely_truncated
        and not is_bloated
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
        is_bloated=is_bloated,
        actual_markdown_tokens=actual_markdown_tokens,
        html_tokens=html_tokens,
        token_reduction_ratio=token_reduction_ratio,
        html_table_count=html_counts.table_count,
        markdown_table_count=stats.table_count,
        table_retention_ratio=table_retention_ratio,
        html_code_block_count=html_counts.code_block_count,
        markdown_code_block_count=stats.code_block_count,
        code_block_retention_ratio=code_block_retention_ratio,
        html_link_count=html_counts.link_count,
        markdown_link_count=stats.link_count,
        link_retention_ratio=link_retention_ratio,
        passed=passed,
        issues=issues,
    )


def _evaluate_negotiated_markdown_response(
    *,
    probed_final_url: str,
    status_code: int | None,
    media_type: str | None,
    vary_accept: bool,
    html_vary_accept: bool | None,
    markdown_tokens: int | None,
    header_issues: Sequence[str],
    byte_length: int | None,
    truncated: bool,
    alternate_links: Sequence[MarkdownAlternateLink],
    markdown_text: str,
    raw_html: str = "",
    content_structure: ContentStructureReport | None = None,
    html_headings: Sequence[tuple[int, str]] | None = None,
    html_snapshot: DOMSnapshot | None = None,
    config: Settings | None = None,
) -> MarkdownDeliveryReport:
    cfg = config if config is not None else settings
    issues = list(header_issues)
    findings: list[ValidationFinding] = [
        ValidationFinding(
            code="markdown_invalid_token_header",
            severity="warning",
            message=msg,
            target=probed_final_url,
        )
        for msg in header_issues
    ]
    serves_markdown = media_type in MARKDOWN_MEDIA_TYPES
    valid_markdown = False
    parity: MarkdownParityReport | None = None

    actual_markdown_tokens: int | None = None
    html_tokens: int | None = count_bpe_tokens(raw_html) if raw_html and raw_html.strip() else None
    token_reduction_ratio: float | None = None
    token_encoding: str | None = None
    token_header_drift = False
    token_header_drift_ratio: float | None = None

    if not serves_markdown:
        if media_type in HTML_MEDIA_TYPES or _looks_like_html(markdown_text):
            msg = "Server returned HTML fallback instead of Markdown for Accept: text/markdown"
        else:
            msg = f"Server returned '{media_type or 'unknown'}' instead of text/markdown for Accept: text/markdown"
        issues.append(msg)
        findings.append(
            ValidationFinding(
                code="markdown_not_served",
                severity="warning",
                message=msg,
                target=probed_final_url,
            )
        )
    else:
        is_disguised = bool(markdown_text.strip()) and _looks_like_html(markdown_text)
        if is_disguised:
            msg = "Returned HTML document disguised as text/markdown"
            issues.append(msg)
            findings.append(
                ValidationFinding(
                    code="markdown_html_disguised",
                    severity="error",
                    message=msg,
                    target=probed_final_url,
                )
            )
        elif not markdown_text.strip():
            msg = "Returned empty Markdown document"
            issues.append(msg)
            findings.append(
                ValidationFinding(
                    code="markdown_empty",
                    severity="error",
                    message=msg,
                    target=probed_final_url,
                )
            )
        else:
            tokens = MarkdownIt().enable("table").parse(markdown_text)
            valid_markdown = bool(tokens)
            if not valid_markdown:
                msg = "Markdown response did not parse into valid Markdown tokens"
                issues.append(msg)
                findings.append(
                    ValidationFinding(
                        code="markdown_invalid",
                        severity="error",
                        message=msg,
                        target=probed_final_url,
                    )
                )

        if not is_disguised:
            token_metrics = compute_token_metrics(
                markdown_text,
                raw_html,
                declared_tokens=markdown_tokens,
                config=cfg,
            )
            actual_markdown_tokens = token_metrics.actual_markdown_tokens
            html_tokens = token_metrics.html_tokens
            token_reduction_ratio = token_metrics.token_reduction_ratio
            token_encoding = token_metrics.token_encoding
            token_header_drift = token_metrics.token_header_drift
            token_header_drift_ratio = token_metrics.token_header_drift_ratio
            if token_header_drift and markdown_tokens is not None and token_header_drift_ratio is not None:
                msg = (
                    f"x-markdown-tokens header ({markdown_tokens}) diverges from actual "
                    f"{BPE_ENCODING_NAME} BPE tokens ({actual_markdown_tokens}, "
                    f"drift {token_header_drift_ratio:.1%} > {cfg.markdown_token_header_drift_tolerance:.0%})."
                )
                issues.append(msg)
                findings.append(
                    ValidationFinding(
                        code="markdown_token_header_drift",
                        severity="warning",
                        message=msg,
                        target=probed_final_url,
                    )
                )

        if not vary_accept:
            msg = "Missing Vary: Accept header on Markdown response"
            issues.append(msg)
            findings.append(
                ValidationFinding(
                    code="markdown_missing_vary_accept",
                    severity="warning",
                    message=msg,
                    target=probed_final_url,
                )
            )
        if html_vary_accept is False:
            msg = (
                "Missing Vary: Accept header on baseline HTML response "
                "(risk of cache poisoning when negotiating Markdown)"
            )
            issues.append(msg)
            findings.append(
                ValidationFinding(
                    code="markdown_html_missing_vary_accept",
                    severity="warning",
                    message=msg,
                    target=probed_final_url,
                )
            )

        cs = content_structure
        headings = html_headings
        snapshot = html_snapshot
        if cs is None and raw_html:
            snapshot = build_dom_snapshot(raw_html)
            cs = analyze_content_structure(snapshot, config=cfg, page_url=probed_final_url)
            headings = snapshot.primary_headings
        if cs is not None:
            parity = analyze_markdown_parity(
                markdown_text,
                cs,
                headings if headings is not None else (),
                source="negotiated",
                source_url=probed_final_url,
                truncated=truncated,
                html_snapshot=snapshot,
                html_text=raw_html,
                config=cfg,
            )
            for parity_issue in parity.issues:
                if (
                    parity_issue not in issues
                    and not (parity.is_empty and any("empty" in i.lower() for i in issues))
                    and not (parity.is_html_disguised and any("disguised" in i.lower() for i in issues))
                ):
                    issues.append(parity_issue)
                    findings.append(
                        ValidationFinding(
                            code="markdown_parity_failed",
                            severity="warning",
                            message=parity_issue,
                            target=probed_final_url,
                        )
                    )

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
        actual_markdown_tokens=actual_markdown_tokens,
        html_tokens=html_tokens,
        token_reduction_ratio=token_reduction_ratio,
        token_encoding=token_encoding,
        token_header_drift=token_header_drift,
        token_header_drift_ratio=token_header_drift_ratio,
        byte_length=byte_length,
        truncated=truncated,
        alternate_links=list(alternate_links),
        parity=parity,
        delivery_mode=delivery_mode,
        negotiated_passed=negotiated_passed,
        alternate_passed=False,
        passed=negotiated_passed,
        issues=issues,
        findings=findings,
    )


async def probe_markdown_delivery(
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
    validate_url: ValidateUrlFn = validate_public_url,
    fetch_text: FetchTextFn | None = None,
) -> NegotiatedMarkdownProbe:
    """Fetch negotiated Markdown via Accept: text/markdown and retain payload for post-render parity."""
    if fetch_text is None:
        raise ValueError("fetch_text callback is required")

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
        await validate_url(final_url)
        try:
            response, text, byte_length, truncated = await fetch_text(
                client,
                final_url,
                validate_redirects=True,
                headers={"Accept": "text/markdown"},
            )
        except TypeError:
            response, text, byte_length, truncated = await fetch_text(
                client,
                final_url,
                validate_redirects=True,
            )
        probed_final_url = str(response.url)
        if probed_final_url != final_url:
            await validate_url(probed_final_url)
    except ValueError as exc:
        report = MarkdownDeliveryReport(
            probed_url=final_url,
            html_vary_accept=html_vary_accept,
            alternate_links=alternate_links,
            delivery_mode="none",
            negotiated_passed=False,
            alternate_passed=False,
            passed=False,
            findings=[
                ValidationFinding(
                    code="markdown_probe_error",
                    severity="warning",
                    message=f"Markdown negotiation probe failed: {exc}",
                    target=final_url,
                )
            ],
            error=str(exc),
        )
        return NegotiatedMarkdownProbe(report=report, probed_final_url=final_url)
    except httpx.HTTPStatusError as exc:
        status_code = int(exc.response.status_code)
        if status_code == 406:
            resp_headers = getattr(exc.response, "headers", None)
            resp_url = getattr(exc.response, "url", None)
            resolved_url = str(resp_url) if resp_url is not None else final_url
            not_acceptable_msg = (
                "Server returned HTTP 406 Not Acceptable for Accept: text/markdown "
                "(content negotiation for Markdown is not supported)"
            )
            report = MarkdownDeliveryReport(
                probed_url=resolved_url,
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
                issues=[not_acceptable_msg],
                findings=[
                    ValidationFinding(
                        code="markdown_not_acceptable",
                        severity="warning",
                        message=not_acceptable_msg,
                        target=resolved_url,
                    )
                ],
                error=None,
            )
            return NegotiatedMarkdownProbe(report=report, probed_final_url=resolved_url)
        report = MarkdownDeliveryReport(
            probed_url=final_url,
            status_code=status_code,
            html_vary_accept=html_vary_accept,
            alternate_links=alternate_links,
            delivery_mode="none",
            negotiated_passed=False,
            alternate_passed=False,
            passed=False,
            findings=[
                ValidationFinding(
                    code="markdown_probe_error",
                    severity="warning",
                    message=f"Markdown negotiation probe returned HTTP {status_code}.",
                    target=final_url,
                )
            ],
            error=f"HTTP {status_code}",
        )
        return NegotiatedMarkdownProbe(report=report, probed_final_url=final_url)
    except httpx.HTTPError as exc:
        report = MarkdownDeliveryReport(
            probed_url=final_url,
            html_vary_accept=html_vary_accept,
            alternate_links=alternate_links,
            delivery_mode="none",
            negotiated_passed=False,
            alternate_passed=False,
            passed=False,
            findings=[
                ValidationFinding(
                    code="markdown_probe_error",
                    severity="warning",
                    message=f"Markdown negotiation probe failed: {exc}",
                    target=final_url,
                )
            ],
            error=str(exc),
        )
        return NegotiatedMarkdownProbe(report=report, probed_final_url=final_url)

    status_code = int(getattr(response, "status_code", 200))
    media_type = _normalize_media_type(response.headers.get("content-type"))
    vary_accept = _has_vary_accept(response.headers)
    markdown_tokens, header_issues = _parse_x_markdown_tokens(response.headers)
    serves_markdown = media_type in MARKDOWN_MEDIA_TYPES

    report = _evaluate_negotiated_markdown_response(
        probed_final_url=probed_final_url,
        status_code=status_code,
        media_type=media_type,
        vary_accept=vary_accept,
        html_vary_accept=html_vary_accept,
        markdown_tokens=markdown_tokens,
        header_issues=header_issues,
        byte_length=byte_length,
        truncated=truncated,
        alternate_links=alternate_links,
        markdown_text=text,
        raw_html=raw_html,
        content_structure=content_structure,
        html_headings=html_headings,
        html_snapshot=html_snapshot,
        config=config,
    )
    return NegotiatedMarkdownProbe(
        report=report,
        probed_final_url=probed_final_url,
        status_code=status_code,
        media_type=media_type,
        vary_accept=vary_accept,
        html_vary_accept=html_vary_accept,
        markdown_tokens=markdown_tokens,
        header_issues=tuple(header_issues),
        byte_length=byte_length,
        truncated=truncated,
        alternate_links=tuple(alternate_links),
        markdown_text=text,
        serves_markdown=serves_markdown,
    )


def select_markdown_parity_baseline(
    *,
    raw_snapshot: DOMSnapshot,
    raw_content_structure: ContentStructureReport,
    raw_html: str,
    javascript: JavaScriptReport,
    rendered_snapshot: DOMSnapshot | None,
    rendered_html: str | None,
    is_gated: bool = False,
    page_url: str | None = None,
    config: Settings | None = None,
) -> tuple[DOMSnapshot, ContentStructureReport, str, bool]:
    """Select rendered DOM baseline when browser rendering succeeded and provides richer content."""
    if not javascript.rendering_available or rendered_snapshot is None:
        return raw_snapshot, raw_content_structure, raw_html, False

    raw_words = (
        raw_snapshot.primary_word_count
        if raw_snapshot.primary_word_count > 0
        else raw_snapshot.total_word_count
    )
    rendered_words = (
        rendered_snapshot.primary_word_count
        if rendered_snapshot.primary_word_count > 0
        else rendered_snapshot.total_word_count
    )
    raw_headings = raw_snapshot.primary_heading_count
    rendered_headings = rendered_snapshot.primary_heading_count

    rendered_is_richer = (
        rendered_words > raw_words
        or (rendered_words >= raw_words and rendered_headings > raw_headings)
    )
    if not rendered_is_richer:
        return raw_snapshot, raw_content_structure, raw_html, False

    rendered_cs = analyze_content_structure(
        rendered_snapshot,
        is_gated=is_gated,
        config=config,
        page_url=page_url,
    )
    return rendered_snapshot, rendered_cs, rendered_html or raw_html, True


def recompute_markdown_delivery_with_baseline(
    probe: NegotiatedMarkdownProbe,
    *,
    content_structure: ContentStructureReport,
    html_headings: Sequence[tuple[int, str]],
    html_snapshot: DOMSnapshot | None = None,
    html_text: str = "",
    config: Settings | None = None,
) -> MarkdownDeliveryReport:
    """Recompute negotiated Markdown parity and token metrics against an updated HTML baseline."""
    if probe.markdown_text is None or not probe.serves_markdown:
        return probe.report

    return _evaluate_negotiated_markdown_response(
        probed_final_url=probe.probed_final_url,
        status_code=probe.status_code,
        media_type=probe.media_type,
        vary_accept=probe.vary_accept,
        html_vary_accept=probe.html_vary_accept,
        markdown_tokens=probe.markdown_tokens,
        header_issues=probe.header_issues,
        byte_length=probe.byte_length,
        truncated=probe.truncated,
        alternate_links=probe.alternate_links,
        markdown_text=probe.markdown_text,
        raw_html=html_text,
        content_structure=content_structure,
        html_headings=html_headings,
        html_snapshot=html_snapshot,
        config=config,
    )


async def verify_markdown_alternate_url(
    client: httpx.AsyncClient,
    link: MarkdownAlternateLink,
    content_structure: ContentStructureReport,
    html_headings: Sequence[tuple[int, str]],
    *,
    html_snapshot: DOMSnapshot | None = None,
    html_text: str | None = None,
    config: Settings | None = None,
    validate_url: ValidateUrlFn = validate_public_url,
    fetch_text: FetchTextFn | None = None,
) -> MarkdownAlternateVerification:
    """Validate, fetch, and check Markdown parity for a <link rel="alternate" type="text/markdown"> URL."""
    if fetch_text is None:
        raise ValueError("fetch_text callback is required")

    url = link.url
    try:
        await validate_url(url)
        try:
            response, text, byte_length, truncated = await fetch_text(
                client,
                url,
                validate_redirects=True,
                headers={"Accept": "text/markdown, text/plain;q=0.9, */*;q=0.1"},
            )
        except TypeError:
            response, text, byte_length, truncated = await fetch_text(
                client,
                url,
                validate_redirects=True,
            )
        final_url = str(response.url)
        if final_url != url:
            await validate_url(final_url)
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
            tokens = MarkdownIt().enable("table").parse(text)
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
        html_snapshot=html_snapshot,
        html_text=html_text,
        config=config,
    )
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
    html_snapshot: DOMSnapshot | None = None,
    html_text: str | None = None,
    max_urls: int | None = None,
    timeout: float | None = None,
    config: Settings | None = None,
    validate_url: ValidateUrlFn = validate_public_url,
    fetch_text: FetchTextFn | None = None,
) -> list[MarkdownAlternateVerification]:
    """Verify up to a capped number of Markdown alternate links within a timeout budget."""
    cfg = config if config is not None else settings
    cap = max_urls if max_urls is not None else cfg.max_deep_verification_urls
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

    budget = timeout if timeout is not None else cfg.request_timeout_seconds

    async def _bounded(link: MarkdownAlternateLink) -> MarkdownAlternateVerification:
        try:
            return await asyncio.wait_for(
                verify_markdown_alternate_url(
                    client,
                    link,
                    content_structure,
                    html_headings,
                    html_snapshot=html_snapshot,
                    html_text=html_text,
                    config=cfg,
                    validate_url=validate_url,
                    fetch_text=fetch_text,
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


def build_direct_markdown_reports(
    markdown_text: str,
    *,
    final_url: str,
    status_code: int | None,
    content_type: str | None,
    byte_length: int | None,
    truncated: bool = False,
    response_headers: httpx.Headers | Mapping[str, str] | None = None,
    config: Settings | None = None,
) -> tuple[MarkdownDeliveryReport, ContentStructureReport]:
    """Validate a direct text/markdown response and populate MarkdownDeliveryReport and ContentStructureReport."""
    cfg = config if config is not None else settings
    md_issues: list[str] = []
    md_findings: list[ValidationFinding] = []
    markdown_tokens, header_issues = _parse_x_markdown_tokens(response_headers)
    md_issues.extend(header_issues)
    for msg in header_issues:
        md_findings.append(
            ValidationFinding(
                code="markdown_invalid_token_header",
                severity="warning",
                message=msg,
                target=final_url,
            )
        )

    is_empty = not markdown_text.strip()
    is_disguised = (not is_empty) and _looks_like_html(markdown_text)

    if is_empty:
        stats = MarkdownASTStats()
        valid_markdown = False
        msg = "Returned empty Markdown document"
        md_issues.append(msg)
        md_findings.append(
            ValidationFinding(
                code="markdown_empty",
                severity="error",
                message=msg,
                target=final_url,
            )
        )
    elif is_disguised:
        stats = MarkdownASTStats()
        valid_markdown = False
        msg = "Returned HTML document disguised as text/markdown"
        md_issues.append(msg)
        md_findings.append(
            ValidationFinding(
                code="markdown_html_disguised",
                severity="error",
                message=msg,
                target=final_url,
            )
        )
    else:
        stats = extract_markdown_ast_stats(markdown_text)
        valid_markdown = stats.has_tokens
        if not valid_markdown:
            msg = "Markdown response did not parse into valid Markdown tokens"
            md_issues.append(msg)
            md_findings.append(
                ValidationFinding(
                    code="markdown_invalid",
                    severity="error",
                    message=msg,
                    target=final_url,
                )
            )

    if truncated:
        msg = "Markdown response exceeded max_response_bytes and was truncated."
        md_issues.append(msg)
        md_findings.append(
            ValidationFinding(
                code="markdown_truncated",
                severity="warning",
                message=msg,
                target=final_url,
            )
        )

    actual_markdown_tokens: int | None = None
    token_encoding: str | None = None
    token_header_drift = False
    token_header_drift_ratio: float | None = None

    if not is_disguised:
        token_metrics = compute_token_metrics(
            markdown_text,
            html_text=None,
            declared_tokens=markdown_tokens,
            config=cfg,
        )
        actual_markdown_tokens = token_metrics.actual_markdown_tokens
        token_encoding = token_metrics.token_encoding
        token_header_drift = token_metrics.token_header_drift
        token_header_drift_ratio = token_metrics.token_header_drift_ratio
        if token_header_drift and markdown_tokens is not None and token_header_drift_ratio is not None:
            msg = (
                f"x-markdown-tokens header ({markdown_tokens}) diverges from actual "
                f"{BPE_ENCODING_NAME} BPE tokens ({actual_markdown_tokens}, "
                f"drift {token_header_drift_ratio:.1%} > {cfg.markdown_token_header_drift_tolerance:.0%})."
            )
            md_issues.append(msg)
            md_findings.append(
                ValidationFinding(
                    code="markdown_token_header_drift",
                    severity="warning",
                    message=msg,
                    target=final_url,
                )
            )

    md_passed = valid_markdown and not truncated
    markdown_delivery = MarkdownDeliveryReport(
        probed_url=final_url,
        status_code=status_code,
        content_type=content_type,
        serves_markdown=True,
        valid_markdown=valid_markdown,
        vary_accept=_has_vary_accept(response_headers) if response_headers else False,
        html_vary_accept=None,
        markdown_tokens=markdown_tokens,
        actual_markdown_tokens=actual_markdown_tokens,
        html_tokens=None,
        token_reduction_ratio=None,
        token_encoding=token_encoding,
        token_header_drift=token_header_drift,
        token_header_drift_ratio=token_header_drift_ratio,
        byte_length=byte_length,
        truncated=truncated,
        delivery_mode=_compute_delivery_mode(False, False, is_direct=True),
        negotiated_passed=False,
        alternate_passed=False,
        passed=md_passed,
        issues=md_issues,
        findings=md_findings,
    )

    heading_counts = {tag: 0 for tag in HEADING_TAGS}
    skipped_heading_levels: list[str] = []
    prev_level: int | None = None
    for level, _ in stats.headings:
        tag = f"h{min(max(level, 1), 6)}"
        heading_counts[tag] += 1
        if prev_level is not None and level - prev_level > 1:
            skipped_heading_levels.append(f"h{prev_level}->h{level}")
        prev_level = level

    h1_count = heading_counts["h1"]
    total_headings = sum(heading_counts.values())
    heading_hierarchy_valid = h1_count == 1 and not skipped_heading_levels

    paragraph_count = len(stats.paragraph_word_counts)
    max_paragraph_word_count = max(stats.paragraph_word_counts, default=0)
    oversized_paragraph_count = sum(
        1 for count in stats.paragraph_word_counts if count > cfg.max_paragraph_words
    )
    words_per_heading = (
        round(stats.word_count / total_headings, 1)
        if stats.word_count > 0 and total_headings > 0
        else None
    )
    content_density = 1.0 if stats.word_count > 0 else 0.0

    cs_findings: list[ContentStructureFinding] = []
    if is_empty or stats.word_count == 0:
        cs_findings.append(
            ContentStructureFinding(
                code="no_readable_text",
                severity="error",
                message="Direct Markdown response contains no readable text.",
            )
        )
    elif is_disguised:
        cs_findings.append(
            ContentStructureFinding(
                code="invalid_markdown",
                severity="error",
                message="Direct Markdown response appears to be HTML disguised as Markdown.",
            )
        )
    else:
        if h1_count == 0:
            cs_findings.append(
                ContentStructureFinding(
                    code="missing_h1",
                    severity="warning",
                    message="Markdown document is missing a top-level H1 heading.",
                )
            )
        elif h1_count > 1:
            cs_findings.append(
                ContentStructureFinding(
                    code="multiple_h1",
                    severity="warning",
                    message=f"Found {h1_count} H1 headings in Markdown document.",
                )
            )
        if skipped_heading_levels:
            cs_findings.append(
                ContentStructureFinding(
                    code="skipped_heading_levels",
                    severity="warning",
                    message=f"Skipped heading level(s) detected: {', '.join(skipped_heading_levels)}.",
                )
            )
        if oversized_paragraph_count > 0:
            cs_findings.append(
                ContentStructureFinding(
                    code="oversized_paragraphs",
                    severity="warning",
                    message=(
                        f"Found {oversized_paragraph_count} oversized paragraph(s) exceeding "
                        f"{cfg.max_paragraph_words} words (max {max_paragraph_word_count} words)."
                    ),
                )
            )

    score = 0
    if valid_markdown and stats.word_count > 0:
        score += 40  # readable primary Markdown content
        if h1_count == 1:
            score += 20
        elif h1_count > 1:
            score += 10
        if not skipped_heading_levels:
            score += 10
        if oversized_paragraph_count == 0:
            score += 20
        if stats.list_count > 0 or stats.table_count > 0 or stats.code_block_count > 0:
            score += 10

    content_structure = ContentStructureReport(
        landmarks={tag: 0 for tag in LANDMARK_TAGS},
        has_primary_landmark=False,
        heading_counts=heading_counts,
        h1_count=h1_count,
        skipped_heading_levels=skipped_heading_levels,
        heading_hierarchy_valid=heading_hierarchy_valid,
        list_count=stats.list_count,
        data_table_count=stats.table_count,
        total_table_count=stats.table_count,
        faq_count=0,
        total_word_count=stats.word_count,
        main_content_word_count=stats.word_count,
        content_density=content_density,
        paragraph_count=paragraph_count,
        max_paragraph_word_count=max_paragraph_word_count,
        oversized_paragraph_count=oversized_paragraph_count,
        words_per_heading=words_per_heading,
        code_block_count=stats.code_block_count,
        code_blocks_with_language_count=stats.code_blocks_with_language_count,
        blockquote_count=stats.blockquote_count,
        passed=valid_markdown and not truncated and stats.word_count > 0,
        issues=[finding.message for finding in cs_findings],
        chunkability_score=score,
        score_breakdown={"markdown_structure": score},
        findings=cs_findings,
    )

    return markdown_delivery, content_structure
