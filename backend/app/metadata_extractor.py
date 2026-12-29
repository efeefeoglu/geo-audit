"""Standards-compliant metadata extraction using ``extruct`` and BeautifulSoup.

Invokes ``extruct.extract`` on raw HTML with per-syntax error isolation for:
- ``json-ld``
- ``microdata`` (including ``itemref`` and nested ``itemscope``)
- ``rdfa`` (including CURIE ``prefix``, ``vocab``, ``typeof``, ``resource``)
- ``opengraph``
- ``dublincore``

Supplements ``extruct`` with a lightweight ``BeautifulSoup`` ``<meta>`` pass
for Twitter Cards (``twitter:*``) and Google Scholar citation tags
(``citation_*``), then delegates normalization and unified graph validation to
``backend/app/metadata_validator.py``.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Mapping

import extruct
import httpx
from bs4 import BeautifulSoup

from .http_links import parse_link_headers
from .metadata_validator import (
    ENTITY_LINK_FIELDS,
    ENTITY_REQUIRED_PROPERTIES,
    KEY_ENTITIES,
    ExtractedMetadata,
    _CITATION_AUTHOR_KEYS,
    _CITATION_PUBLISHER_KEYS,
    append_unique,
    block_has_valid_context,
    build_normalized_graph,
    node_types,
    normalize_jsonld_blocks,
    normalize_microdata_items,
    normalize_rdfa_items,
    validate_metadata_graph,
)
from .provenance import normalize_http_url, normalize_url_for_comparison, rel_tokens

logger = logging.getLogger(__name__)

EXTRUCT_SYNTAXES: tuple[str, ...] = (
    "json-ld",
    "microdata",
    "rdfa",
    "opengraph",
    "dublincore",
)


def _is_jsonld_script_type(value: object) -> bool:
    return (
        isinstance(value, str)
        and value.split(";", 1)[0].strip().lower() == "application/ld+json"
    )


def _extract_with_extruct(
    html: str,
    *,
    base_url: str = "",
    syntaxes: tuple[str, ...] = EXTRUCT_SYNTAXES,
) -> dict[str, list[object]]:
    """Run ``extruct.extract`` with per-syntax error isolation.

    Each syntax is extracted independently so malformed Microdata, RDFa, or
    JSON-LD never crashes the audit or blocks extraction of other syntaxes.
    ``extruct``'s ``RDFaExtractor`` disables external vocabulary fetching
    (``vocab_expansion=False``, ``vocab_cache=False``, ``embedded_rdf=False``)
    so extraction makes no external HTTP requests.
    """
    results: dict[str, list[object]] = {syntax: [] for syntax in syntaxes}
    if not html or not html.strip():
        return results

    effective_base = base_url.strip() if base_url and base_url.strip() else None

    for syntax in syntaxes:
        try:
            extracted = extruct.extract(
                html,
                base_url=effective_base,
                syntaxes=[syntax],
                errors="strict",
            )
            syntax_items = extracted.get(syntax)
            if isinstance(syntax_items, list):
                results[syntax] = syntax_items
        except Exception as exc:  # noqa: BLE001 — isolate per-syntax parser failures
            logger.debug(
                "extruct failed for syntax '%s': %s: %s",
                syntax,
                type(exc).__name__,
                exc,
            )
            results[syntax] = []

    return results


def _extract_all_types_from_html(html: str, base_url: str = "") -> set[str]:
    """Extract all Schema.org entity types from HTML using extruct + BeautifulSoup JSON-LD fallback."""
    if not html or not html.strip():
        return set()

    extracted = _extract_with_extruct(
        html,
        base_url=base_url,
        syntaxes=("json-ld", "microdata", "rdfa"),
    )
    jsonld_blocks: list[object] = list(extracted.get("json-ld", ()))

    if "ld+json" in html.lower():
        soup = BeautifulSoup(html, "html.parser")
        soup_blocks: list[object] = []
        for tag in soup.find_all("script"):
            if not _is_jsonld_script_type(tag.get("type")):
                continue
            try:
                parsed = json.loads(tag.string or tag.get_text())
            except (json.JSONDecodeError, TypeError):
                continue
            soup_blocks.append(parsed)
        if len(soup_blocks) > len(jsonld_blocks):
            jsonld_blocks = soup_blocks

    types: set[str] = set()
    for entity in (
        *normalize_jsonld_blocks(jsonld_blocks, base_url=base_url),
        *normalize_microdata_items(extracted.get("microdata", ()), base_url=base_url),
        *normalize_rdfa_items(extracted.get("rdfa", ()), base_url=base_url),
    ):
        types.update(node_types(entity.node))
    return types


def _extract_supplementary_meta_and_scripts(
    soup: BeautifulSoup,
    *,
    base_url: str = "",
    headers: httpx.Headers | Mapping[str, str] | None = None,
) -> dict[str, object]:
    """Lightweight single-pass BeautifulSoup scan for non-extruct meta tags and JSON-LD script stats.

    Collects:
    - ``<title>`` and ``<link rel="canonical">`` (plus HTTP ``Link`` canonicals)
    - Twitter Cards (``twitter:*``)
    - Google Scholar citation tags (``citation_*``)
    - Fallback ``og:*`` / ``article:*`` and ``dc.*`` / ``dcterms.*`` meta tags
    - JSON-LD ``<script>`` counts, syntax-error counts, ``@context`` validity,
      and per-script parsed blocks (used as fallback if ``extruct`` rejects an
      entire page's JSON-LD due to one malformed sibling script)
    """
    html_title: str | None = None
    html_canonicals: list[str] = []
    twitter_cards: dict[str, str] = {}
    twitter_authors: list[str] = []
    twitter_publishers: list[str] = []
    scholarly_citation: dict[str, list[str]] = {}
    citation_authors: list[str] = []
    citation_publishers: list[str] = []
    fallback_og: dict[str, str] = {}
    fallback_dc: dict[str, list[str]] = {}

    script_count = 0
    invalid_script_count = 0
    valid_context_count = 0
    soup_jsonld_blocks: list[object] = []
    script_issues: list[str] = []

    for tag in soup.find_all(["title", "link", "meta", "script"]):
        tag_name = (tag.name or "").lower()

        if tag_name == "title" and html_title is None:
            text = tag.get_text(" ", strip=True)
            if text:
                html_title = text

        elif tag_name == "link":
            if "canonical" in rel_tokens(tag.get("rel")):
                resolved_canonical = normalize_http_url(tag.get("href"), base_url=base_url)
                if resolved_canonical:
                    html_canonicals.append(resolved_canonical)

        elif tag_name == "meta":
            raw_prop = tag.get("property")
            raw_name = tag.get("name")
            raw_content = tag.get("content")
            if not isinstance(raw_content, str) or not raw_content.strip():
                continue
            content = raw_content.strip()
            prop_lower = raw_prop.strip().lower() if isinstance(raw_prop, str) else ""
            name_lower = raw_name.strip().lower() if isinstance(raw_name, str) else ""
            if not prop_lower and not name_lower:
                continue

            # Twitter Cards (twitter:*) — not extracted natively by extruct
            tw_key = (
                name_lower
                if name_lower.startswith("twitter:")
                else (prop_lower if prop_lower.startswith("twitter:") else "")
            )
            if tw_key:
                if tw_key not in twitter_cards:
                    twitter_cards[tw_key] = content
                if tw_key == "twitter:creator":
                    append_unique(twitter_authors, content)
                elif tw_key == "twitter:site":
                    append_unique(twitter_publishers, content)

            # Google Scholar citation tags (citation_*) — not extracted natively by extruct
            cit_key = (
                name_lower
                if name_lower.startswith("citation_")
                else (prop_lower if prop_lower.startswith("citation_") else "")
            )
            if cit_key:
                bucket = scholarly_citation.setdefault(cit_key, [])
                append_unique(bucket, content)
                if cit_key in _CITATION_AUTHOR_KEYS:
                    append_unique(citation_authors, content)
                elif cit_key in _CITATION_PUBLISHER_KEYS:
                    append_unique(citation_publishers, content)

            # Fallback OpenGraph (for meta name="og:*" or article:* without og namespace)
            og_key = (
                prop_lower
                if prop_lower.startswith(("og:", "article:"))
                else (name_lower if name_lower.startswith(("og:", "article:")) else "")
            )
            if og_key and og_key not in fallback_og:
                fallback_og[og_key] = content

            # Fallback Dublin Core (if extruct fails on malformed HTML)
            dc_key = (
                name_lower
                if name_lower.startswith(("dc.", "dcterms."))
                else (prop_lower if prop_lower.startswith(("dc.", "dcterms.")) else "")
            )
            if dc_key:
                dc_bucket = fallback_dc.setdefault(dc_key, [])
                append_unique(dc_bucket, content)

        elif tag_name == "script" and _is_jsonld_script_type(tag.get("type")):
            script_count += 1
            try:
                parsed = json.loads(tag.string or tag.get_text())
            except (json.JSONDecodeError, TypeError):
                invalid_script_count += 1
                script_issues.append(f"JSON-LD block #{script_count} contains invalid JSON.")
                continue

            if block_has_valid_context(parsed):
                valid_context_count += 1
            else:
                script_issues.append(
                    f"JSON-LD block #{script_count} is missing a valid schema.org @context."
                )

            soup_jsonld_blocks.append(parsed)

    header_canonicals: list[str] = [
        link.url
        for link in parse_link_headers(headers, base_url=base_url)
        if "canonical" in link.rel
    ]

    distinct_canonicals: list[str] = []
    seen_canonical_norms: set[str] = set()
    for candidate in (*html_canonicals, *header_canonicals):
        norm = normalize_url_for_comparison(candidate)
        if norm not in seen_canonical_norms:
            seen_canonical_norms.add(norm)
            distinct_canonicals.append(candidate)

    canonical_url: str | None = distinct_canonicals[0] if distinct_canonicals else None
    if len(distinct_canonicals) > 1:
        html_norms = {normalize_url_for_comparison(u) for u in html_canonicals}
        header_norms = {normalize_url_for_comparison(u) for u in header_canonicals}
        if html_norms and header_norms and html_norms != header_norms:
            script_issues.append(
                f'Conflicting canonical URLs declared between HTML <link rel="canonical"> '
                f"({html_canonicals[0]}) and HTTP Link header ({header_canonicals[0]})."
            )
        else:
            script_issues.append(
                f"Multiple conflicting canonical URLs declared: {', '.join(distinct_canonicals)}."
            )

    return {
        "html_title": html_title,
        "canonical_url": canonical_url,
        "twitter_cards": twitter_cards,
        "twitter_authors": twitter_authors,
        "twitter_publishers": twitter_publishers,
        "scholarly_citation": scholarly_citation,
        "citation_authors": citation_authors,
        "citation_publishers": citation_publishers,
        "fallback_og": fallback_og,
        "fallback_dc": fallback_dc,
        "script_count": script_count,
        "invalid_script_count": invalid_script_count,
        "valid_context_count": valid_context_count,
        "soup_jsonld_blocks": soup_jsonld_blocks,
        "script_issues": script_issues,
    }


def extract_page_metadata(
    html: str,
    *,
    base_url: str = "",
    headers: httpx.Headers | Mapping[str, str] | None = None,
    rendered_html: str | None = None,
    soup: BeautifulSoup | None = None,
) -> ExtractedMetadata:
    """Extract metadata with ``extruct`` + BeautifulSoup and run unified graph validation."""
    raw_html = html or ""
    parsed_soup = soup if soup is not None else BeautifulSoup(raw_html, "html.parser")

    extruct_data = _extract_with_extruct(raw_html, base_url=base_url)
    meta_scan = _extract_supplementary_meta_and_scripts(
        parsed_soup,
        base_url=base_url,
        headers=headers,
    )

    extruct_jsonld = extruct_data.get("json-ld", [])
    soup_jsonld_blocks: list[object] = meta_scan["soup_jsonld_blocks"]  # type: ignore[assignment]
    invalid_script_count: int = meta_scan["invalid_script_count"]  # type: ignore[assignment]

    # Prefer extruct's parsed JSON-LD when all scripts parsed cleanly; fall back
    # to per-script BeautifulSoup blocks if a malformed sibling script caused
    # extruct's json-ld extractor to abort.
    if (
        extruct_jsonld
        and invalid_script_count == 0
        and len(extruct_jsonld) >= len(soup_jsonld_blocks)
    ):
        jsonld_blocks: list[object] = list(extruct_jsonld)
    else:
        jsonld_blocks = soup_jsonld_blocks

    graph = build_normalized_graph(
        jsonld_blocks=jsonld_blocks,
        microdata_items=extruct_data.get("microdata", ()),
        rdfa_items=extruct_data.get("rdfa", ()),
        opengraph_items=extruct_data.get("opengraph", ()),
        dublincore_items=extruct_data.get("dublincore", ()),
        fallback_opengraph=meta_scan["fallback_og"],  # type: ignore[arg-type]
        fallback_dublincore=meta_scan["fallback_dc"],  # type: ignore[arg-type]
        twitter_cards=meta_scan["twitter_cards"],  # type: ignore[arg-type]
        twitter_authors=meta_scan["twitter_authors"],  # type: ignore[arg-type]
        twitter_publishers=meta_scan["twitter_publishers"],  # type: ignore[arg-type]
        scholarly_citation=meta_scan["scholarly_citation"],  # type: ignore[arg-type]
        citation_authors=meta_scan["citation_authors"],  # type: ignore[arg-type]
        citation_publishers=meta_scan["citation_publishers"],  # type: ignore[arg-type]
        base_url=base_url,
    )

    rendered_types: set[str] | None = None
    if rendered_html is not None:
        rendered_types = _extract_all_types_from_html(rendered_html, base_url=base_url)

    return validate_metadata_graph(
        graph,
        base_url=base_url,
        html_title=meta_scan["html_title"],  # type: ignore[arg-type]
        canonical_url=meta_scan["canonical_url"],  # type: ignore[arg-type]
        script_count=meta_scan["script_count"],  # type: ignore[arg-type]
        invalid_script_count=invalid_script_count,
        valid_context_count=meta_scan["valid_context_count"],  # type: ignore[arg-type]
        initial_issues=meta_scan["script_issues"],  # type: ignore[arg-type]
        rendered_types=rendered_types,
        soup=parsed_soup,
    )


__all__ = [
    "ENTITY_LINK_FIELDS",
    "ENTITY_REQUIRED_PROPERTIES",
    "EXTRUCT_SYNTAXES",
    "KEY_ENTITIES",
    "ExtractedMetadata",
    "extract_page_metadata",
]
