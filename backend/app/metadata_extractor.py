"""Native BeautifulSoup metadata extractors and JSON-LD graph validation.

Runs in a single BeautifulSoup pass over raw HTML to extract and validate:
- JSON-LD (with page-wide @id indexing, dangling-reference detection, cycle guards,
  and primary vs. nested entity separation)
- OpenGraph (og:*, article:*)
- Twitter Cards (twitter:*)
- Scholarly citation meta tags (citation_*, DC.*, dcterms.*)
- Schema.org Microdata (itemscope, itemtype, itemprop, itemid)
- Common Schema.org RDFa (vocab, typeof, property, resource, about)
- Cross-format URL and title/headline consistency checks
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Literal
from urllib.parse import urljoin, urlsplit

from bs4 import BeautifulSoup, Tag

from .models import EntityCheck, SchemaReport
from .provenance import (
    normalize_http_url,
    normalize_url_for_comparison,
    parse_iso_date,
    rel_tokens,
)

KEY_ENTITIES = (
    "Organization",
    "WebSite",
    "Article",
    "NewsArticle",
    "TechArticle",
    "BlogPosting",
    "ScholarlyArticle",
    "Product",
    "FAQPage",
    "HowTo",
    "Person",
    "SoftwareApplication",
    "Dataset",
    "BreadcrumbList",
)

ENTITY_REQUIRED_PROPERTIES: dict[str, tuple[str, ...]] = {
    "Organization": ("name", "url"),
    "WebSite": ("name", "url"),
    "Article": ("headline", "author", "datePublished"),
    "NewsArticle": ("headline", "author", "datePublished"),
    "TechArticle": ("headline", "author", "datePublished"),
    "BlogPosting": ("headline", "author", "datePublished"),
    "ScholarlyArticle": ("headline", "author", "datePublished"),
    "Product": ("name", "offers"),
    "FAQPage": ("mainEntity",),
    "HowTo": ("name", "step"),
    "Person": ("name",),
    "SoftwareApplication": ("name", "applicationCategory"),
    "Dataset": ("name", "description"),
    "BreadcrumbList": ("itemListElement",),
}

ENTITY_LINK_FIELDS = ("@id", "sameAs", "publisher", "author")

_MAIN_ENTITY_FIELDS = frozenset({"mainEntity", "mainEntityOfPage"})
_TITLE_NORM_RE = re.compile(r"[^\w\s]")
_SLASH_DATE_RE = re.compile(r"^(\d{4})/(\d{1,2})/(\d{1,2})$")
_MICRODATA_SRC_TAGS = frozenset({"audio", "embed", "iframe", "img", "source", "track", "video"})
_MICRODATA_HREF_TAGS = frozenset({"a", "area", "link"})
_RDFA_URL_TAGS = frozenset({"a", "area", "link"})
_RDFA_SRC_TAGS = frozenset({"audio", "embed", "iframe", "img", "source", "track", "video"})

_CITATION_AUTHOR_KEYS = frozenset({"citation_author", "dc.creator", "dcterms.creator", "dc.contributor"})
_CITATION_PUBLISHER_KEYS = frozenset(
    {
        "citation_publisher",
        "dc.publisher",
        "dcterms.publisher",
        "citation_journal_title",
        "citation_conference_title",
    }
)
_CITATION_PUBLISHED_DATE_KEYS = (
    "citation_publication_date",
    "citation_date",
    "citation_online_date",
    "dc.date.issued",
    "dcterms.issued",
    "dc.issued",
    "dcterms.created",
    "dc.date",
)
_CITATION_MODIFIED_DATE_KEYS = (
    "dcterms.modified",
    "dc.date.modified",
)

_FORMAT_ORDER = (
    "json-ld",
    "microdata",
    "rdfa",
    "opengraph",
    "twitter-cards",
    "citation",
)


@dataclass
class ExtractedMetadata:
    schema_report: SchemaReport
    detected_formats: list[str] = field(default_factory=list)
    opengraph: dict[str, str] = field(default_factory=dict)
    twitter_cards: dict[str, str] = field(default_factory=dict)
    scholarly_citation: dict[str, list[str]] = field(default_factory=dict)
    # Provenance signals extracted from non-JSON-LD formats
    structured_authors: list[str] = field(default_factory=list)
    structured_grounded_authors: list[str] = field(default_factory=list)
    structured_author_profile_urls: list[str] = field(default_factory=list)
    structured_publishers: list[str] = field(default_factory=list)
    structured_published_date: str | None = None
    structured_modified_date: str | None = None
    structured_same_as: list[str] = field(default_factory=list)
    structured_entity_ids: list[str] = field(default_factory=list)
    meta_authors: list[str] = field(default_factory=list)
    meta_publishers: list[str] = field(default_factory=list)
    meta_published_date: str | None = None
    meta_modified_date: str | None = None


def _append_unique(items: list[str], value: str) -> None:
    cleaned = value.strip()
    if cleaned and cleaned not in items:
        items.append(cleaned)


def _is_jsonld_script_type(value: object) -> bool:
    return isinstance(value, str) and value.split(";", 1)[0].strip().lower() == "application/ld+json"


def _is_schema_org_url(value: str) -> bool:
    candidate = value.strip()
    if not candidate:
        return False
    parts = urlsplit(candidate)
    valid_scheme = parts.scheme.lower() in ("http", "https") or (
        parts.scheme == "" and candidate.startswith("//")
    )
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
        return bool(data) and all(
            isinstance(item, dict) and _has_valid_schema_context(item.get("@context"))
            for item in data
        )
    return False


def _normalize_schema_term(raw: str) -> str:
    cleaned = raw.strip()
    if not cleaned:
        return ""
    if _is_schema_org_url(cleaned):
        path = urlsplit(cleaned).path.strip("/")
        return path.rsplit("/", 1)[-1] if path else ""
    if ":" in cleaned:
        prefix, local = cleaned.split(":", 1)
        if prefix.lower() == "schema" and local:
            return local.strip()
    return cleaned


def _node_types(node: Mapping[str, object]) -> list[str]:
    item_type = node.get("@type")
    raw_types: list[str] = []
    if isinstance(item_type, str):
        raw_types = [item_type]
    elif isinstance(item_type, list):
        raw_types = [item for item in item_type if isinstance(item, str)]
    result: list[str] = []
    for raw in raw_types:
        normalized = _normalize_schema_term(raw)
        if normalized and normalized not in result:
            result.append(normalized)
    return result


def _parse_metadata_date(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    cleaned = value.strip()
    if not cleaned:
        return None
    parsed = parse_iso_date(cleaned)
    if parsed:
        return parsed
    match = _SLASH_DATE_RE.match(cleaned)
    if match:
        year, month, day = match.groups()
        iso_candidate = f"{year}-{int(month):02d}-{int(day):02d}"
        return parse_iso_date(iso_candidate)
    return None


def _is_id_only_ref(value: object) -> str | None:
    """Return the referenced @id string if value is a dict with only @id (or empty other keys)."""
    if not isinstance(value, dict):
        return None
    raw_id = value.get("@id")
    if not isinstance(raw_id, str) or not raw_id.strip():
        return None
    for key, val in value.items():
        if key == "@id":
            continue
        if _has_concrete_value(val):
            return None
    return raw_id.strip()


def _has_concrete_value(value: object) -> bool:
    """Check whether a value is non-empty without dereferencing @id targets."""
    if value is None:
        return False
    if isinstance(value, str):
        return bool(value.strip())
    if isinstance(value, list):
        return any(_has_concrete_value(item) for item in value)
    if isinstance(value, dict):
        return len(value) > 0
    return True


def _index_jsonld_ids(
    blocks: Iterable[object],
    base_url: str = "",
) -> dict[str, list[dict[str, object]]]:
    """Index all @id definitions across every parsed JSON-LD block and @graph array."""
    id_index: dict[str, list[dict[str, object]]] = {}

    def _visit(value: object) -> None:
        if isinstance(value, dict):
            raw_id = value.get("@id")
            if isinstance(raw_id, str) and raw_id.strip():
                cleaned_id = raw_id.strip()
                id_index.setdefault(cleaned_id, []).append(value)
                if base_url:
                    resolved = normalize_http_url(cleaned_id, base_url=base_url)
                    if resolved and resolved != cleaned_id:
                        id_index.setdefault(resolved, []).append(value)
            for child in value.values():
                _visit(child)
        elif isinstance(value, list):
            for child in value:
                _visit(child)

    for block in blocks:
        _visit(block)
    return id_index


def _lookup_id_targets(
    ref_id: str,
    id_index: Mapping[str, list[dict[str, object]]],
    base_url: str = "",
) -> list[dict[str, object]]:
    targets = list(id_index.get(ref_id, ()))
    if not targets and base_url:
        resolved = normalize_http_url(ref_id, base_url=base_url)
        if resolved:
            targets = list(id_index.get(resolved, ()))
    return targets


def _node_defines_properties_beyond_id(
    node: Mapping[str, object],
    id_index: Mapping[str, list[dict[str, object]]],
    *,
    base_url: str = "",
    visited_ids: frozenset[str] = frozenset(),
) -> bool:
    """Return True if node has at least one non-empty property beyond @id."""
    for key, val in node.items():
        if key == "@id":
            continue
        if _validate_property_value(
            val,
            id_index,
            base_url=base_url,
            visited_ids=visited_ids,
        )[0]:
            return True
    return False


def _resolve_id_reference(
    ref_id: str,
    id_index: Mapping[str, list[dict[str, object]]],
    *,
    base_url: str = "",
    visited_ids: frozenset[str] = frozenset(),
) -> tuple[bool, Literal["ok", "unresolved", "empty", "cyclic"]]:
    if ref_id in visited_ids:
        return False, "cyclic"
    targets = _lookup_id_targets(ref_id, id_index, base_url=base_url)
    if not targets:
        return False, "unresolved"

    next_visited = visited_ids | {ref_id}
    saw_non_stub = False
    saw_cycle = False
    for target in targets:
        # Ignore pure stub references like {"@id": ref_id} when checking if a definition exists
        non_id_keys = [k for k in target.keys() if k != "@id"]
        if not non_id_keys:
            continue
        saw_non_stub = True
        if _node_defines_properties_beyond_id(
            target,
            id_index,
            base_url=base_url,
            visited_ids=next_visited,
        ):
            return True, "ok"
        # Check if all non-id values were cyclic references
        for key in non_id_keys:
            val = target.get(key)
            nested_ref = _is_id_only_ref(val)
            if nested_ref and nested_ref in next_visited:
                saw_cycle = True

    if saw_cycle:
        return False, "cyclic"
    if not saw_non_stub:
        return False, "unresolved"
    return False, "empty"


def _validate_property_value(
    value: object,
    id_index: Mapping[str, list[dict[str, object]]],
    *,
    base_url: str = "",
    visited_ids: frozenset[str] = frozenset(),
    dangling_refs: list[tuple[str, str]] | None = None,
) -> tuple[bool, bool]:
    """Validate whether a property value is populated, resolving @id-only targets.

    Returns (is_populated, had_dangling_ref).
    """
    if value is None:
        return False, False
    if isinstance(value, str):
        return bool(value.strip()), False
    if isinstance(value, dict):
        ref_id = _is_id_only_ref(value)
        if ref_id is not None:
            resolved, status = _resolve_id_reference(
                ref_id,
                id_index,
                base_url=base_url,
                visited_ids=visited_ids,
            )
            if not resolved:
                if dangling_refs is not None:
                    dangling_refs.append((ref_id, status))
                return False, True
            return True, False
        # Non-ref dict: must have at least one populated property
        return any(
            _validate_property_value(
                child,
                id_index,
                base_url=base_url,
                visited_ids=visited_ids,
            )[0]
            for child in value.values()
        ), False
    if isinstance(value, list):
        if not value:
            return False, False
        any_valid = False
        any_dangling = False
        for item in value:
            valid, dangling = _validate_property_value(
                item,
                id_index,
                base_url=base_url,
                visited_ids=visited_ids,
                dangling_refs=dangling_refs,
            )
            if valid:
                any_valid = True
            if dangling:
                any_dangling = True
        return any_valid, any_dangling
    return True, False


def _collect_jsonld_nodes_with_primacy(
    parsed_blocks: list[object],
    base_url: str = "",
) -> list[tuple[dict[str, object], bool]]:
    """Return (node, is_primary) pairs for all dict nodes across parsed JSON-LD blocks.

    Primary entities include:
    - Top-level block root objects (when not a @graph wrapper)
    - Unreferenced @graph root objects (nodes not referenced via @id by other nodes)
    - Explicit mainEntity and mainEntityOfPage targets (inline or referenced by @id)
    """
    referenced_as_sub: set[str] = set()
    main_entity_target_ids: set[str] = set()

    def _collect_refs(value: object, *, via_main_entity: bool = False) -> None:
        if isinstance(value, dict):
            ref_id = _is_id_only_ref(value)
            if ref_id is not None:
                if via_main_entity:
                    main_entity_target_ids.add(ref_id)
                else:
                    referenced_as_sub.add(ref_id)
                if base_url:
                    resolved = normalize_http_url(ref_id, base_url=base_url)
                    if resolved:
                        if via_main_entity:
                            main_entity_target_ids.add(resolved)
                        else:
                            referenced_as_sub.add(resolved)
                return
            for key, child in value.items():
                if key == "@context":
                    continue
                if key == "@graph":
                    _collect_refs(child, via_main_entity=False)
                else:
                    _collect_refs(child, via_main_entity=(key in _MAIN_ENTITY_FIELDS))
        elif isinstance(value, list):
            for item in value:
                _collect_refs(item, via_main_entity=via_main_entity)

    for block in parsed_blocks:
        _collect_refs(block)

    def _node_matches_id_set(node: Mapping[str, object], id_set: set[str]) -> bool:
        raw_id = node.get("@id")
        if not isinstance(raw_id, str) or not raw_id.strip():
            return False
        cleaned = raw_id.strip()
        if cleaned in id_set:
            return True
        if base_url:
            resolved = normalize_http_url(cleaned, base_url=base_url)
            if resolved and resolved in id_set:
                return True
        return False

    results: list[tuple[dict[str, object], bool]] = []

    def _walk(value: object, *, is_primary: bool) -> None:
        if isinstance(value, dict):
            # If this is a pure @graph container without its own @type, delegate to @graph items
            if "@graph" in value and not _node_types(value):
                graph = value.get("@graph")
                if isinstance(graph, list):
                    graph_dicts = [item for item in graph if isinstance(item, dict)]
                    any_unreferenced = any(
                        _node_matches_id_set(item, main_entity_target_ids)
                        or not _node_matches_id_set(item, referenced_as_sub)
                        for item in graph_dicts
                    )
                    for item in graph_dicts:
                        if _node_matches_id_set(item, main_entity_target_ids):
                            item_primary = True
                        elif not any_unreferenced:
                            # Cycle fallback: all @graph nodes reference each other
                            item_primary = True
                        else:
                            item_primary = not _node_matches_id_set(item, referenced_as_sub)
                        _walk(item, is_primary=item_primary)
                elif isinstance(graph, dict):
                    _walk(graph, is_primary=True)
                for key, child in value.items():
                    if key not in ("@graph", "@context"):
                        _walk(child, is_primary=False)
                return

            results.append((value, is_primary))
            for key, child in value.items():
                if key == "@context":
                    continue
                if key == "@graph" and isinstance(child, list):
                    for item in child:
                        if isinstance(item, dict):
                            item_primary = (
                                _node_matches_id_set(item, main_entity_target_ids)
                                or not _node_matches_id_set(item, referenced_as_sub)
                            )
                            _walk(item, is_primary=item_primary)
                elif key in _MAIN_ENTITY_FIELDS:
                    _walk(child, is_primary=True)
                else:
                    _walk(child, is_primary=False)
        elif isinstance(value, list):
            for item in value:
                _walk(item, is_primary=is_primary)

    for block in parsed_blocks:
        if isinstance(block, list):
            block_dicts = [item for item in block if isinstance(item, dict)]
            any_unreferenced = any(
                _node_matches_id_set(item, main_entity_target_ids)
                or not _node_matches_id_set(item, referenced_as_sub)
                for item in block_dicts
            )
            for item in block_dicts:
                if _node_matches_id_set(item, main_entity_target_ids):
                    item_primary = True
                elif not any_unreferenced:
                    item_primary = True
                else:
                    item_primary = not _node_matches_id_set(item, referenced_as_sub)
                _walk(item, is_primary=item_primary)
        elif isinstance(block, dict):
            _walk(block, is_primary=True)

    return results


def _add_prop_value(target: dict[str, object], prop_name: str, value: object) -> None:
    if value is None:
        return
    if isinstance(value, str) and not value.strip():
        return
    if prop_name not in target:
        target[prop_name] = value
    else:
        existing = target[prop_name]
        if isinstance(existing, list):
            existing.append(value)
        else:
            target[prop_name] = [existing, value]


def _extract_microdata_value(tag: Tag, base_url: str = "") -> str | None:
    name = (tag.name or "").lower()
    if name == "meta":
        content = tag.get("content")
        return content.strip() if isinstance(content, str) and content.strip() else None
    if name in _MICRODATA_SRC_TAGS:
        src = tag.get("src")
        if isinstance(src, str) and src.strip():
            return normalize_http_url(src, base_url=base_url) or src.strip()
        return None
    if name in _MICRODATA_HREF_TAGS:
        href = tag.get("href")
        if isinstance(href, str) and href.strip():
            return normalize_http_url(href, base_url=base_url) or href.strip()
        return None
    if name == "object":
        data = tag.get("data")
        if isinstance(data, str) and data.strip():
            return normalize_http_url(data, base_url=base_url) or data.strip()
        return None
    if name in ("data", "meter"):
        val = tag.get("value")
        return val.strip() if isinstance(val, str) and val.strip() else None
    if name == "time":
        dt = tag.get("datetime")
        if isinstance(dt, str) and dt.strip():
            return dt.strip()
    text = tag.get_text(" ", strip=True)
    return text or None


def _parse_microdata_item(scope_tag: Tag, base_url: str = "") -> dict[str, object] | None:
    raw_itemtype = scope_tag.get("itemtype")
    type_tokens: list[str] = []
    if isinstance(raw_itemtype, str):
        type_tokens = raw_itemtype.split()
    elif isinstance(raw_itemtype, list):
        type_tokens = [tok for tok in raw_itemtype if isinstance(tok, str)]

    schema_types: list[str] = []
    for token in type_tokens:
        if _is_schema_org_url(token):
            normalized = _normalize_schema_term(token)
            if normalized and normalized not in schema_types:
                schema_types.append(normalized)

    if not schema_types:
        return None

    node: dict[str, object] = {
        "@type": schema_types[0] if len(schema_types) == 1 else schema_types
    }
    itemid = scope_tag.get("itemid")
    if isinstance(itemid, str) and itemid.strip():
        node["@id"] = normalize_http_url(itemid, base_url=base_url) or itemid.strip()

    def _collect_props(parent: Tag) -> None:
        for child in parent.children:
            if not isinstance(child, Tag):
                continue
            raw_prop = child.get("itemprop")
            prop_names: list[str] = []
            if isinstance(raw_prop, str):
                prop_names = [p.strip() for p in raw_prop.split() if p.strip()]
            elif isinstance(raw_prop, list):
                prop_names = [p.strip() for p in raw_prop if isinstance(p, str) and p.strip()]

            if child.has_attr("itemscope"):
                if prop_names:
                    nested = _parse_microdata_item(child, base_url=base_url)
                    if nested is not None:
                        for prop_name in prop_names:
                            _add_prop_value(node, _normalize_schema_term(prop_name), nested)
                    else:
                        fallback_val = _extract_microdata_value(child, base_url=base_url)
                        if fallback_val:
                            for prop_name in prop_names:
                                _add_prop_value(node, _normalize_schema_term(prop_name), fallback_val)
                # Stop descending into nested itemscope regardless of itemprop
                continue

            if prop_names:
                val = _extract_microdata_value(child, base_url=base_url)
                if val is not None:
                    for prop_name in prop_names:
                        _add_prop_value(node, _normalize_schema_term(prop_name), val)
            _collect_props(child)

    _collect_props(scope_tag)
    return node


def _extract_microdata_entities(
    scope_tags: Iterable[Tag],
    base_url: str = "",
) -> list[tuple[dict[str, object], bool]]:
    """Extract top-level and nested Schema.org Microdata entities."""
    entities: list[tuple[dict[str, object], bool]] = []

    def _emit_tree(node: dict[str, object], *, is_primary: bool) -> None:
        entities.append((node, is_primary))
        for key, val in node.items():
            if key in ("@type", "@id"):
                continue
            if isinstance(val, dict) and "@type" in val:
                _emit_tree(val, is_primary=(key in _MAIN_ENTITY_FIELDS))
            elif isinstance(val, list):
                for item in val:
                    if isinstance(item, dict) and "@type" in item:
                        _emit_tree(item, is_primary=(key in _MAIN_ENTITY_FIELDS))

    for tag in scope_tags:
        # Skip nested items that belong to an enclosing itemscope via itemprop;
        # they are parsed recursively as nested sub-entities of their parent.
        if tag.get("itemprop") and tag.find_parent(attrs={"itemscope": True}) is not None:
            continue
        parsed = _parse_microdata_item(tag, base_url=base_url)
        if parsed is not None:
            _emit_tree(parsed, is_primary=True)

    return entities


def _active_rdfa_vocab(tag: Tag) -> str | None:
    current: Tag | None = tag
    while isinstance(current, Tag):
        vocab = current.get("vocab")
        if isinstance(vocab, str) and vocab.strip():
            return vocab.strip()
        current = current.parent if isinstance(current.parent, Tag) else None
    return None


def _parse_rdfa_types(tag: Tag, active_vocab: str | None) -> list[str]:
    raw_typeof = tag.get("typeof")
    tokens: list[str] = []
    if isinstance(raw_typeof, str):
        tokens = raw_typeof.split()
    elif isinstance(raw_typeof, list):
        tokens = [tok for tok in raw_typeof if isinstance(tok, str)]

    in_schema_vocab = bool(active_vocab and _is_schema_org_url(active_vocab))
    types: list[str] = []
    for token in tokens:
        cleaned = token.strip()
        if not cleaned:
            continue
        if _is_schema_org_url(cleaned):
            norm = _normalize_schema_term(cleaned)
        elif cleaned.lower().startswith("schema:"):
            norm = cleaned.split(":", 1)[1].strip()
        elif in_schema_vocab and ":" not in cleaned:
            norm = cleaned
        else:
            continue
        if norm and norm not in types:
            types.append(norm)
    return types


def _extract_rdfa_value(tag: Tag, base_url: str = "") -> str | None:
    content = tag.get("content")
    if isinstance(content, str) and content.strip():
        return content.strip()
    resource = tag.get("resource")
    if isinstance(resource, str) and resource.strip():
        return normalize_http_url(resource, base_url=base_url) or resource.strip()
    name = (tag.name or "").lower()
    if name in _RDFA_URL_TAGS:
        href = tag.get("href")
        if isinstance(href, str) and href.strip():
            return normalize_http_url(href, base_url=base_url) or href.strip()
    if name in _RDFA_SRC_TAGS:
        src = tag.get("src")
        if isinstance(src, str) and src.strip():
            return normalize_http_url(src, base_url=base_url) or src.strip()
    if name == "time":
        dt = tag.get("datetime")
        if isinstance(dt, str) and dt.strip():
            return dt.strip()
    text = tag.get_text(" ", strip=True)
    return text or None


def _parse_rdfa_item(
    scope_tag: Tag,
    base_url: str = "",
    inherited_vocab: str | None = None,
) -> dict[str, object] | None:
    own_vocab = scope_tag.get("vocab")
    active_vocab = (
        own_vocab.strip()
        if isinstance(own_vocab, str) and own_vocab.strip()
        else inherited_vocab
    )
    schema_types = _parse_rdfa_types(scope_tag, active_vocab)
    if not schema_types:
        return None

    node: dict[str, object] = {
        "@type": schema_types[0] if len(schema_types) == 1 else schema_types
    }
    raw_id = scope_tag.get("resource") or scope_tag.get("about")
    if isinstance(raw_id, str) and raw_id.strip():
        node["@id"] = normalize_http_url(raw_id, base_url=base_url) or raw_id.strip()

    def _collect_props(parent: Tag, current_vocab: str | None) -> None:
        for child in parent.children:
            if not isinstance(child, Tag):
                continue
            child_vocab_attr = child.get("vocab")
            child_vocab = (
                child_vocab_attr.strip()
                if isinstance(child_vocab_attr, str) and child_vocab_attr.strip()
                else current_vocab
            )
            raw_prop = child.get("property")
            prop_names: list[str] = []
            if isinstance(raw_prop, str):
                prop_names = [p.strip() for p in raw_prop.split() if p.strip()]
            elif isinstance(raw_prop, list):
                prop_names = [p.strip() for p in raw_prop if isinstance(p, str) and p.strip()]

            if child.has_attr("typeof"):
                if prop_names:
                    nested = _parse_rdfa_item(child, base_url=base_url, inherited_vocab=child_vocab)
                    if nested is not None:
                        for prop_name in prop_names:
                            _add_prop_value(node, _normalize_schema_term(prop_name), nested)
                    else:
                        fallback_val = _extract_rdfa_value(child, base_url=base_url)
                        if fallback_val:
                            for prop_name in prop_names:
                                _add_prop_value(node, _normalize_schema_term(prop_name), fallback_val)
                continue

            if prop_names:
                val = _extract_rdfa_value(child, base_url=base_url)
                if val is not None:
                    for prop_name in prop_names:
                        _add_prop_value(node, _normalize_schema_term(prop_name), val)
            _collect_props(child, child_vocab)

    _collect_props(scope_tag, active_vocab)
    return node


def _extract_rdfa_entities(
    typeof_tags: Iterable[Tag],
    base_url: str = "",
) -> list[tuple[dict[str, object], bool]]:
    entities: list[tuple[dict[str, object], bool]] = []

    def _emit_tree(node: dict[str, object], *, is_primary: bool) -> None:
        entities.append((node, is_primary))
        for key, val in node.items():
            if key in ("@type", "@id"):
                continue
            if isinstance(val, dict) and "@type" in val:
                _emit_tree(val, is_primary=(key in _MAIN_ENTITY_FIELDS))
            elif isinstance(val, list):
                for item in val:
                    if isinstance(item, dict) and "@type" in item:
                        _emit_tree(item, is_primary=(key in _MAIN_ENTITY_FIELDS))

    for tag in typeof_tags:
        if tag.get("property") and tag.find_parent(attrs={"typeof": True}) is not None:
            continue
        active_vocab = _active_rdfa_vocab(tag)
        parsed = _parse_rdfa_item(tag, base_url=base_url, inherited_vocab=active_vocab)
        if parsed is not None:
            _emit_tree(parsed, is_primary=True)

    return entities


def _extract_party_names_from_node(value: object) -> Iterable[str]:
    if isinstance(value, str):
        if value.strip():
            yield value.strip()
    elif isinstance(value, dict):
        name = value.get("name")
        if isinstance(name, str) and name.strip():
            yield name.strip()
        elif isinstance(name, list):
            for item in name:
                if isinstance(item, str) and item.strip():
                    yield item.strip()
    elif isinstance(value, list):
        for item in value:
            yield from _extract_party_names_from_node(item)


def _extract_structured_provenance(
    nodes: Iterable[tuple[dict[str, object], bool]],
    *,
    base_url: str,
    authors: list[str],
    grounded_authors: list[str],
    author_profile_urls: list[str],
    publishers: list[str],
    same_as: list[str],
    entity_ids: list[str],
    dates: dict[str, str | None],
) -> None:
    for node, _ in nodes:
        raw_id = node.get("@id")
        if isinstance(raw_id, str) and raw_id.strip():
            _append_unique(entity_ids, raw_id)

        if "author" in node:
            author_val = node["author"]
            for name in _extract_party_names_from_node(author_val):
                _append_unique(authors, name)
            author_items = author_val if isinstance(author_val, list) else [author_val]
            for item in author_items:
                if isinstance(item, dict):
                    has_grounding = False
                    for field_name in ("url", "sameAs", "@id"):
                        raw_ref = item.get(field_name)
                        refs = raw_ref if isinstance(raw_ref, list) else [raw_ref]
                        for ref in refs:
                            normalized = normalize_http_url(ref, base_url=base_url)
                            if normalized:
                                has_grounding = True
                                if not str(ref).strip().startswith("#"):
                                    _append_unique(author_profile_urls, normalized)
                    if has_grounding:
                        for name in _extract_party_names_from_node(item):
                            _append_unique(grounded_authors, name)

        if "publisher" in node:
            for name in _extract_party_names_from_node(node["publisher"]):
                _append_unique(publishers, name)

        if dates["published"] is None and "datePublished" in node:
            raw_pub = node["datePublished"]
            candidates = raw_pub if isinstance(raw_pub, list) else [raw_pub]
            for cand in candidates:
                parsed = _parse_metadata_date(cand)
                if parsed:
                    dates["published"] = parsed
                    break

        if dates["modified"] is None and "dateModified" in node:
            raw_mod = node["dateModified"]
            candidates = raw_mod if isinstance(raw_mod, list) else [raw_mod]
            for cand in candidates:
                parsed = _parse_metadata_date(cand)
                if parsed:
                    dates["modified"] = parsed
                    break

        if "sameAs" in node:
            raw_same_as = node["sameAs"]
            candidates = raw_same_as if isinstance(raw_same_as, list) else [raw_same_as]
            for cand in candidates:
                normalized = normalize_http_url(cand)
                if normalized:
                    _append_unique(same_as, normalized)


def _normalize_title_text(text: str) -> str:
    cleaned = _TITLE_NORM_RE.sub(" ", text.lower())
    return " ".join(cleaned.split())


def _titles_conflict(first: str, second: str) -> bool:
    norm_a = _normalize_title_text(first)
    norm_b = _normalize_title_text(second)
    if not norm_a or not norm_b:
        return False
    if norm_a == norm_b or norm_a in norm_b or norm_b in norm_a:
        return False
    tokens_a = set(norm_a.split())
    tokens_b = set(norm_b.split())
    shorter = min(len(tokens_a), len(tokens_b))
    if shorter == 0:
        return False
    overlap = len(tokens_a & tokens_b)
    return (overlap / shorter) < 0.5


def _extract_primary_jsonld_url(
    node: Mapping[str, object],
    id_index: Mapping[str, list[dict[str, object]]],
    base_url: str = "",
) -> str | None:
    for field_name in ("url", "mainEntityOfPage"):
        val = node.get(field_name)
        if isinstance(val, str):
            resolved = normalize_http_url(val, base_url=base_url)
            if resolved:
                return resolved
        elif isinstance(val, dict):
            nested_url = val.get("url") or val.get("@id")
            if isinstance(nested_url, str):
                # If it's a pure @id reference, check if target has a url property first
                ref_id = _is_id_only_ref(val)
                if ref_id:
                    for target in _lookup_id_targets(ref_id, id_index, base_url=base_url):
                        target_url = target.get("url")
                        if isinstance(target_url, str):
                            resolved = normalize_http_url(target_url, base_url=base_url)
                            if resolved:
                                return resolved
                resolved = normalize_http_url(nested_url, base_url=base_url)
                if resolved:
                    return resolved
    return None


def _extract_primary_jsonld_headline(node: Mapping[str, object]) -> str | None:
    headline = node.get("headline")
    if isinstance(headline, str) and headline.strip():
        return headline.strip()
    if isinstance(headline, list):
        for item in headline:
            if isinstance(item, str) and item.strip():
                return item.strip()
    return None


def _extract_all_types_from_html(html: str, base_url: str = "") -> set[str]:
    soup = BeautifulSoup(html, "html.parser")
    types: set[str] = set()
    microdata_scopes: list[Tag] = []
    rdfa_scopes: list[Tag] = []

    for tag in soup.find_all(True):
        if tag.name == "script" and _is_jsonld_script_type(tag.get("type")):
            try:
                parsed = json.loads(tag.string or tag.get_text())
            except (json.JSONDecodeError, TypeError):
                continue
            for node, _ in _collect_jsonld_nodes_with_primacy([parsed], base_url=base_url):
                types.update(_node_types(node))
        if tag.has_attr("itemscope"):
            microdata_scopes.append(tag)
        if tag.has_attr("typeof"):
            rdfa_scopes.append(tag)

    for node, _ in _extract_microdata_entities(microdata_scopes, base_url=base_url):
        types.update(_node_types(node))
    for node, _ in _extract_rdfa_entities(rdfa_scopes, base_url=base_url):
        types.update(_node_types(node))

    return types


def extract_page_metadata(
    html: str,
    *,
    base_url: str = "",
    rendered_html: str | None = None,
    soup: BeautifulSoup | None = None,
) -> ExtractedMetadata:
    """Extract and validate structured metadata in a single BeautifulSoup pass."""
    parsed_soup = soup if soup is not None else BeautifulSoup(html or "", "html.parser")

    types: set[str] = set()
    script_count = 0
    invalid_script_count = 0
    valid_context_count = 0
    entity_checks: list[EntityCheck] = []
    has_entity_links = False
    issues: list[str] = []
    detected_format_set: set[str] = set()

    html_title: str | None = None
    canonical_url: str | None = None
    opengraph: dict[str, str] = {}
    twitter_cards: dict[str, str] = {}
    scholarly_citation: dict[str, list[str]] = {}
    og_authors: list[str] = []
    og_publishers: list[str] = []
    twitter_authors: list[str] = []
    twitter_publishers: list[str] = []
    citation_authors: list[str] = []
    citation_publishers: list[str] = []

    parsed_jsonld_blocks: list[object] = []
    microdata_scopes: list[Tag] = []
    rdfa_scopes: list[Tag] = []

    # Single DOM traversal to collect scripts, meta tags, title, canonical, Microdata, and RDFa roots
    for tag in parsed_soup.find_all(True):
        tag_name = (tag.name or "").lower()

        if tag_name == "title" and html_title is None:
            text = tag.get_text(" ", strip=True)
            if text:
                html_title = text

        elif tag_name == "link" and canonical_url is None:
            if "canonical" in rel_tokens(tag.get("rel")):
                canonical_url = normalize_http_url(tag.get("href"), base_url=base_url)

        elif tag_name == "meta":
            raw_prop = tag.get("property")
            raw_name = tag.get("name")
            raw_content = tag.get("content")
            if not isinstance(raw_content, str) or not raw_content.strip():
                continue
            content = raw_content.strip()
            prop_lower = raw_prop.strip().lower() if isinstance(raw_prop, str) else ""
            name_lower = raw_name.strip().lower() if isinstance(raw_name, str) else ""
            meta_key = prop_lower or name_lower
            if not meta_key:
                continue

            # OpenGraph (og:*, article:*)
            og_key = (
                prop_lower
                if prop_lower.startswith(("og:", "article:"))
                else (name_lower if name_lower.startswith(("og:", "article:")) else "")
            )
            if og_key:
                detected_format_set.add("opengraph")
                if og_key not in opengraph:
                    opengraph[og_key] = content
                if og_key == "article:author" and not content.lower().startswith(("http://", "https://")):
                    _append_unique(og_authors, content)
                elif og_key in ("article:publisher", "og:site_name") and not content.lower().startswith(
                    ("http://", "https://")
                ):
                    _append_unique(og_publishers, content)

            # Twitter Cards (twitter:*)
            tw_key = (
                name_lower
                if name_lower.startswith("twitter:")
                else (prop_lower if prop_lower.startswith("twitter:") else "")
            )
            if tw_key:
                detected_format_set.add("twitter-cards")
                if tw_key not in twitter_cards:
                    twitter_cards[tw_key] = content
                if tw_key == "twitter:creator":
                    _append_unique(twitter_authors, content)
                elif tw_key == "twitter:site":
                    _append_unique(twitter_publishers, content)

            # Scholarly citation (citation_*, DC.*, dcterms.*)
            cit_key = (
                name_lower
                if name_lower.startswith(("citation_", "dc.", "dcterms."))
                else (prop_lower if prop_lower.startswith(("citation_", "dc.", "dcterms.")) else "")
            )
            if cit_key:
                detected_format_set.add("citation")
                bucket = scholarly_citation.setdefault(cit_key, [])
                _append_unique(bucket, content)
                if cit_key in _CITATION_AUTHOR_KEYS:
                    _append_unique(citation_authors, content)
                elif cit_key in _CITATION_PUBLISHER_KEYS:
                    _append_unique(citation_publishers, content)

        elif tag_name == "script" and _is_jsonld_script_type(tag.get("type")):
            script_count += 1
            detected_format_set.add("json-ld")
            try:
                parsed = json.loads(tag.string or tag.get_text())
            except (json.JSONDecodeError, TypeError):
                invalid_script_count += 1
                issues.append(f"JSON-LD block #{script_count} contains invalid JSON.")
                continue

            if _block_has_valid_context(parsed):
                valid_context_count += 1
            else:
                issues.append(f"JSON-LD block #{script_count} is missing a valid schema.org @context.")

            parsed_jsonld_blocks.append(parsed)

        if tag.has_attr("itemscope"):
            microdata_scopes.append(tag)
        if tag.has_attr("typeof"):
            rdfa_scopes.append(tag)

    # Pass 1: Index all @id definitions across all JSON-LD blocks on the page
    id_index = _index_jsonld_ids(parsed_jsonld_blocks, base_url=base_url)

    # Pass 2: Evaluate JSON-LD entities with @id resolution and primary/nested separation
    jsonld_nodes = _collect_jsonld_nodes_with_primacy(parsed_jsonld_blocks, base_url=base_url)
    recorded_dangling_issues: set[str] = set()
    primary_jsonld_nodes: list[dict[str, object]] = []

    def _record_dangling_issue(
        owner_label: str,
        field_name: str,
        ref_id: str,
        status: str,
    ) -> None:
        if status == "empty":
            msg = f"{owner_label}.{field_name} references empty @id target '{ref_id}'."
        elif status == "cyclic":
            msg = f"{owner_label}.{field_name} has cyclic @id reference '{ref_id}'."
        else:
            msg = f"{owner_label}.{field_name} references unresolved @id '{ref_id}'."
        if msg not in recorded_dangling_issues:
            recorded_dangling_issues.add(msg)
            issues.append(msg)

    for node, is_primary in jsonld_nodes:
        if is_primary:
            primary_jsonld_nodes.append(node)

        own_id = node.get("@id")
        own_id_str = own_id.strip() if isinstance(own_id, str) and own_id.strip() else None
        initial_visited = frozenset({own_id_str}) if own_id_str else frozenset()

        node_types = _node_types(node)
        owner_label = node_types[0] if node_types else (own_id_str or "JSON-LD node")

        # Validate non-required properties too so every unresolved @id in @graph is flagged
        for prop_key, prop_val in node.items():
            if prop_key in ("@id", "@type", "@context", "@graph"):
                continue
            prop_dangling: list[tuple[str, str]] = []
            _validate_property_value(
                prop_val,
                id_index,
                base_url=base_url,
                visited_ids=initial_visited,
                dangling_refs=prop_dangling,
            )
            for ref_id, status in prop_dangling:
                _record_dangling_issue(owner_label, prop_key, ref_id, status)

        node_has_links = any(
            _validate_property_value(
                node.get(field_name),
                id_index,
                base_url=base_url,
                visited_ids=initial_visited,
            )[0]
            for field_name in ENTITY_LINK_FIELDS
        )
        if node_has_links:
            has_entity_links = True

        for entity_type in node_types:
            types.add(entity_type)
            required_fields = ENTITY_REQUIRED_PROPERTIES.get(entity_type)
            if required_fields is not None:
                missing: list[str] = []
                for req_field in required_fields:
                    dangling_refs: list[tuple[str, str]] = []
                    is_populated, _ = _validate_property_value(
                        node.get(req_field),
                        id_index,
                        base_url=base_url,
                        visited_ids=initial_visited,
                        dangling_refs=dangling_refs,
                    )
                    for ref_id, status in dangling_refs:
                        _record_dangling_issue(entity_type, req_field, ref_id, status)
                    if not is_populated:
                        missing.append(req_field)

                entity_checks.append(
                    EntityCheck(
                        entity_type=entity_type,
                        complete=len(missing) == 0,
                        missing_properties=missing,
                        has_entity_links=node_has_links,
                        is_primary=is_primary,
                        source_format="json-ld",
                        entity_id=own_id_str,
                    )
                )
                if missing:
                    scope_label = "Primary " if is_primary else "Nested "
                    issues.append(
                        f"{scope_label}{entity_type} is missing required properties: {', '.join(missing)}."
                    )

    # Evaluate Microdata and RDFa entities with the same entity checks
    microdata_nodes = _extract_microdata_entities(microdata_scopes, base_url=base_url)
    if microdata_nodes:
        detected_format_set.add("microdata")
    rdfa_nodes = _extract_rdfa_entities(rdfa_scopes, base_url=base_url)
    if rdfa_nodes:
        detected_format_set.add("rdfa")

    for source_fmt, extracted_nodes in (
        ("microdata", microdata_nodes),
        ("rdfa", rdfa_nodes),
    ):
        for node, is_primary in extracted_nodes:
            own_id = node.get("@id")
            own_id_str = own_id.strip() if isinstance(own_id, str) and own_id.strip() else None
            node_has_links = any(
                _has_concrete_value(node.get(field_name)) for field_name in ENTITY_LINK_FIELDS
            )
            if node_has_links:
                has_entity_links = True

            for entity_type in _node_types(node):
                types.add(entity_type)
                required_fields = ENTITY_REQUIRED_PROPERTIES.get(entity_type)
                if required_fields is not None:
                    missing = [
                        req_field
                        for req_field in required_fields
                        if not _has_concrete_value(node.get(req_field))
                    ]
                    entity_checks.append(
                        EntityCheck(
                            entity_type=entity_type,
                            complete=len(missing) == 0,
                            missing_properties=missing,
                            has_entity_links=node_has_links,
                            is_primary=is_primary,
                            source_format=source_fmt,
                            entity_id=own_id_str,
                        )
                    )
                    if missing:
                        scope_label = "Primary " if is_primary else "Nested "
                        issues.append(
                            f"{scope_label}{entity_type} ({source_fmt}) is missing required properties: {', '.join(missing)}."
                        )

    # Cross-format consistency checks (URLs and titles/headlines)
    og_url = normalize_http_url(opengraph.get("og:url"), base_url=base_url)
    og_title = opengraph.get("og:title")

    if canonical_url and og_url:
        if normalize_url_for_comparison(canonical_url) != normalize_url_for_comparison(og_url):
            issues.append(
                f"OpenGraph og:url ({og_url}) conflicts with canonical URL ({canonical_url})."
            )

    if html_title and og_title and _titles_conflict(html_title, og_title):
        issues.append(
            f"OpenGraph og:title ('{og_title}') conflicts with HTML <title> ('{html_title}')."
        )

    for primary_node in primary_jsonld_nodes:
        primary_types = _node_types(primary_node)
        primary_label = primary_types[0] if primary_types else "JSON-LD entity"

        jsonld_url = _extract_primary_jsonld_url(primary_node, id_index, base_url=base_url)
        if jsonld_url:
            norm_jsonld_url = normalize_url_for_comparison(jsonld_url)
            if canonical_url and norm_jsonld_url != normalize_url_for_comparison(canonical_url):
                issues.append(
                    f"Primary JSON-LD {primary_label} URL ({jsonld_url}) conflicts with canonical URL ({canonical_url})."
                )
            if og_url and norm_jsonld_url != normalize_url_for_comparison(og_url):
                issues.append(
                    f"Primary JSON-LD {primary_label} URL ({jsonld_url}) conflicts with og:url ({og_url})."
                )

        jsonld_headline = _extract_primary_jsonld_headline(primary_node)
        if jsonld_headline:
            if html_title and _titles_conflict(jsonld_headline, html_title):
                issues.append(
                    f"Primary JSON-LD {primary_label} headline ('{jsonld_headline}') conflicts with HTML <title> ('{html_title}')."
                )
            if og_title and _titles_conflict(jsonld_headline, og_title):
                issues.append(
                    f"Primary JSON-LD {primary_label} headline ('{jsonld_headline}') conflicts with og:title ('{og_title}')."
                )

    has_microdata_or_rdfa = bool(microdata_nodes or rdfa_nodes)
    if script_count == 0 and not has_microdata_or_rdfa:
        issues.append("No JSON-LD structured data blocks were found in raw HTML.")
    elif not entity_checks:
        issues.append("No supported Schema.org entity types were found in structured data markup.")

    rendered_only_types: list[str] | None = None
    if rendered_html is not None:
        rendered_types = _extract_all_types_from_html(rendered_html, base_url=base_url)
        rendered_only_types = sorted(rendered_types - types)
        if rendered_only_types:
            issues.append(
                f"Rendered-only JSON-LD types detected after JavaScript execution: {', '.join(rendered_only_types)}."
            )

    primary_checks = [check for check in entity_checks if check.is_primary]
    has_valid_jsonld = (
        script_count > 0
        and invalid_script_count == 0
        and valid_context_count == script_count
    )
    has_valid_non_jsonld_schema = script_count == 0 and any(
        check.source_format in ("microdata", "rdfa") and check.is_primary and check.complete
        for check in entity_checks
    )
    schema_passed = (has_valid_jsonld or has_valid_non_jsonld_schema) and any(
        check.complete for check in primary_checks
    )

    detected_formats = [fmt for fmt in _FORMAT_ORDER if fmt in detected_format_set]

    schema_report = SchemaReport(
        script_count=script_count,
        types=sorted(types),
        key_entities={entity: entity in types for entity in KEY_ENTITIES},
        invalid_script_count=invalid_script_count,
        passed=schema_passed,
        valid_context_count=valid_context_count,
        entity_checks=entity_checks,
        has_entity_links=has_entity_links,
        rendered_only_types=rendered_only_types,
        issues=issues,
        detected_formats=detected_formats,
        opengraph=opengraph,
        twitter_cards=twitter_cards,
        scholarly_citation=scholarly_citation,
    )

    # Extract provenance signals from Microdata, RDFa, OpenGraph, Twitter Cards, and scholarly citations
    structured_authors: list[str] = []
    structured_grounded_authors: list[str] = []
    structured_author_profile_urls: list[str] = []
    structured_publishers: list[str] = []
    structured_same_as: list[str] = []
    structured_entity_ids: list[str] = []
    structured_dates: dict[str, str | None] = {"published": None, "modified": None}

    _extract_structured_provenance(
        (*microdata_nodes, *rdfa_nodes),
        base_url=base_url,
        authors=structured_authors,
        grounded_authors=structured_grounded_authors,
        author_profile_urls=structured_author_profile_urls,
        publishers=structured_publishers,
        same_as=structured_same_as,
        entity_ids=structured_entity_ids,
        dates=structured_dates,
    )

    meta_authors: list[str] = []
    for author in (*citation_authors, *og_authors, *twitter_authors):
        _append_unique(meta_authors, author)

    meta_publishers: list[str] = []
    for pub in (*citation_publishers, *og_publishers, *twitter_publishers):
        _append_unique(meta_publishers, pub)

    meta_published_date: str | None = None
    for key in _CITATION_PUBLISHED_DATE_KEYS:
        for raw_val in scholarly_citation.get(key, ()):
            parsed_date = _parse_metadata_date(raw_val)
            if parsed_date:
                meta_published_date = parsed_date
                break
        if meta_published_date:
            break

    meta_modified_date: str | None = None
    for key in _CITATION_MODIFIED_DATE_KEYS:
        for raw_val in scholarly_citation.get(key, ()):
            parsed_date = _parse_metadata_date(raw_val)
            if parsed_date:
                meta_modified_date = parsed_date
                break
        if meta_modified_date:
            break

    return ExtractedMetadata(
        schema_report=schema_report,
        detected_formats=detected_formats,
        opengraph=opengraph,
        twitter_cards=twitter_cards,
        scholarly_citation=scholarly_citation,
        structured_authors=structured_authors,
        structured_grounded_authors=structured_grounded_authors,
        structured_author_profile_urls=structured_author_profile_urls,
        structured_publishers=structured_publishers,
        structured_published_date=structured_dates["published"],
        structured_modified_date=structured_dates["modified"],
        structured_same_as=structured_same_as,
        structured_entity_ids=structured_entity_ids,
        meta_authors=meta_authors,
        meta_publishers=meta_publishers,
        meta_published_date=meta_published_date,
        meta_modified_date=meta_modified_date,
    )
