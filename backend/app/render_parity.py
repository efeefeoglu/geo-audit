"""Raw-vs-rendered HTML parity analyzer across directives, metadata, schema, and structure."""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Literal
from urllib.parse import urlsplit

from bs4 import BeautifulSoup, Tag

from .ai_policy import parse_tdm_from_html
from .config import Settings, settings
from .content_structure import analyze_content_structure
from .dom_snapshot import (
    DOMSnapshot,
    NON_CONTENT_TAGS,
    build_dom_snapshot,
    is_excluded_node,
)
from .metadata_extractor import extract_page_metadata
from .models import (
    ContentStructureReport,
    EntityCheck,
    HreflangLink,
    PageDirective,
    ProvenanceReport,
    SchemaReport,
    TDMSignal,
    ValidationFinding,
)
from .provenance import (
    normalize_http_url,
    normalize_url_for_comparison,
    rel_tokens,
)


@dataclass(frozen=True)
class RenderParityResult:
    """Structured result of comparing raw HTML against JavaScript-rendered HTML."""

    parity_passed: bool
    directive_parity: bool
    metadata_parity: bool
    schema_parity: bool
    structure_parity: bool
    findings: list[ValidationFinding] = field(default_factory=list)


def _normalize_whitespace(value: str | None) -> str | None:
    if not isinstance(value, str):
        return None
    normalized = " ".join(value.split())
    return normalized if normalized else None


def _normalize_lang(value: str | None) -> str | None:
    cleaned = _normalize_whitespace(value)
    return cleaned.lower() if cleaned else None


def _normalize_url_or_none(url: str | None) -> str | None:
    if not isinstance(url, str) or not url.strip():
        return None
    return normalize_url_for_comparison(url)


def _normalize_host(url: str) -> str | None:
    if not url:
        return None
    try:
        parsed = urlsplit(url)
    except ValueError:
        return None
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
        return None
    return parsed.hostname.lower().rstrip(".")


def _delta_severity(delta: int, error_threshold: int) -> Literal["error", "warning"]:
    if error_threshold > 0 and delta >= error_threshold:
        return "error"
    return "warning"


def _is_decorative_role(tag: Tag) -> bool:
    raw_role = tag.get("role")
    if isinstance(raw_role, str):
        tokens = {token.lower() for token in raw_role.split()}
    elif isinstance(raw_role, list):
        tokens = {str(token).strip().lower() for token in raw_role}
    else:
        tokens = set()
    return bool(tokens & {"presentation", "none"})


def _extract_normalized_link_urls(
    links: Iterable[Tag],
    base_url: str,
    *,
    internal_only: bool = False,
) -> set[str]:
    effective_base = base_url if base_url else "https://parity.local"
    base_host = _normalize_host(effective_base)
    urls: set[str] = set()
    for link in links:
        raw_href = link.get("href")
        if not isinstance(raw_href, str):
            continue
        href = raw_href.strip()
        if not href or href.startswith("#"):
            continue
        resolved = normalize_http_url(href, base_url=effective_base)
        if not resolved:
            continue
        if internal_only:
            target_host = _normalize_host(resolved)
            if target_host is None or base_host is None or target_host != base_host:
                continue
        urls.add(normalize_url_for_comparison(resolved))
    return urls


def _extract_nav_links(snapshot: DOMSnapshot, base_url: str) -> set[str]:
    nav_anchors: list[Tag] = []
    for nav in snapshot.body_scope.find_all("nav"):
        if is_excluded_node(nav, excluded_tags=NON_CONTENT_TAGS):
            continue
        for anchor in nav.find_all("a"):
            if not is_excluded_node(anchor, excluded_tags=NON_CONTENT_TAGS):
                nav_anchors.append(anchor)
    return _extract_normalized_link_urls(nav_anchors, base_url, internal_only=False)


def _extract_internal_links(snapshot: DOMSnapshot, base_url: str) -> set[str]:
    return _extract_normalized_link_urls(
        snapshot.iter_primary_elements("a"),
        base_url,
        internal_only=True,
    )


def _count_primary_table_rows(snapshot: DOMSnapshot) -> int:
    primary_excluded = snapshot.primary_excluded_tags
    total = 0
    for table in snapshot.iter_primary_elements("table"):
        if _is_decorative_role(table):
            continue
        for row in table.find_all("tr"):
            if is_excluded_node(row, excluded_tags=primary_excluded):
                continue
            if row.find_parent("table") is table:
                total += 1
    return total


def _count_primary_list_items(snapshot: DOMSnapshot) -> int:
    primary_excluded = snapshot.primary_excluded_tags
    list_tags = ("ul", "ol", "dl")
    total = 0
    for list_el in snapshot.iter_primary_elements(list_tags):
        item_tags = ("dt", "dd") if list_el.name == "dl" else ("li",)
        for item in list_el.find_all(item_tags):
            if is_excluded_node(item, excluded_tags=primary_excluded):
                continue
            if item.find_parent(list_tags) is list_el:
                total += 1
    return total


def _normalize_meta_value(value: str) -> str:
    cleaned = " ".join(value.split())
    parts = urlsplit(cleaned)
    if parts.scheme.lower() in {"http", "https"} and parts.netloc:
        return normalize_url_for_comparison(cleaned)
    return cleaned


def _format_directive_label(directive: str, target: str | None) -> str:
    if target:
        return f"{target}:{directive}"
    return directive


def _extract_meta_directives(html: str) -> list[PageDirective]:
    from .auditor import _parse_page_directives

    return [
        d
        for d in _parse_page_directives(None, html)
        if d.source == "meta"
    ]


def _normalize_directive_map(
    directives: Sequence[PageDirective],
) -> dict[tuple[str, str | None], str]:
    normalized: dict[tuple[str, str | None], str] = {}
    for item in directives:
        if item.source != "meta":
            continue
        dir_key = item.directive.strip().lower()
        target_display = item.target.strip() if item.target else None
        target_key = target_display.lower() if target_display else None
        if target_key in {"*", "all", "robots"}:
            target_key = None
            target_display = None
        key = (dir_key, target_key)
        if key not in normalized:
            normalized[key] = _format_directive_label(dir_key, target_display)
    return normalized


def _extract_head_links_and_lang(
    soup: BeautifulSoup,
    base_url: str,
) -> tuple[str | None, str | None, list[HreflangLink]]:
    html_lang: str | None = None
    html_tag = soup.find("html")
    if html_tag is not None:
        raw_lang = html_tag.get("lang")
        if isinstance(raw_lang, str) and raw_lang.strip():
            html_lang = raw_lang.strip()

    canonical_url: str | None = None
    hreflang_links: list[HreflangLink] = []
    seen_hreflang: set[tuple[str, str]] = set()

    for tag in soup.find_all("link"):
        tokens = rel_tokens(tag.get("rel"))
        if canonical_url is None and "canonical" in tokens:
            canonical_url = normalize_http_url(tag.get("href"), base_url=base_url)
        if "alternate" in tokens:
            raw_hreflang = tag.get("hreflang")
            if isinstance(raw_hreflang, str) and raw_hreflang.strip():
                resolved_href = normalize_http_url(tag.get("href"), base_url=base_url)
                if resolved_href:
                    cleaned_hreflang = raw_hreflang.strip()
                    dedup_key = (cleaned_hreflang.lower(), resolved_href)
                    if dedup_key not in seen_hreflang:
                        seen_hreflang.add(dedup_key)
                        hreflang_links.append(
                            HreflangLink(
                                hreflang=cleaned_hreflang,
                                url=resolved_href,
                            )
                        )

    return canonical_url, html_lang, hreflang_links


def _compare_directives(
    raw_html: str,
    rendered_html: str,
    base_url: str,
    *,
    raw_meta_directives: Sequence[PageDirective] | None = None,
    raw_tdm_meta: TDMSignal | None = None,
    has_raw_tdm_meta: bool = False,
    raw_snapshot: DOMSnapshot | None = None,
    rendered_snapshot: DOMSnapshot | None = None,
) -> list[ValidationFinding]:
    findings: list[ValidationFinding] = []

    raw_directives = (
        list(raw_meta_directives)
        if raw_meta_directives is not None
        else _extract_meta_directives(raw_html)
    )
    rendered_directives = _extract_meta_directives(rendered_html)

    raw_map = _normalize_directive_map(raw_directives)
    rendered_map = _normalize_directive_map(rendered_directives)

    added_keys = sorted(set(rendered_map) - set(raw_map))
    removed_keys = sorted(set(raw_map) - set(rendered_map))

    if added_keys:
        labels = [rendered_map[k] for k in added_keys]
        findings.append(
            ValidationFinding(
                code="robots_meta_directive_added",
                severity="error",
                message=(
                    "Client-side JavaScript injected robots meta directive(s) absent from raw HTML: "
                    f"{', '.join(labels)}."
                ),
                target=", ".join(labels),
            )
        )

    if removed_keys:
        labels = [raw_map[k] for k in removed_keys]
        findings.append(
            ValidationFinding(
                code="robots_meta_directive_removed",
                severity="error",
                message=(
                    "Client-side JavaScript removed robots meta directive(s) present in raw HTML: "
                    f"{', '.join(labels)}."
                ),
                target=", ".join(labels),
            )
        )

    if has_raw_tdm_meta:
        raw_tdm = raw_tdm_meta
    else:
        raw_tdm, _ = parse_tdm_from_html(raw_html, base_url=base_url)
    rendered_tdm, _ = parse_tdm_from_html(rendered_html, base_url=base_url)

    raw_res = raw_tdm.reservation if raw_tdm is not None else None
    rendered_res = rendered_tdm.reservation if rendered_tdm is not None else None
    raw_policy = _normalize_url_or_none(raw_tdm.policy_url if raw_tdm is not None else None)
    rendered_policy = _normalize_url_or_none(rendered_tdm.policy_url if rendered_tdm is not None else None)

    if raw_res != rendered_res:
        findings.append(
            ValidationFinding(
                code="tdm_meta_parity_mismatch",
                severity="error",
                message=(
                    "Client-side JavaScript changed HTML meta tdm-reservation from "
                    f"'{raw_res or 'none'}' to '{rendered_res or 'none'}'."
                ),
                target="tdm-reservation",
            )
        )
    elif raw_policy != rendered_policy:
        findings.append(
            ValidationFinding(
                code="tdm_meta_parity_mismatch",
                severity="warning",
                message=(
                    "Client-side JavaScript changed HTML meta tdm-policy URL from "
                    f"'{raw_tdm.policy_url if raw_tdm and raw_tdm.policy_url else 'none'}' to "
                    f"'{rendered_tdm.policy_url if rendered_tdm and rendered_tdm.policy_url else 'none'}'."
                ),
                target="tdm-policy",
            )
        )

    if raw_snapshot is not None and rendered_snapshot is not None:
        raw_ns_elements = raw_snapshot.data_nosnippet_element_count
        rendered_ns_elements = rendered_snapshot.data_nosnippet_element_count
        raw_ns_words = raw_snapshot.data_nosnippet_primary_word_count
        rendered_ns_words = rendered_snapshot.data_nosnippet_primary_word_count

        if rendered_ns_words > raw_ns_words:
            delta_words = rendered_ns_words - raw_ns_words
            findings.append(
                ValidationFinding(
                    code="data_nosnippet_added",
                    severity="error",
                    message=(
                        f"Client-side JavaScript added data-nosnippet exclusions covering {delta_words} "
                        f"additional primary word(s) (raw: {raw_ns_words} words across {raw_ns_elements} "
                        f"element(s), rendered: {rendered_ns_words} words across {rendered_ns_elements} element(s))."
                    ),
                    target="data-nosnippet",
                )
            )
        elif rendered_ns_words < raw_ns_words:
            delta_words = raw_ns_words - rendered_ns_words
            findings.append(
                ValidationFinding(
                    code="data_nosnippet_removed",
                    severity="error",
                    message=(
                        f"Client-side JavaScript removed data-nosnippet exclusions covering {delta_words} "
                        f"primary word(s) (raw: {raw_ns_words} words across {raw_ns_elements} "
                        f"element(s), rendered: {rendered_ns_words} words across {rendered_ns_elements} element(s))."
                    ),
                    target="data-nosnippet",
                )
            )
        elif rendered_ns_elements > raw_ns_elements:
            delta_elements = rendered_ns_elements - raw_ns_elements
            findings.append(
                ValidationFinding(
                    code="data_nosnippet_added",
                    severity="warning",
                    message=(
                        f"Client-side JavaScript added {delta_elements} data-nosnippet element(s) "
                        f"(raw: {raw_ns_elements}, rendered: {rendered_ns_elements})."
                    ),
                    target="data-nosnippet",
                )
            )
        elif rendered_ns_elements < raw_ns_elements:
            delta_elements = raw_ns_elements - rendered_ns_elements
            findings.append(
                ValidationFinding(
                    code="data_nosnippet_removed",
                    severity="warning",
                    message=(
                        f"Client-side JavaScript removed {delta_elements} data-nosnippet element(s) "
                        f"(raw: {raw_ns_elements}, rendered: {rendered_ns_elements})."
                    ),
                    target="data-nosnippet",
                )
            )

    return findings


def _compare_metadata(
    raw_html: str,
    rendered_soup: BeautifulSoup,
    base_url: str,
    raw_snapshot: DOMSnapshot,
    rendered_snapshot: DOMSnapshot,
    raw_provenance: ProvenanceReport | None,
) -> list[ValidationFinding]:
    findings: list[ValidationFinding] = []

    if raw_provenance is not None:
        raw_canonical = raw_provenance.canonical_url
        raw_lang = raw_provenance.html_lang
        raw_hreflangs = list(raw_provenance.hreflang_links)
    else:
        raw_soup = BeautifulSoup(raw_html or "", "html.parser")
        raw_canonical, raw_lang, raw_hreflangs = _extract_head_links_and_lang(raw_soup, base_url)

    rendered_canonical, rendered_lang, rendered_hreflangs = _extract_head_links_and_lang(
        rendered_soup,
        base_url,
    )

    norm_raw_canonical = _normalize_url_or_none(raw_canonical)
    norm_rendered_canonical = _normalize_url_or_none(rendered_canonical)
    if norm_raw_canonical != norm_rendered_canonical:
        if norm_raw_canonical is None and norm_rendered_canonical is not None:
            msg = f"Canonical link ({rendered_canonical}) was injected only after JavaScript rendering."
        elif norm_raw_canonical is not None and norm_rendered_canonical is None:
            msg = f"Canonical link ({raw_canonical}) was removed during JavaScript rendering."
        else:
            msg = (
                f"Canonical URL changed after JavaScript rendering from '{raw_canonical}' "
                f"to '{rendered_canonical}'."
            )
        findings.append(
            ValidationFinding(
                code="canonical_parity_mismatch",
                severity="error",
                message=msg,
                target=rendered_canonical or raw_canonical,
            )
        )

    raw_title = _normalize_whitespace(raw_snapshot.head_metadata.title)
    rendered_title = _normalize_whitespace(rendered_snapshot.head_metadata.title)
    if raw_title != rendered_title:
        if raw_title is None and rendered_title is not None:
            msg = f"<title> ('{rendered_title}') was injected only after JavaScript rendering."
        elif raw_title is not None and rendered_title is None:
            msg = f"<title> ('{raw_title}') was removed during JavaScript rendering."
        else:
            msg = f"<title> changed after JavaScript rendering from '{raw_title}' to '{rendered_title}'."
        findings.append(
            ValidationFinding(
                code="title_parity_mismatch",
                severity="warning",
                message=msg,
                target="title",
            )
        )

    raw_desc = _normalize_whitespace(raw_snapshot.head_metadata.meta_description)
    rendered_desc = _normalize_whitespace(rendered_snapshot.head_metadata.meta_description)
    if raw_desc != rendered_desc:
        if raw_desc is None and rendered_desc is not None:
            msg = '<meta name="description"> was injected only after JavaScript rendering.'
        elif raw_desc is not None and rendered_desc is None:
            msg = '<meta name="description"> was removed during JavaScript rendering.'
        else:
            msg = '<meta name="description"> content changed after JavaScript rendering.'
        findings.append(
            ValidationFinding(
                code="meta_description_parity_mismatch",
                severity="warning",
                message=msg,
                target="meta[name=description]",
            )
        )

    norm_raw_lang = _normalize_lang(raw_lang)
    norm_rendered_lang = _normalize_lang(rendered_lang)
    if norm_raw_lang != norm_rendered_lang:
        findings.append(
            ValidationFinding(
                code="html_lang_parity_mismatch",
                severity="warning",
                message=(
                    f"html[lang] changed after JavaScript rendering from '{raw_lang or 'none'}' "
                    f"to '{rendered_lang or 'none'}'."
                ),
                target="html[lang]",
            )
        )

    def _hreflang_set(links: Sequence[HreflangLink]) -> dict[tuple[str, str], str]:
        result: dict[tuple[str, str], str] = {}
        for link in links:
            lang_key = link.hreflang.strip().lower()
            url_key = normalize_url_for_comparison(link.url)
            key = (lang_key, url_key)
            if key not in result:
                result[key] = f"{link.hreflang} -> {link.url}"
        return result

    raw_hreflang_map = _hreflang_set(raw_hreflangs)
    rendered_hreflang_map = _hreflang_set(rendered_hreflangs)
    added_hreflang = sorted(set(rendered_hreflang_map) - set(raw_hreflang_map))
    removed_hreflang = sorted(set(raw_hreflang_map) - set(rendered_hreflang_map))
    if added_hreflang or removed_hreflang:
        details: list[str] = []
        if added_hreflang:
            details.append(f"added {len(added_hreflang)}")
        if removed_hreflang:
            details.append(f"removed {len(removed_hreflang)}")
        findings.append(
            ValidationFinding(
                code="hreflang_parity_mismatch",
                severity="warning",
                message=(
                    f"hreflang alternate links diverged after JavaScript rendering ({', '.join(details)})."
                ),
                target="link[rel=alternate][hreflang]",
            )
        )

    return findings


def _compare_meta_dict(
    raw_tags: Mapping[str, str],
    rendered_tags: Mapping[str, str],
) -> tuple[list[str], list[str], list[str]]:
    raw_norm = {
        k.strip().lower(): _normalize_meta_value(v)
        for k, v in raw_tags.items()
        if isinstance(k, str) and isinstance(v, str) and k.strip() and v.strip()
    }
    rendered_norm = {
        k.strip().lower(): _normalize_meta_value(v)
        for k, v in rendered_tags.items()
        if isinstance(k, str) and isinstance(v, str) and k.strip() and v.strip()
    }
    added = sorted(set(rendered_norm) - set(raw_norm))
    removed = sorted(set(raw_norm) - set(rendered_norm))
    changed = sorted(
        k for k in (set(raw_norm) & set(rendered_norm)) if raw_norm[k] != rendered_norm[k]
    )
    return added, removed, changed


def _compare_entity_checks(
    raw_checks: Sequence[EntityCheck],
    rendered_checks: Sequence[EntityCheck],
) -> list[ValidationFinding]:
    findings: list[ValidationFinding] = []

    def _group_by_key(checks: Sequence[EntityCheck]) -> dict[tuple[str, str | None], list[EntityCheck]]:
        grouped: dict[tuple[str, str | None], list[EntityCheck]] = {}
        for check in checks:
            key = (check.entity_type, check.entity_id)
            grouped.setdefault(key, []).append(check)
        return grouped

    raw_by_id = _group_by_key(raw_checks)
    rendered_by_id = _group_by_key(rendered_checks)

    matched_types_by_id: set[str] = set()

    def _inspect_pair(entity_type: str, raw_list: list[EntityCheck], rendered_list: list[EntityCheck], target: str) -> None:
        raw_best_missing = min((set(c.missing_properties) for c in raw_list), key=len)
        rendered_best_missing = min((set(c.missing_properties) for c in rendered_list), key=len)
        raw_any_complete = any(c.complete for c in raw_list)
        rendered_any_complete = any(c.complete for c in rendered_list)

        hydrated_props = sorted(raw_best_missing - rendered_best_missing)
        if hydrated_props or (not raw_any_complete and rendered_any_complete):
            detail = (
                f"required propert{'y' if len(hydrated_props) == 1 else 'ies'} "
                f"({', '.join(hydrated_props)})"
                if hydrated_props
                else "required properties"
            )
            findings.append(
                ValidationFinding(
                    code="schema_properties_hydrated",
                    severity="warning",
                    message=(
                        f"Schema.org '{entity_type}' entity had {detail} hydrated only after "
                        "JavaScript rendering."
                    ),
                    target=target,
                )
            )

        removed_props = sorted(rendered_best_missing - raw_best_missing)
        if removed_props or (raw_any_complete and not rendered_any_complete):
            detail = (
                f" ({', '.join(removed_props)})" if removed_props else ""
            )
            findings.append(
                ValidationFinding(
                    code="schema_properties_removed",
                    severity="warning",
                    message=(
                        f"Schema.org '{entity_type}' entity lost required properties{detail} "
                        "after JavaScript rendering."
                    ),
                    target=target,
                )
            )

    for key, raw_list in raw_by_id.items():
        entity_type, entity_id = key
        if entity_id is not None and key in rendered_by_id:
            matched_types_by_id.add(entity_type)
            _inspect_pair(entity_type, raw_list, rendered_by_id[key], f"{entity_type} ({entity_id})")

    raw_by_type: dict[str, list[EntityCheck]] = {}
    rendered_by_type: dict[str, list[EntityCheck]] = {}
    for check in raw_checks:
        if check.entity_type not in matched_types_by_id:
            raw_by_type.setdefault(check.entity_type, []).append(check)
    for check in rendered_checks:
        if check.entity_type not in matched_types_by_id:
            rendered_by_type.setdefault(check.entity_type, []).append(check)

    for entity_type in sorted(set(raw_by_type) & set(rendered_by_type)):
        _inspect_pair(entity_type, raw_by_type[entity_type], rendered_by_type[entity_type], entity_type)

    return findings


def _compare_schema_and_social(
    raw_html: str,
    rendered_html: str,
    rendered_soup: BeautifulSoup,
    base_url: str,
    raw_schema: SchemaReport | None,
) -> list[ValidationFinding]:
    findings: list[ValidationFinding] = []

    raw_report = (
        raw_schema
        if raw_schema is not None
        else extract_page_metadata(raw_html, base_url=base_url).schema_report
    )
    rendered_report = extract_page_metadata(
        rendered_html,
        base_url=base_url,
        soup=rendered_soup,
    ).schema_report

    rendered_only_types = sorted(set(rendered_report.types) - set(raw_report.types))
    if rendered_only_types:
        findings.append(
            ValidationFinding(
                code="schema_rendered_only_types",
                severity="warning",
                message=(
                    "Schema.org type(s) appeared only after JavaScript rendering: "
                    f"{', '.join(rendered_only_types)}."
                ),
                target=", ".join(rendered_only_types),
            )
        )

    findings.extend(
        _compare_entity_checks(raw_report.entity_checks, rendered_report.entity_checks)
    )

    og_added, og_removed, og_changed = _compare_meta_dict(
        raw_report.opengraph,
        rendered_report.opengraph,
    )
    if og_added or og_removed or og_changed:
        parts: list[str] = []
        if og_added:
            parts.append(f"added: {', '.join(og_added)}")
        if og_removed:
            parts.append(f"removed: {', '.join(og_removed)}")
        if og_changed:
            parts.append(f"changed: {', '.join(og_changed)}")
        findings.append(
            ValidationFinding(
                code="opengraph_parity_mismatch",
                severity="warning",
                message=(
                    f"OpenGraph metadata diverged after JavaScript rendering ({'; '.join(parts)})."
                ),
                target=", ".join(og_added + og_changed + og_removed),
            )
        )

    tw_added, tw_removed, tw_changed = _compare_meta_dict(
        raw_report.twitter_cards,
        rendered_report.twitter_cards,
    )
    if tw_added or tw_removed or tw_changed:
        parts = []
        if tw_added:
            parts.append(f"added: {', '.join(tw_added)}")
        if tw_removed:
            parts.append(f"removed: {', '.join(tw_removed)}")
        if tw_changed:
            parts.append(f"changed: {', '.join(tw_changed)}")
        findings.append(
            ValidationFinding(
                code="twitter_cards_parity_mismatch",
                severity="warning",
                message=(
                    f"Twitter Card metadata diverged after JavaScript rendering ({'; '.join(parts)})."
                ),
                target=", ".join(tw_added + tw_changed + tw_removed),
            )
        )

    return findings


def _compare_content_structure(
    raw_snapshot: DOMSnapshot,
    rendered_snapshot: DOMSnapshot,
    raw_content_structure: ContentStructureReport | None,
    *,
    base_url: str = "",
    config: Settings | None = None,
) -> list[ValidationFinding]:
    cfg = config if config is not None else settings
    findings: list[ValidationFinding] = []
    effective_page_url = base_url or None

    raw_struct = (
        raw_content_structure
        if raw_content_structure is not None
        else analyze_content_structure(raw_snapshot, config=cfg, page_url=effective_page_url)
    )
    rendered_struct = analyze_content_structure(
        rendered_snapshot,
        config=cfg,
        page_url=effective_page_url,
    )

    if rendered_struct.data_table_count > raw_struct.data_table_count:
        delta = rendered_struct.data_table_count - raw_struct.data_table_count
        findings.append(
            ValidationFinding(
                code="rendered_only_data_tables",
                severity="error",
                message=(
                    f"{delta} primary data table(s) exist only after JavaScript rendering "
                    f"(raw: {raw_struct.data_table_count}, rendered: {rendered_struct.data_table_count})."
                ),
                target="table",
            )
        )
    elif rendered_struct.data_table_count < raw_struct.data_table_count:
        delta = raw_struct.data_table_count - rendered_struct.data_table_count
        findings.append(
            ValidationFinding(
                code="removed_data_tables",
                severity="warning",
                message=(
                    f"{delta} primary data table(s) present in raw HTML were removed after "
                    f"JavaScript rendering (raw: {raw_struct.data_table_count}, "
                    f"rendered: {rendered_struct.data_table_count})."
                ),
                target="table",
            )
        )

    if rendered_struct.list_count > raw_struct.list_count:
        delta = rendered_struct.list_count - raw_struct.list_count
        findings.append(
            ValidationFinding(
                code="rendered_only_lists",
                severity="error",
                message=(
                    f"{delta} primary list(s) exist only after JavaScript rendering "
                    f"(raw: {raw_struct.list_count}, rendered: {rendered_struct.list_count})."
                ),
                target="ul/ol/dl",
            )
        )
    elif rendered_struct.list_count < raw_struct.list_count:
        delta = raw_struct.list_count - rendered_struct.list_count
        findings.append(
            ValidationFinding(
                code="removed_lists",
                severity="warning",
                message=(
                    f"{delta} primary list(s) present in raw HTML were removed after "
                    f"JavaScript rendering (raw: {raw_struct.list_count}, "
                    f"rendered: {rendered_struct.list_count})."
                ),
                target="ul/ol/dl",
            )
        )

    if rendered_struct.faq_count > raw_struct.faq_count:
        delta = rendered_struct.faq_count - raw_struct.faq_count
        findings.append(
            ValidationFinding(
                code="rendered_only_faqs",
                severity="error",
                message=(
                    f"{delta} primary <details> FAQ block(s) exist only after JavaScript rendering "
                    f"(raw: {raw_struct.faq_count}, rendered: {rendered_struct.faq_count})."
                ),
                target="details",
            )
        )
    elif rendered_struct.faq_count < raw_struct.faq_count:
        delta = raw_struct.faq_count - rendered_struct.faq_count
        findings.append(
            ValidationFinding(
                code="removed_faqs",
                severity="warning",
                message=(
                    f"{delta} primary <details> FAQ block(s) present in raw HTML were removed after "
                    f"JavaScript rendering (raw: {raw_struct.faq_count}, "
                    f"rendered: {rendered_struct.faq_count})."
                ),
                target="details",
            )
        )

    if rendered_struct.paragraph_count > raw_struct.paragraph_count:
        delta = rendered_struct.paragraph_count - raw_struct.paragraph_count
        findings.append(
            ValidationFinding(
                code="rendered_only_paragraphs",
                severity="error" if raw_struct.paragraph_count == 0 else "warning",
                message=(
                    f"{delta} primary paragraph(s) exist only after JavaScript rendering "
                    f"(raw: {raw_struct.paragraph_count}, rendered: {rendered_struct.paragraph_count})."
                ),
                target="p",
            )
        )

    raw_headings = [
        (level, _normalize_whitespace(text) or "")
        for level, text in raw_snapshot.primary_headings
    ]
    rendered_headings = [
        (level, _normalize_whitespace(text) or "")
        for level, text in rendered_snapshot.primary_headings
    ]

    if raw_headings != rendered_headings:
        if len(rendered_headings) > len(raw_headings):
            findings.append(
                ValidationFinding(
                    code="rendered_only_headings",
                    severity="error",
                    message=(
                        f"Primary headings increased after JavaScript rendering "
                        f"(raw: {len(raw_headings)}, rendered: {len(rendered_headings)})."
                    ),
                    target="headings",
                )
            )
        elif len(rendered_headings) == len(raw_headings):
            findings.append(
                ValidationFinding(
                    code="heading_text_parity_mismatch",
                    severity="error",
                    message=(
                        "Primary heading text or levels changed after JavaScript rendering "
                        "despite matching heading counts."
                    ),
                    target="headings",
                )
            )
        else:
            findings.append(
                ValidationFinding(
                    code="heading_text_parity_mismatch",
                    severity="warning",
                    message=(
                        f"Primary headings decreased after JavaScript rendering "
                        f"(raw: {len(raw_headings)}, rendered: {len(rendered_headings)})."
                    ),
                    target="headings",
                )
            )

    if not raw_struct.has_primary_landmark and rendered_struct.has_primary_landmark:
        findings.append(
            ValidationFinding(
                code="rendered_only_primary_landmark",
                severity="error",
                message=(
                    "Primary semantic landmark (<main> or <article>) exists only after "
                    "JavaScript rendering."
                ),
                target="main/article",
            )
        )
    elif raw_struct.has_primary_landmark and not rendered_struct.has_primary_landmark:
        findings.append(
            ValidationFinding(
                code="removed_primary_landmark",
                severity="error",
                message=(
                    "Primary semantic landmark (<main> or <article>) present in raw HTML "
                    "was removed after JavaScript rendering."
                ),
                target="main/article",
            )
        )

    raw_table_rows = _count_primary_table_rows(raw_snapshot)
    rendered_table_rows = _count_primary_table_rows(rendered_snapshot)
    if rendered_table_rows > raw_table_rows:
        delta = rendered_table_rows - raw_table_rows
        findings.append(
            ValidationFinding(
                code="rendered_only_table_rows",
                severity=_delta_severity(delta, cfg.parity_table_row_error_delta),
                message=(
                    f"{delta} primary table row(s) exist only after JavaScript rendering "
                    f"(raw: {raw_table_rows}, rendered: {rendered_table_rows})."
                ),
                target="tr",
            )
        )
    elif rendered_table_rows < raw_table_rows:
        delta = raw_table_rows - rendered_table_rows
        findings.append(
            ValidationFinding(
                code="removed_table_rows",
                severity="warning",
                message=(
                    f"{delta} primary table row(s) present in raw HTML were removed after "
                    f"JavaScript rendering (raw: {raw_table_rows}, rendered: {rendered_table_rows})."
                ),
                target="tr",
            )
        )

    raw_list_items = _count_primary_list_items(raw_snapshot)
    rendered_list_items = _count_primary_list_items(rendered_snapshot)
    if rendered_list_items > raw_list_items:
        delta = rendered_list_items - raw_list_items
        findings.append(
            ValidationFinding(
                code="rendered_only_list_items",
                severity=_delta_severity(delta, cfg.parity_list_item_error_delta),
                message=(
                    f"{delta} primary list item(s) exist only after JavaScript rendering "
                    f"(raw: {raw_list_items}, rendered: {rendered_list_items})."
                ),
                target="li/dt/dd",
            )
        )
    elif rendered_list_items < raw_list_items:
        delta = raw_list_items - rendered_list_items
        findings.append(
            ValidationFinding(
                code="removed_list_items",
                severity="warning",
                message=(
                    f"{delta} primary list item(s) present in raw HTML were removed after "
                    f"JavaScript rendering (raw: {raw_list_items}, rendered: {rendered_list_items})."
                ),
                target="li/dt/dd",
            )
        )

    raw_internal_links = _extract_internal_links(raw_snapshot, base_url)
    rendered_internal_links = _extract_internal_links(rendered_snapshot, base_url)
    added_internal = sorted(rendered_internal_links - raw_internal_links)
    removed_internal = sorted(raw_internal_links - rendered_internal_links)
    if added_internal:
        delta = len(added_internal)
        findings.append(
            ValidationFinding(
                code="rendered_only_internal_links",
                severity=_delta_severity(delta, cfg.parity_internal_link_error_delta),
                message=(
                    f"{delta} internal link(s) in primary content exist only after JavaScript rendering "
                    f"(raw: {len(raw_internal_links)}, rendered: {len(rendered_internal_links)})."
                ),
                target=", ".join(added_internal[:5]),
            )
        )
    if removed_internal:
        delta = len(removed_internal)
        findings.append(
            ValidationFinding(
                code="removed_internal_links",
                severity="warning",
                message=(
                    f"{delta} internal link(s) in primary content present in raw HTML were removed "
                    f"after JavaScript rendering (raw: {len(raw_internal_links)}, "
                    f"rendered: {len(rendered_internal_links)})."
                ),
                target=", ".join(removed_internal[:5]),
            )
        )

    raw_nav_links = _extract_nav_links(raw_snapshot, base_url)
    rendered_nav_links = _extract_nav_links(rendered_snapshot, base_url)
    added_nav = sorted(rendered_nav_links - raw_nav_links)
    removed_nav = sorted(raw_nav_links - rendered_nav_links)
    if added_nav:
        delta = len(added_nav)
        findings.append(
            ValidationFinding(
                code="rendered_only_nav_links",
                severity=_delta_severity(delta, cfg.parity_nav_link_error_delta),
                message=(
                    f"{delta} navigation link(s) inside <nav> exist only after JavaScript rendering "
                    f"(raw: {len(raw_nav_links)}, rendered: {len(rendered_nav_links)})."
                ),
                target=", ".join(added_nav[:5]),
            )
        )
    if removed_nav:
        delta = len(removed_nav)
        findings.append(
            ValidationFinding(
                code="removed_nav_links",
                severity="warning",
                message=(
                    f"{delta} navigation link(s) inside <nav> present in raw HTML were removed "
                    f"after JavaScript rendering (raw: {len(raw_nav_links)}, "
                    f"rendered: {len(rendered_nav_links)})."
                ),
                target=", ".join(removed_nav[:5]),
            )
        )

    if rendered_struct.external_citation_link_count > raw_struct.external_citation_link_count:
        delta = rendered_struct.external_citation_link_count - raw_struct.external_citation_link_count
        findings.append(
            ValidationFinding(
                code="rendered_only_external_citation_links",
                severity=_delta_severity(delta, cfg.parity_citation_error_delta),
                message=(
                    f"{delta} external citation link(s) exist only after JavaScript rendering "
                    f"(raw: {raw_struct.external_citation_link_count}, "
                    f"rendered: {rendered_struct.external_citation_link_count})."
                ),
                target="a[href]",
            )
        )
    elif rendered_struct.external_citation_link_count < raw_struct.external_citation_link_count:
        delta = raw_struct.external_citation_link_count - rendered_struct.external_citation_link_count
        findings.append(
            ValidationFinding(
                code="removed_external_citation_links",
                severity="warning",
                message=(
                    f"{delta} external citation link(s) present in raw HTML were removed after "
                    f"JavaScript rendering (raw: {raw_struct.external_citation_link_count}, "
                    f"rendered: {rendered_struct.external_citation_link_count})."
                ),
                target="a[href]",
            )
        )

    if rendered_struct.code_block_count > raw_struct.code_block_count:
        delta = rendered_struct.code_block_count - raw_struct.code_block_count
        findings.append(
            ValidationFinding(
                code="rendered_only_code_blocks",
                severity=_delta_severity(delta, cfg.parity_code_block_error_delta),
                message=(
                    f"{delta} primary code block(s) exist only after JavaScript rendering "
                    f"(raw: {raw_struct.code_block_count}, rendered: {rendered_struct.code_block_count})."
                ),
                target="pre>code",
            )
        )
    elif rendered_struct.code_block_count < raw_struct.code_block_count:
        delta = raw_struct.code_block_count - rendered_struct.code_block_count
        findings.append(
            ValidationFinding(
                code="removed_code_blocks",
                severity="warning",
                message=(
                    f"{delta} primary code block(s) present in raw HTML were removed after "
                    f"JavaScript rendering (raw: {raw_struct.code_block_count}, "
                    f"rendered: {rendered_struct.code_block_count})."
                ),
                target="pre>code",
            )
        )

    if rendered_struct.blockquote_count > raw_struct.blockquote_count:
        delta = rendered_struct.blockquote_count - raw_struct.blockquote_count
        findings.append(
            ValidationFinding(
                code="rendered_only_blockquotes",
                severity=_delta_severity(delta, cfg.parity_citation_error_delta),
                message=(
                    f"{delta} primary <blockquote> element(s) exist only after JavaScript rendering "
                    f"(raw: {raw_struct.blockquote_count}, rendered: {rendered_struct.blockquote_count})."
                ),
                target="blockquote",
            )
        )
    elif rendered_struct.blockquote_count < raw_struct.blockquote_count:
        delta = raw_struct.blockquote_count - rendered_struct.blockquote_count
        findings.append(
            ValidationFinding(
                code="removed_blockquotes",
                severity="warning",
                message=(
                    f"{delta} primary <blockquote> element(s) present in raw HTML were removed after "
                    f"JavaScript rendering (raw: {raw_struct.blockquote_count}, "
                    f"rendered: {rendered_struct.blockquote_count})."
                ),
                target="blockquote",
            )
        )

    if rendered_struct.cite_count > raw_struct.cite_count:
        delta = rendered_struct.cite_count - raw_struct.cite_count
        findings.append(
            ValidationFinding(
                code="rendered_only_citations",
                severity=_delta_severity(delta, cfg.parity_citation_error_delta),
                message=(
                    f"{delta} primary <cite> element(s) exist only after JavaScript rendering "
                    f"(raw: {raw_struct.cite_count}, rendered: {rendered_struct.cite_count})."
                ),
                target="cite",
            )
        )
    elif rendered_struct.cite_count < raw_struct.cite_count:
        delta = raw_struct.cite_count - rendered_struct.cite_count
        findings.append(
            ValidationFinding(
                code="removed_citations",
                severity="warning",
                message=(
                    f"{delta} primary <cite> element(s) present in raw HTML were removed after "
                    f"JavaScript rendering (raw: {raw_struct.cite_count}, "
                    f"rendered: {rendered_struct.cite_count})."
                ),
                target="cite",
            )
        )

    if rendered_snapshot.primary_iframe_count > raw_snapshot.primary_iframe_count:
        delta = rendered_snapshot.primary_iframe_count - raw_snapshot.primary_iframe_count
        findings.append(
            ValidationFinding(
                code="rendered_only_primary_iframes",
                severity=_delta_severity(delta, cfg.parity_iframe_error_delta),
                message=(
                    f"{delta} primary <iframe> element(s) exist only after JavaScript rendering "
                    f"(raw: {raw_snapshot.primary_iframe_count}, "
                    f"rendered: {rendered_snapshot.primary_iframe_count})."
                ),
                target="iframe",
            )
        )
    elif rendered_snapshot.primary_iframe_count < raw_snapshot.primary_iframe_count:
        delta = raw_snapshot.primary_iframe_count - rendered_snapshot.primary_iframe_count
        findings.append(
            ValidationFinding(
                code="removed_primary_iframes",
                severity="warning",
                message=(
                    f"{delta} primary <iframe> element(s) present in raw HTML were removed after "
                    f"JavaScript rendering (raw: {raw_snapshot.primary_iframe_count}, "
                    f"rendered: {rendered_snapshot.primary_iframe_count})."
                ),
                target="iframe",
            )
        )

    return findings


def analyze_render_parity(
    raw_html: str,
    rendered_html: str,
    *,
    base_url: str = "",
    raw_snapshot: DOMSnapshot | None = None,
    rendered_snapshot: DOMSnapshot | None = None,
    raw_content_structure: ContentStructureReport | None = None,
    raw_schema: SchemaReport | None = None,
    raw_provenance: ProvenanceReport | None = None,
    raw_meta_directives: Sequence[PageDirective] | None = None,
    raw_tdm_meta: TDMSignal | None = None,
    has_raw_tdm_meta: bool = False,
    config: Settings | None = None,
) -> RenderParityResult:
    """Compare raw HTML against JavaScript-rendered HTML across directives, metadata, schema, and structure."""
    raw_snap = raw_snapshot if raw_snapshot is not None else build_dom_snapshot(raw_html)
    rendered_snap = (
        rendered_snapshot if rendered_snapshot is not None else build_dom_snapshot(rendered_html)
    )
    rendered_soup = BeautifulSoup(rendered_html or "", "html.parser")

    directive_findings = _compare_directives(
        raw_html,
        rendered_html,
        base_url,
        raw_meta_directives=raw_meta_directives,
        raw_tdm_meta=raw_tdm_meta,
        has_raw_tdm_meta=has_raw_tdm_meta,
        raw_snapshot=raw_snap,
        rendered_snapshot=rendered_snap,
    )
    metadata_findings = _compare_metadata(
        raw_html,
        rendered_soup,
        base_url,
        raw_snap,
        rendered_snap,
        raw_provenance,
    )
    schema_findings = _compare_schema_and_social(
        raw_html,
        rendered_html,
        rendered_soup,
        base_url,
        raw_schema,
    )
    structure_findings = _compare_content_structure(
        raw_snap,
        rendered_snap,
        raw_content_structure,
        base_url=base_url,
        config=config,
    )

    all_findings = [
        *directive_findings,
        *metadata_findings,
        *schema_findings,
        *structure_findings,
    ]
    parity_passed = not any(finding.severity == "error" for finding in all_findings)

    return RenderParityResult(
        parity_passed=parity_passed,
        directive_parity=not directive_findings,
        metadata_parity=not metadata_findings,
        schema_parity=not schema_findings,
        structure_parity=not structure_findings,
        findings=all_findings,
    )
