"""Raw-vs-rendered HTML parity analyzer across directives, metadata, schema, and structure."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from bs4 import BeautifulSoup

from .ai_policy import parse_tdm_from_html
from .config import Settings
from .content_structure import analyze_content_structure
from .dom_snapshot import DOMSnapshot, build_dom_snapshot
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
    config: Settings | None = None,
) -> list[ValidationFinding]:
    findings: list[ValidationFinding] = []

    raw_struct = (
        raw_content_structure
        if raw_content_structure is not None
        else analyze_content_structure(raw_snapshot, config=config)
    )
    rendered_struct = analyze_content_structure(rendered_snapshot, config=config)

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
