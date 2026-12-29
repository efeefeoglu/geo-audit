import asyncio
import json
import re
import time
from collections.abc import Awaitable, Callable, Iterable, Mapping
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from typing import TYPE_CHECKING, Literal
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

import httpx
from bs4 import BeautifulSoup

from .config import Settings, settings
from .http_links import parse_link_headers
from .models import HreflangLink, ProvenanceReport, ValidationFinding
from .security import validate_public_url

if TYPE_CHECKING:
    from .metadata_extractor import ExtractedMetadata

UrlValidator = Callable[[str], Awaitable[None]]

MAX_PROVENANCE_REDIRECTS = 5
_ISO_DATE_ONLY_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_ISO_DATE_PREFIX_RE = re.compile(r"^\d{4}-\d{2}-\d{2}(?:[T\s].*)?$")
_BCP47_RE = re.compile(
    r"^[A-Za-z]{2,3}(?:-[A-Za-z]{3}){0,3}"
    r"(?:-[A-Za-z]{4})?"
    r"(?:-(?:[A-Za-z]{2}|\d{3}))?"
    r"(?:-(?:[A-Za-z0-9]{5,8}|\d[A-Za-z0-9]{3}))*"
    r"(?:-[0-9A-WY-Za-wy-z](?:-[A-Za-z0-9]{2,8})+)*"
    r"(?:-x(?:-[A-Za-z0-9]{1,8})+)?$"
)
_TRACKING_QUERY_PARAMS = frozenset(
    {
        "utm",
        "fbclid",
        "gclid",
        "dclid",
        "msclkid",
        "yclid",
        "mc_cid",
        "mc_eid",
        "igshid",
        "_ga",
        "_gl",
    }
)
_GENERIC_AUTHOR_NAMES = frozenset(
    {
        "admin",
        "administrator",
        "staff",
        "team",
        "editor",
        "editors",
        "editorial",
        "editorial team",
        "author",
        "user",
        "guest",
        "anonymous",
        "webmaster",
        "site admin",
        "support",
        "marketing",
        "content team",
        "newsroom",
    }
)


def _is_jsonld_script_type(value: object) -> bool:
    return isinstance(value, str) and value.split(";", 1)[0].strip().lower() == "application/ld+json"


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


def rel_tokens(rel_attr: object) -> set[str]:
    if isinstance(rel_attr, list):
        return {token.strip().lower() for token in rel_attr if isinstance(token, str)}
    if isinstance(rel_attr, str):
        return {token.strip().lower() for token in rel_attr.split() if token.strip()}
    return set()


def parse_http_date(value: str | None) -> str | None:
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


def parse_iso_date(value: object) -> str | None:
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


def normalize_http_url(value: object, base_url: str = "") -> str | None:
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


def normalize_url_for_comparison(url: str) -> str:
    parts = urlsplit(url.strip())
    scheme = parts.scheme.lower()
    hostname = (parts.hostname or "").lower()
    try:
        port = parts.port
    except ValueError:
        port = None

    if (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
        port = None

    if ":" in hostname and not hostname.startswith("["):
        host_part = f"[{hostname}]"
    else:
        host_part = hostname
    netloc = f"{host_part}:{port}" if port is not None else host_part

    path = parts.path or "/"
    if path != "/":
        path = path.rstrip("/") or "/"

    filtered_params = [
        (k, v)
        for k, v in parse_qsl(parts.query, keep_blank_values=True)
        if not (k.lower().startswith("utm_") or k.lower() in _TRACKING_QUERY_PARAMS)
    ]
    filtered_params.sort()
    query = urlencode(filtered_params, doseq=True)
    return urlunsplit((scheme, netloc, path, query, ""))


def url_origin(url: str) -> tuple[str, str, int | None]:
    parts = urlsplit(url.strip())
    scheme = parts.scheme.lower()
    hostname = (parts.hostname or "").lower()
    try:
        port = parts.port
    except ValueError:
        port = None
    if port is None:
        if scheme == "http":
            port = 80
        elif scheme == "https":
            port = 443
    return scheme, hostname, port


def classify_canonical(
    canonical_url: str | None,
    final_url: str,
) -> tuple[
    Literal["match", "normalized_match", "same_origin_mismatch", "cross_origin_mismatch", "missing"] | None,
    bool | None,
    str | None,
]:
    if not canonical_url:
        return "missing", False, 'Missing canonical URL (<link rel="canonical">).'
    if not final_url:
        return None, None, None
    if canonical_url.strip() == final_url.strip():
        return "match", True, None
    if normalize_url_for_comparison(canonical_url) == normalize_url_for_comparison(final_url):
        return "normalized_match", True, None
    if url_origin(canonical_url) == url_origin(final_url):
        return (
            "same_origin_mismatch",
            False,
            f"Canonical URL ({canonical_url}) differs from final URL ({final_url}) on the same origin.",
        )
    return (
        "cross_origin_mismatch",
        False,
        f"Canonical URL ({canonical_url}) points to a different origin than final URL ({final_url}).",
    )


def is_valid_bcp47(tag: str, *, allow_x_default: bool = False) -> bool:
    cleaned = tag.strip()
    if not cleaned:
        return False
    if allow_x_default and cleaned.lower() == "x-default":
        return True
    return bool(_BCP47_RE.match(cleaned))


def primary_lang_subtag(tag: str) -> str:
    return tag.strip().split("-", 1)[0].lower()


def parse_utc_datetime(iso_value: str | None, *, end_of_day_for_date_only: bool = False) -> datetime | None:
    if not iso_value:
        return None
    cleaned = iso_value.strip()
    if _ISO_DATE_ONLY_RE.match(cleaned):
        try:
            dt = datetime.fromisoformat(cleaned).replace(tzinfo=timezone.utc)
        except ValueError:
            return None
        if end_of_day_for_date_only:
            return dt.replace(hour=23, minute=59, second=59)
        return dt
    normalized = cleaned[:-1] + "+00:00" if cleaned.endswith(("Z", "z")) else cleaned
    try:
        dt = datetime.fromisoformat(normalized)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _is_valid_grounding_ref(value: object, base_url: str = "") -> bool:
    if isinstance(value, list):
        return any(_is_valid_grounding_ref(item, base_url=base_url) for item in value)
    if not isinstance(value, str):
        return False
    cleaned = value.strip()
    if not cleaned or any(ch.isspace() for ch in cleaned):
        return False
    parts = urlsplit(cleaned)
    if parts.scheme:
        return parts.scheme.lower() in {"http", "https"} and bool(parts.netloc)
    if cleaned.startswith(("/", "#")) and base_url:
        return normalize_http_url(cleaned, base_url=base_url) is not None
    return False


def _extract_grounding_urls(value: object, base_url: str = "") -> Iterable[str]:
    if isinstance(value, list):
        for item in value:
            yield from _extract_grounding_urls(item, base_url=base_url)
    elif isinstance(value, str):
        cleaned = value.strip()
        if not cleaned or cleaned.startswith("#"):
            return
        normalized = normalize_http_url(cleaned, base_url=base_url)
        if normalized:
            yield normalized


def _collect_id_names(
    value: object,
    id_names: dict[str, list[str]],
    id_nodes: dict[str, dict[str, object]] | None = None,
) -> None:
    if isinstance(value, dict):
        node_id = value.get("@id")
        node_name = value.get("name")
        if isinstance(node_id, str) and node_id.strip():
            cleaned_id = node_id.strip()
            if id_nodes is not None and cleaned_id not in id_nodes:
                id_nodes[cleaned_id] = value
            names = id_names.setdefault(cleaned_id, [])
            if isinstance(node_name, str):
                _append_unique(names, node_name)
            elif isinstance(node_name, list):
                for item in node_name:
                    if isinstance(item, str):
                        _append_unique(names, item)
        for child in value.values():
            _collect_id_names(child, id_names, id_nodes)
    elif isinstance(value, list):
        for child in value:
            _collect_id_names(child, id_names, id_nodes)


def _node_has_author_grounding(
    node: Mapping[str, object],
    id_nodes: Mapping[str, Mapping[str, object]],
    base_url: str = "",
) -> bool:
    for field in ("url", "sameAs", "@id"):
        if _is_valid_grounding_ref(node.get(field), base_url=base_url):
            return True
    node_id = node.get("@id")
    if isinstance(node_id, str) and node_id.strip() in id_nodes:
        referenced = id_nodes[node_id.strip()]
        if referenced is not node:
            for field in ("url", "sameAs", "@id"):
                if _is_valid_grounding_ref(referenced.get(field), base_url=base_url):
                    return True
    return False


def _collect_author_profile_urls(
    value: object,
    id_nodes: Mapping[str, Mapping[str, object]],
    profile_urls: list[str],
    base_url: str = "",
) -> None:
    if isinstance(value, dict):
        for field in ("url", "sameAs", "@id"):
            for url in _extract_grounding_urls(value.get(field), base_url=base_url):
                _append_unique(profile_urls, url)
        node_id = value.get("@id")
        if isinstance(node_id, str) and node_id.strip() in id_nodes:
            referenced = id_nodes[node_id.strip()]
            if referenced is not value:
                for field in ("url", "sameAs", "@id"):
                    for url in _extract_grounding_urls(referenced.get(field), base_url=base_url):
                        _append_unique(profile_urls, url)
    elif isinstance(value, list):
        for item in value:
            _collect_author_profile_urls(item, id_nodes, profile_urls, base_url=base_url)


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


def _extract_grounded_author_names(
    value: object,
    id_names: Mapping[str, list[str]],
    id_nodes: Mapping[str, Mapping[str, object]],
    base_url: str = "",
) -> Iterable[str]:
    if isinstance(value, dict):
        if _node_has_author_grounding(value, id_nodes, base_url=base_url):
            yield from _extract_party_names(value, id_names)
    elif isinstance(value, list):
        for item in value:
            yield from _extract_grounded_author_names(item, id_names, id_nodes, base_url=base_url)


def _extract_first_iso_date(value: object) -> str | None:
    if isinstance(value, list):
        for item in value:
            parsed = parse_iso_date(item)
            if parsed:
                return parsed
        return None
    return parse_iso_date(value)


def _collect_jsonld_urls(value: object, target: list[str], *, base_url: str = "") -> None:
    if isinstance(value, str):
        normalized = normalize_http_url(value, base_url=base_url)
        if normalized:
            _append_unique(target, normalized)
    elif isinstance(value, dict):
        for field_name in ("url", "@id"):
            raw = value.get(field_name)
            if isinstance(raw, str):
                normalized = normalize_http_url(raw, base_url=base_url)
                if normalized:
                    _append_unique(target, normalized)
                    break
    elif isinstance(value, list):
        for item in value:
            _collect_jsonld_urls(item, target, base_url=base_url)


def _collect_jsonld_texts(
    value: object,
    target: list[str],
    *,
    dict_fields: tuple[str, ...] = ("text", "name", "url", "@id"),
) -> None:
    if isinstance(value, str):
        _append_unique(target, value)
    elif isinstance(value, dict):
        for field_name in dict_fields:
            raw = value.get(field_name)
            if isinstance(raw, str) and raw.strip():
                _append_unique(target, raw)
                break
    elif isinstance(value, list):
        for item in value:
            _collect_jsonld_texts(item, target, dict_fields=dict_fields)


def _walk_jsonld_provenance(
    value: object,
    id_names: Mapping[str, list[str]],
    id_nodes: Mapping[str, Mapping[str, object]],
    authors: list[str],
    grounded_authors: list[str],
    author_profile_urls: list[str],
    publishers: list[str],
    same_as: list[str],
    entity_ids: list[str],
    dates: dict[str, str | None],
    base_url: str = "",
    license_urls: list[str] | None = None,
    acquire_license_urls: list[str] | None = None,
    credit_texts: list[str] | None = None,
    copyright_notices: list[str] | None = None,
    transcripts: list[str] | None = None,
    digital_source_types: list[str] | None = None,
) -> None:
    if isinstance(value, dict):
        node_id = value.get("@id")
        if isinstance(node_id, str):
            _append_unique(entity_ids, node_id)

        if "author" in value:
            for name in _extract_party_names(value["author"], id_names):
                _append_unique(authors, name)
            for name in _extract_grounded_author_names(
                value["author"],
                id_names,
                id_nodes,
                base_url=base_url,
            ):
                _append_unique(grounded_authors, name)
            _collect_author_profile_urls(
                value["author"],
                id_nodes,
                author_profile_urls,
                base_url=base_url,
            )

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
                normalized = normalize_http_url(candidate)
                if normalized:
                    _append_unique(same_as, normalized)

        if license_urls is not None and "license" in value:
            _collect_jsonld_urls(value["license"], license_urls, base_url=base_url)

        if acquire_license_urls is not None and "acquireLicensePage" in value:
            _collect_jsonld_urls(
                value["acquireLicensePage"],
                acquire_license_urls,
                base_url=base_url,
            )

        if credit_texts is not None and "creditText" in value:
            _collect_jsonld_texts(value["creditText"], credit_texts)

        if copyright_notices is not None and "copyrightNotice" in value:
            _collect_jsonld_texts(value["copyrightNotice"], copyright_notices)

        if transcripts is not None and "transcript" in value:
            _collect_jsonld_texts(value["transcript"], transcripts)

        if digital_source_types is not None and "digitalSourceType" in value:
            _collect_jsonld_texts(
                value["digitalSourceType"],
                digital_source_types,
                dict_fields=("@id", "url", "name"),
            )

        for child in value.values():
            _walk_jsonld_provenance(
                child,
                id_names,
                id_nodes,
                authors,
                grounded_authors,
                author_profile_urls,
                publishers,
                same_as,
                entity_ids,
                dates,
                base_url=base_url,
                license_urls=license_urls,
                acquire_license_urls=acquire_license_urls,
                credit_texts=credit_texts,
                copyright_notices=copyright_notices,
                transcripts=transcripts,
                digital_source_types=digital_source_types,
            )
    elif isinstance(value, list):
        for child in value:
            _walk_jsonld_provenance(
                child,
                id_names,
                id_nodes,
                authors,
                grounded_authors,
                author_profile_urls,
                publishers,
                same_as,
                entity_ids,
                dates,
                base_url=base_url,
                license_urls=license_urls,
                acquire_license_urls=acquire_license_urls,
                credit_texts=credit_texts,
                copyright_notices=copyright_notices,
                transcripts=transcripts,
                digital_source_types=digital_source_types,
            )


def extract_hreflang_links_from_html(html: str, base_url: str = "") -> list[HreflangLink]:
    soup = BeautifulSoup(html, "html.parser")
    links: list[HreflangLink] = []
    seen: set[tuple[str, str]] = set()
    for tag in soup.find_all("link"):
        if "alternate" not in rel_tokens(tag.get("rel")):
            continue
        raw_hreflang = tag.get("hreflang")
        if not isinstance(raw_hreflang, str) or not raw_hreflang.strip():
            continue
        resolved_href = normalize_http_url(tag.get("href"), base_url=base_url)
        if not resolved_href:
            continue
        cleaned_hreflang = raw_hreflang.strip()
        dedup_key = (cleaned_hreflang.lower(), resolved_href)
        if dedup_key in seen:
            continue
        seen.add(dedup_key)
        links.append(
            HreflangLink(
                hreflang=cleaned_hreflang,
                url=resolved_href,
                valid_tag=is_valid_bcp47(cleaned_hreflang, allow_x_default=True),
            )
        )
    return links


def extract_hreflang_links_from_headers(
    headers: httpx.Headers | Mapping[str, str] | None,
    base_url: str = "",
) -> list[HreflangLink]:
    links: list[HreflangLink] = []
    seen: set[tuple[str, str]] = set()
    for parsed in parse_link_headers(headers, base_url=base_url):
        if "alternate" not in parsed.rel or not parsed.hreflangs:
            continue
        for raw_hreflang in parsed.hreflangs:
            cleaned_hreflang = raw_hreflang.strip()
            if not cleaned_hreflang:
                continue
            dedup_key = (cleaned_hreflang.lower(), parsed.url)
            if dedup_key in seen:
                continue
            seen.add(dedup_key)
            links.append(
                HreflangLink(
                    hreflang=cleaned_hreflang,
                    url=parsed.url,
                    valid_tag=is_valid_bcp47(cleaned_hreflang, allow_x_default=True),
                )
            )
    return links


def extract_hreflang_links(
    html: str,
    base_url: str = "",
    headers: httpx.Headers | Mapping[str, str] | None = None,
) -> list[HreflangLink]:
    links = extract_hreflang_links_from_html(html, base_url=base_url)
    seen = {(link.hreflang.lower(), link.url) for link in links}
    for link in extract_hreflang_links_from_headers(headers, base_url=base_url):
        dedup_key = (link.hreflang.lower(), link.url)
        if dedup_key not in seen:
            seen.add(dedup_key)
            links.append(link)
    return links


def analyze_provenance(
    html: str,
    base_url: str = "",
    headers: httpx.Headers | Mapping[str, str] | None = None,
    *,
    soup: BeautifulSoup | None = None,
    extracted_metadata: "ExtractedMetadata | None" = None,
) -> tuple[ProvenanceReport, list[str]]:
    parsed_soup = soup if soup is not None else BeautifulSoup(html, "html.parser")
    if extracted_metadata is None:
        from .metadata_extractor import extract_page_metadata

        extracted_metadata = extract_page_metadata(
            html,
            base_url=base_url,
            headers=headers,
            soup=parsed_soup,
        )

    html_canonicals: list[str] = []
    header_canonicals: list[str] = []
    html_lang: str | None = None
    og_locale: str | None = None
    hreflang_links: list[HreflangLink] = []
    seen_hreflang: set[tuple[str, str]] = set()
    jsonld_authors: list[str] = []
    html_authors: list[str] = []
    jsonld_grounded_authors: list[str] = []
    html_grounded_authors: list[str] = []
    author_profile_urls: list[str] = []
    publishers: list[str] = []
    same_as: list[str] = []
    entity_ids: list[str] = []
    license_urls: list[str] = []
    acquire_license_urls: list[str] = []
    credit_texts: list[str] = []
    copyright_notices: list[str] = []
    transcripts: list[str] = []
    digital_source_types: list[str] = []
    jsonld_dates: dict[str, str | None] = {"published": None, "modified": None}
    meta_published_date: str | None = None
    meta_modified_date: str | None = None
    time_date: str | None = None
    provenance_issues: list[str] = []
    findings: list[ValidationFinding] = []

    def _add_finding(
        code: str,
        severity: Literal["error", "warning", "info"],
        message: str,
        *,
        target: str | None = None,
        add_to_issues: bool = True,
    ) -> None:
        findings.append(
            ValidationFinding(
                code=code,
                severity=severity,
                message=message,
                target=target,
            )
        )
        if add_to_issues:
            provenance_issues.append(message)

    html_tag = parsed_soup.find("html")
    if html_tag is not None:
        raw_lang = html_tag.get("lang")
        if isinstance(raw_lang, str) and raw_lang.strip():
            html_lang = raw_lang.strip()

    raw_content_language = _get_header(headers, "content-language")
    content_language = (
        raw_content_language.strip()
        if isinstance(raw_content_language, str) and raw_content_language.strip()
        else None
    )

    for tag in parsed_soup.find_all(["link", "meta", "a", "time", "script"]):
        name = tag.name
        if name == "link":
            tokens = rel_tokens(tag.get("rel"))
            if "canonical" in tokens:
                resolved_canonical = normalize_http_url(tag.get("href"), base_url=base_url)
                if resolved_canonical:
                    html_canonicals.append(resolved_canonical)
            if "license" in tokens:
                resolved_license = normalize_http_url(tag.get("href"), base_url=base_url)
                if resolved_license:
                    _append_unique(license_urls, resolved_license)
            if "alternate" in tokens:
                raw_hreflang = tag.get("hreflang")
                if isinstance(raw_hreflang, str) and raw_hreflang.strip():
                    resolved_href = normalize_http_url(tag.get("href"), base_url=base_url)
                    if resolved_href:
                        cleaned_hreflang = raw_hreflang.strip()
                        dedup_key = (cleaned_hreflang.lower(), resolved_href)
                        if dedup_key not in seen_hreflang:
                            seen_hreflang.add(dedup_key)
                            valid_tag = is_valid_bcp47(cleaned_hreflang, allow_x_default=True)
                            hreflang_links.append(
                                HreflangLink(
                                    hreflang=cleaned_hreflang,
                                    url=resolved_href,
                                    valid_tag=valid_tag,
                                )
                            )
                            if not valid_tag:
                                _add_finding(
                                    "hreflang_invalid_tag",
                                    "warning",
                                    f"Invalid BCP-47 hreflang tag '{cleaned_hreflang}'.",
                                    target=resolved_href,
                                )
        elif name == "meta":
            meta_name = (tag.get("name") or "").strip().lower()
            meta_prop = (tag.get("property") or "").strip().lower()
            content = tag.get("content")
            if meta_name == "author" and isinstance(content, str):
                _append_unique(html_authors, content)
            if og_locale is None and (meta_prop == "og:locale" or meta_name == "og:locale"):
                if isinstance(content, str) and content.strip():
                    og_locale = content.strip()
            if meta_published_date is None and (
                meta_prop == "article:published_time" or meta_name == "article:published_time"
            ):
                meta_published_date = parse_iso_date(content)
            if meta_modified_date is None and (
                meta_prop == "article:modified_time" or meta_name == "article:modified_time"
            ):
                meta_modified_date = parse_iso_date(content)
        elif name == "a":
            a_rel_tokens = rel_tokens(tag.get("rel"))
            if "author" in a_rel_tokens:
                author_text = tag.get_text(" ", strip=True)
                _append_unique(html_authors, author_text)
                resolved_author_href = normalize_http_url(tag.get("href"), base_url=base_url)
                if resolved_author_href:
                    _append_unique(author_profile_urls, resolved_author_href)
                    if author_text:
                        _append_unique(html_grounded_authors, author_text)
            if "license" in a_rel_tokens:
                resolved_license = normalize_http_url(tag.get("href"), base_url=base_url)
                if resolved_license:
                    _append_unique(license_urls, resolved_license)
        elif name == "time":
            if time_date is None:
                time_date = parse_iso_date(tag.get("datetime"))
        elif name == "script":
            if _is_jsonld_script_type(tag.get("type")):
                try:
                    parsed = json.loads(tag.string or tag.get_text())
                except (json.JSONDecodeError, TypeError):
                    continue
                id_names: dict[str, list[str]] = {}
                id_nodes: dict[str, dict[str, object]] = {}
                _collect_id_names(parsed, id_names, id_nodes)
                _walk_jsonld_provenance(
                    parsed,
                    id_names,
                    id_nodes,
                    jsonld_authors,
                    jsonld_grounded_authors,
                    author_profile_urls,
                    publishers,
                    same_as,
                    entity_ids,
                    jsonld_dates,
                    base_url=base_url,
                    license_urls=license_urls,
                    acquire_license_urls=acquire_license_urls,
                    credit_texts=credit_texts,
                    copyright_notices=copyright_notices,
                    transcripts=transcripts,
                    digital_source_types=digital_source_types,
                )

    for parsed_link in parse_link_headers(headers, base_url=base_url):
        if "canonical" in parsed_link.rel:
            header_canonicals.append(parsed_link.url)
        if "license" in parsed_link.rel:
            _append_unique(license_urls, parsed_link.url)
        if "alternate" in parsed_link.rel and parsed_link.hreflangs:
            for raw_hreflang in parsed_link.hreflangs:
                cleaned_hreflang = raw_hreflang.strip()
                if not cleaned_hreflang:
                    continue
                dedup_key = (cleaned_hreflang.lower(), parsed_link.url)
                if dedup_key not in seen_hreflang:
                    seen_hreflang.add(dedup_key)
                    valid_tag = is_valid_bcp47(cleaned_hreflang, allow_x_default=True)
                    hreflang_links.append(
                        HreflangLink(
                            hreflang=cleaned_hreflang,
                            url=parsed_link.url,
                            valid_tag=valid_tag,
                        )
                    )
                    if not valid_tag:
                        _add_finding(
                            "hreflang_invalid_tag",
                            "warning",
                            f"Invalid BCP-47 hreflang tag '{cleaned_hreflang}'.",
                            target=parsed_link.url,
                        )

    authors: list[str] = []
    for author in (
        *jsonld_authors,
        *extracted_metadata.structured_authors,
        *html_authors,
        *extracted_metadata.meta_authors,
    ):
        _append_unique(authors, author)

    grounded_authors: list[str] = []
    for author in (
        *jsonld_grounded_authors,
        *extracted_metadata.structured_grounded_authors,
        *html_grounded_authors,
    ):
        _append_unique(grounded_authors, author)

    for profile_url in extracted_metadata.structured_author_profile_urls:
        _append_unique(author_profile_urls, profile_url)

    for publisher in (
        *extracted_metadata.structured_publishers,
        *extracted_metadata.meta_publishers,
    ):
        _append_unique(publishers, publisher)

    for url in extracted_metadata.structured_same_as:
        _append_unique(same_as, url)

    for eid in extracted_metadata.structured_entity_ids:
        _append_unique(entity_ids, eid)

    for lic_url in extracted_metadata.structured_license_urls:
        _append_unique(license_urls, lic_url)

    for acq_url in extracted_metadata.structured_acquire_license_urls:
        _append_unique(acquire_license_urls, acq_url)

    for credit in extracted_metadata.structured_credit_texts:
        _append_unique(credit_texts, credit)

    for notice in extracted_metadata.structured_copyright_notices:
        _append_unique(copyright_notices, notice)

    for transcript in extracted_metadata.structured_transcripts:
        _append_unique(transcripts, transcript)

    for source_type in extracted_metadata.structured_digital_source_types:
        _append_unique(digital_source_types, source_type)

    for media_label in extracted_metadata.primary_media_entities_missing_attribution:
        _add_finding(
            "media_missing_attribution",
            "info",
            f"Primary media entity {media_label} lacks Schema.org attribution or licensing fields "
            "(creditText, copyrightNotice, license, or acquireLicensePage).",
            target=media_label,
        )

    for author in authors:
        if author.strip().lower() in _GENERIC_AUTHOR_NAMES:
            _add_finding(
                "author_generic_placeholder",
                "warning",
                f"Generic placeholder author name detected: '{author}'.",
                target=author,
            )

    if authors and not grounded_authors:
        _add_finding(
            "author_ungrounded",
            "warning",
            "Author names are present but none are grounded with a profile URL, sameAs, or @id reference.",
            target=base_url or None,
            add_to_issues=False,
        )

    distinct_canonicals: list[str] = []
    seen_canonical_norms: set[str] = set()
    for candidate in (*html_canonicals, *header_canonicals):
        norm = normalize_url_for_comparison(candidate)
        if norm not in seen_canonical_norms:
            seen_canonical_norms.add(norm)
            distinct_canonicals.append(candidate)

    canonical_url: str | None = distinct_canonicals[0] if distinct_canonicals else None
    has_canonical_conflict = len(distinct_canonicals) > 1
    if has_canonical_conflict:
        html_norms = {normalize_url_for_comparison(u) for u in html_canonicals}
        header_norms = {normalize_url_for_comparison(u) for u in header_canonicals}
        if html_norms and header_norms and html_norms != header_norms:
            conflict_msg = (
                f'Conflicting canonical declarations between HTML <link rel="canonical"> '
                f"({html_canonicals[0]}) and HTTP Link header ({header_canonicals[0]})."
            )
        else:
            conflict_msg = (
                f"Multiple conflicting canonical URLs declared: {', '.join(distinct_canonicals)}."
            )
        _add_finding(
            "canonical_conflict",
            "error",
            conflict_msg,
            target=distinct_canonicals[1],
        )

    canonical_status, canonical_matches_final_url, canonical_issue = classify_canonical(
        canonical_url,
        base_url,
    )
    if canonical_issue:
        if canonical_status == "missing":
            _add_finding("canonical_missing", "error", canonical_issue, target=base_url or None)
        elif canonical_status == "cross_origin_mismatch":
            _add_finding(
                "canonical_cross_origin_mismatch",
                "error",
                canonical_issue,
                target=canonical_url,
            )
        elif canonical_status == "same_origin_mismatch":
            _add_finding(
                "canonical_same_origin_mismatch",
                "warning",
                canonical_issue,
                target=canonical_url,
            )

    html_lang_valid = False
    if html_lang is None:
        _add_finding(
            "html_lang_missing",
            "warning",
            "Missing <html lang> attribute.",
            target=base_url or None,
        )
    elif is_valid_bcp47(html_lang):
        html_lang_valid = True
    else:
        _add_finding(
            "html_lang_invalid",
            "warning",
            f"Invalid BCP-47 language tag in <html lang>: '{html_lang}'.",
            target=html_lang,
        )

    if content_language is not None:
        cl_tokens = [tok.strip() for tok in content_language.split(",") if tok.strip()]
        valid_cl_primaries: set[str] = set()
        for tok in cl_tokens:
            if is_valid_bcp47(tok):
                valid_cl_primaries.add(primary_lang_subtag(tok))
            else:
                _add_finding(
                    "content_language_invalid",
                    "warning",
                    f"Invalid BCP-47 language tag in Content-Language header: '{tok}'.",
                    target=tok,
                )
        if html_lang_valid and valid_cl_primaries:
            assert html_lang is not None
            if primary_lang_subtag(html_lang) not in valid_cl_primaries:
                _add_finding(
                    "locale_mismatch",
                    "warning",
                    f'Language mismatch: <html lang="{html_lang}"> conflicts with Content-Language header "{content_language}".',
                    target=content_language,
                )

    if og_locale is not None and not is_valid_bcp47(og_locale.replace("_", "-")):
        _add_finding(
            "og_locale_invalid",
            "warning",
            f"Invalid locale tag in og:locale: '{og_locale}'.",
            target=og_locale,
        )

    if hreflang_links and (base_url or canonical_url):
        self_targets = {
            normalize_url_for_comparison(u)
            for u in (base_url, canonical_url)
            if u
        }
        has_self_hreflang = any(
            normalize_url_for_comparison(link.url) in self_targets
            for link in hreflang_links
        )
        if not has_self_hreflang:
            _add_finding(
                "hreflang_missing_self",
                "warning",
                "hreflang alternate set does not include a self-referencing entry for this page.",
                target=base_url or canonical_url,
            )

    published_date = (
        jsonld_dates["published"]
        or extracted_metadata.structured_published_date
        or meta_published_date
        or extracted_metadata.meta_published_date
        or time_date
    )
    modified_date = (
        jsonld_dates["modified"]
        or extracted_metadata.structured_modified_date
        or meta_modified_date
        or extracted_metadata.meta_modified_date
    )
    last_modified = parse_http_date(_get_header(headers, "last-modified"))

    dates_valid = True
    published_dt = parse_utc_datetime(published_date)
    modified_dt_for_order = parse_utc_datetime(modified_date, end_of_day_for_date_only=True)
    if published_dt is not None and modified_dt_for_order is not None and modified_dt_for_order < published_dt:
        dates_valid = False
        _add_finding(
            "dates_inverted",
            "error",
            f"modified_date ({modified_date}) precedes published_date ({published_date}).",
            target=modified_date,
        )

    future_limit = datetime.now(timezone.utc) + timedelta(hours=24)
    for label, raw_date in (
        ("published_date", published_date),
        ("modified_date", modified_date),
        ("last_modified", last_modified),
    ):
        dt = parse_utc_datetime(raw_date)
        if dt is not None and dt > future_limit:
            dates_valid = False
            _add_finding(
                "date_in_future",
                "error",
                f"{label} ({raw_date}) is more than 24 hours in the future.",
                target=raw_date,
            )

    canonical_ok = (
        canonical_url is not None
        and canonical_status not in ("missing", "cross_origin_mismatch")
        and not has_canonical_conflict
    )
    provenance_passed = bool(
        canonical_ok
        and (authors or publishers)
        and (published_date or modified_date or last_modified)
        and dates_valid
    )

    report = ProvenanceReport(
        passed=provenance_passed,
        canonical_url=canonical_url,
        canonical_status=canonical_status,
        canonical_matches_final_url=canonical_matches_final_url,
        html_lang=html_lang,
        content_language=content_language,
        og_locale=og_locale,
        hreflang_links=hreflang_links,
        authors=authors,
        grounded_authors=grounded_authors,
        publishers=publishers,
        published_date=published_date,
        modified_date=modified_date,
        last_modified=last_modified,
        dates_valid=dates_valid,
        same_as=same_as,
        entity_ids=entity_ids,
        license_urls=license_urls,
        acquire_license_urls=acquire_license_urls,
        credit_texts=credit_texts,
        copyright_notices=copyright_notices,
        transcripts=transcripts,
        digital_source_types=digital_source_types,
        detected_formats=list(extracted_metadata.detected_formats),
        issues=provenance_issues,
        findings=findings,
    )
    return report, author_profile_urls


def extract_provenance(
    html: str,
    base_url: str = "",
    headers: Mapping[str, str] | None = None,
) -> ProvenanceReport:
    report, _ = analyze_provenance(html, base_url=base_url, headers=headers)
    return report


async def _fetch_html_with_redirects(
    client: httpx.AsyncClient,
    url: str,
    *,
    max_bytes: int,
    validate_url: UrlValidator,
) -> tuple[httpx.Response, str]:
    current_url = url
    await validate_url(current_url)
    redirects = 0
    while True:
        async with client.stream("GET", current_url, follow_redirects=False) as response:
            if response.is_redirect:
                location = response.headers.get("location")
                if not location:
                    return response, ""
                redirects += 1
                if redirects > MAX_PROVENANCE_REDIRECTS:
                    raise httpx.TooManyRedirects("Exceeded maximum redirects", request=response.request)
                next_url = urljoin(str(response.url), location)
                await validate_url(next_url)
                current_url = next_url
                continue

            chunks: list[bytes] = []
            total = 0
            async for chunk in response.aiter_bytes():
                if not chunk:
                    continue
                remaining = max_bytes - total
                if remaining <= 0:
                    break
                chunks.append(chunk[:remaining])
                total += min(len(chunk), remaining)
                if total >= max_bytes:
                    break
            raw = b"".join(chunks)
            text = raw.decode(response.encoding or "utf-8", errors="replace")
            return response, text


async def _probe_url_reachability(
    client: httpx.AsyncClient,
    url: str,
    *,
    validate_url: UrlValidator,
) -> httpx.Response:
    current_url = url
    await validate_url(current_url)

    async def _send(method: Literal["HEAD", "GET"]) -> httpx.Response:
        nonlocal current_url
        redirects = 0
        while True:
            if method == "HEAD":
                resp = await client.head(current_url, follow_redirects=False)
            else:
                async with client.stream("GET", current_url, follow_redirects=False) as stream_resp:
                    resp = stream_resp
            if not resp.is_redirect:
                return resp
            location = resp.headers.get("location")
            if not location:
                return resp
            redirects += 1
            if redirects > MAX_PROVENANCE_REDIRECTS:
                raise httpx.TooManyRedirects("Exceeded maximum redirects", request=resp.request)
            next_url = urljoin(str(resp.url), location)
            await validate_url(next_url)
            current_url = next_url

    response = await _send("HEAD")
    if response.status_code in (405, 501):
        response = await _send("GET")
    return response


async def verify_provenance_deep(
    client: httpx.AsyncClient,
    report: ProvenanceReport,
    final_url: str,
    author_profile_urls: Iterable[str],
    *,
    deadline: float | None = None,
    config: Settings | None = None,
    validate_url: UrlValidator = validate_public_url,
) -> ProvenanceReport:
    """Verify hreflang reciprocal return links and author profile URL reachability in deep mode."""
    cfg = config if config is not None else settings
    issues = list(report.issues)
    findings = list(report.findings)
    budget_exceeded = False

    def _remaining_budget() -> float | None:
        if deadline is None:
            return None
        return deadline - time.monotonic()

    def _add_finding(
        code: str,
        severity: Literal["error", "warning", "info"],
        message: str,
        *,
        target: str | None = None,
        add_to_issues: bool = True,
    ) -> None:
        findings.append(
            ValidationFinding(
                code=code,
                severity=severity,
                message=message,
                target=target,
            )
        )
        if add_to_issues:
            issues.append(message)

    self_targets = {
        normalize_url_for_comparison(u)
        for u in (final_url, report.canonical_url)
        if u
    }

    hreflang_targets: list[str] = []
    for link in report.hreflang_links:
        norm = normalize_url_for_comparison(link.url)
        if norm in self_targets:
            continue
        if link.url not in hreflang_targets:
            hreflang_targets.append(link.url)

    if len(hreflang_targets) > cfg.deep_max_hreflang_checks:
        _add_finding(
            "hreflang_checks_capped",
            "info",
            f"Checked {cfg.deep_max_hreflang_checks} of {len(hreflang_targets)} external hreflang targets.",
            target=final_url,
            add_to_issues=False,
        )
    hreflang_to_check = hreflang_targets[: cfg.deep_max_hreflang_checks]

    for target_url in hreflang_to_check:
        remaining = _remaining_budget()
        if remaining is not None and remaining <= 0:
            budget_exceeded = True
            break
        try:
            coro = _fetch_html_with_redirects(
                client,
                target_url,
                max_bytes=cfg.max_response_bytes,
                validate_url=validate_url,
            )
            response, target_html = (
                await asyncio.wait_for(coro, timeout=remaining)
                if remaining is not None
                else await coro
            )
        except asyncio.TimeoutError:
            budget_exceeded = True
            break
        except ValueError as exc:
            _add_finding(
                "hreflang_target_ssrf_blocked",
                "error",
                f"hreflang target '{target_url}' blocked by SSRF guard: {exc}",
                target=target_url,
            )
            continue
        except httpx.HTTPError as exc:
            _add_finding(
                "hreflang_target_unreachable",
                "warning",
                f"hreflang target '{target_url}' could not be reached: {exc}",
                target=target_url,
            )
            continue

        status_code = int(response.status_code)
        if not (200 <= status_code < 300):
            _add_finding(
                "hreflang_target_unreachable",
                "warning",
                f"hreflang target '{target_url}' returned HTTP {status_code}.",
                target=target_url,
            )
            continue

        target_final_url = str(response.url) if getattr(response, "url", None) is not None else target_url
        return_links = extract_hreflang_links(
            target_html,
            base_url=target_final_url,
            headers=getattr(response, "headers", None),
        )
        has_reciprocal = any(
            normalize_url_for_comparison(link.url) in self_targets
            for link in return_links
        )
        if not has_reciprocal:
            _add_finding(
                "hreflang_missing_reciprocal",
                "warning",
                f"hreflang target '{target_url}' does not include a reciprocal return link to '{final_url}'.",
                target=target_url,
            )

    deduped_profiles: list[str] = []
    for raw_profile in author_profile_urls:
        if raw_profile and raw_profile not in deduped_profiles:
            deduped_profiles.append(raw_profile)
    profiles_to_check = deduped_profiles[: cfg.deep_max_author_profile_checks]

    if not budget_exceeded:
        for profile_url in profiles_to_check:
            remaining = _remaining_budget()
            if remaining is not None and remaining <= 0:
                budget_exceeded = True
                break
            try:
                coro = _probe_url_reachability(
                    client,
                    profile_url,
                    validate_url=validate_url,
                )
                response = (
                    await asyncio.wait_for(coro, timeout=remaining)
                    if remaining is not None
                    else await coro
                )
            except asyncio.TimeoutError:
                budget_exceeded = True
                break
            except ValueError as exc:
                _add_finding(
                    "author_profile_ssrf_blocked",
                    "error",
                    f"Author profile URL '{profile_url}' blocked by SSRF guard: {exc}",
                    target=profile_url,
                )
                continue
            except httpx.HTTPError as exc:
                _add_finding(
                    "author_profile_unreachable",
                    "warning",
                    f"Author profile URL '{profile_url}' could not be reached: {exc}",
                    target=profile_url,
                )
                continue

            status_code = int(response.status_code)
            if not (200 <= status_code < 300):
                _add_finding(
                    "author_profile_unreachable",
                    "warning",
                    f"Author profile URL '{profile_url}' returned HTTP {status_code}.",
                    target=profile_url,
                )

    if budget_exceeded:
        _add_finding(
            "provenance_deep_budget_exceeded",
            "warning",
            "Deep provenance verification stopped early because the wall-clock time budget expired.",
            target=final_url,
        )

    return report.model_copy(
        update={
            "issues": issues,
            "findings": findings,
        }
    )
