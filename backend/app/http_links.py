"""Bounded RFC 8288 HTTP ``Link`` header parser.

Extracts target URLs and link parameters (``rel``, ``type``, ``hreflang``,
``title``, and arbitrary extension parameters) from ``httpx.Headers`` or any
``Mapping[str, str]`` without external dependencies or unbounded parsing.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from urllib.parse import unquote, urljoin, urlsplit

import httpx

MAX_LINK_HEADER_CHARS = 32_768
MAX_TOTAL_LINK_HEADER_CHARS = 65_536
MAX_LINK_ENTRIES = 200
MAX_PARAMS_PER_LINK = 32


@dataclass(frozen=True)
class ParsedLinkHeader:
    """Single parsed RFC 8288 link-value entry."""

    url: str
    raw_url: str
    rel: frozenset[str] = field(default_factory=frozenset)
    type: str | None = None
    hreflang: str | None = None
    hreflangs: tuple[str, ...] = field(default_factory=tuple)
    title: str | None = None
    params: Mapping[str, str] = field(default_factory=dict)


def _resolve_http_url(raw_url: str, base_url: str = "") -> str | None:
    cleaned = raw_url.strip()
    if not cleaned or any(ch.isspace() or ord(ch) < 32 for ch in cleaned):
        return None
    try:
        parsed = urlsplit(cleaned)
    except ValueError:
        return None
    if parsed.scheme:
        if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
            return None
        return cleaned
    if not base_url:
        return None
    try:
        resolved = urljoin(base_url, cleaned)
        resolved_parts = urlsplit(resolved)
    except ValueError:
        return None
    if resolved_parts.scheme.lower() not in ("http", "https") or not resolved_parts.netloc:
        return None
    return resolved


def _decode_rfc8187(value: str) -> str | None:
    """Best-effort RFC 8187 ext-value decoder (e.g. ``UTF-8''Hello%20World``)."""
    parts = value.split("'", 2)
    if len(parts) != 3:
        return None
    charset, _lang, encoded = parts
    encoding = charset.strip() or "utf-8"
    try:
        return unquote(encoded, encoding=encoding, errors="replace").strip() or None
    except LookupError:
        return unquote(encoded, encoding="utf-8", errors="replace").strip() or None


def _iter_raw_link_values(headers: httpx.Headers | Mapping[str, str] | None) -> list[str]:
    if not headers:
        return []
    if hasattr(headers, "get_list"):
        raw_values = headers.get_list("link")  # type: ignore[union-attr]
        return [v for v in raw_values if isinstance(v, str) and v.strip()]
    values: list[str] = []
    for key, val in headers.items():
        if isinstance(key, str) and key.lower() == "link" and isinstance(val, str) and val.strip():
            values.append(val)
    return values


def parse_link_header_value(
    header_value: str,
    *,
    base_url: str = "",
    max_links: int = MAX_LINK_ENTRIES,
) -> list[ParsedLinkHeader]:
    """Parse a single HTTP ``Link`` header value string into ``ParsedLinkHeader`` entries.

    Uses a bounded linear-time character scanner so malformed or oversized
    headers never raise exceptions or trigger catastrophic backtracking.
    """
    if not isinstance(header_value, str) or not header_value.strip() or max_links <= 0:
        return []

    text = header_value[:MAX_LINK_HEADER_CHARS]
    length = len(text)
    pos = 0
    results: list[ParsedLinkHeader] = []

    while pos < length and len(results) < max_links:
        # Skip leading whitespace and stray commas
        while pos < length and text[pos] in " \t\r\n,":
            pos += 1
        if pos >= length:
            break

        # Expect '<URI-Reference>'
        if text[pos] != "<":
            # Malformed segment: skip forward to next comma outside quotes
            in_quote = False
            while pos < length:
                ch = text[pos]
                if in_quote:
                    if ch == "\\" and pos + 1 < length:
                        pos += 2
                        continue
                    if ch == '"':
                        in_quote = False
                else:
                    if ch == '"':
                        in_quote = True
                    elif ch == ",":
                        pos += 1
                        break
                pos += 1
            continue

        uri_start = pos + 1
        uri_end = text.find(">", uri_start)
        if uri_end == -1:
            # Unterminated URI reference; stop safely
            break

        raw_url = text[uri_start:uri_end].strip()
        pos = uri_end + 1

        # Parse ; param=value pairs until comma or end of string
        params: dict[str, str] = {}
        rel_tokens: frozenset[str] = frozenset()
        media_type: str | None = None
        title: str | None = None
        title_ext: str | None = None
        hreflangs: list[str] = []
        param_count = 0

        while pos < length:
            while pos < length and text[pos] in " \t\r\n":
                pos += 1
            if pos >= length:
                break
            ch = text[pos]
            if ch == ",":
                pos += 1
                break
            if ch != ";":
                # Unexpected trailing garbage before comma/semicolon: skip to next ; or ,
                while pos < length and text[pos] not in ";,":
                    pos += 1
                continue

            # Consume ';'
            pos += 1
            while pos < length and text[pos] in " \t\r\n":
                pos += 1
            if pos >= length or text[pos] in ",;":
                continue

            # Read parameter name
            name_start = pos
            while pos < length and text[pos] not in "=;, \t\r\n":
                pos += 1
            param_name = text[name_start:pos].strip().lower()

            while pos < length and text[pos] in " \t\r\n":
                pos += 1

            param_val = ""
            if pos < length and text[pos] == "=":
                pos += 1
                while pos < length and text[pos] in " \t\r\n":
                    pos += 1
                if pos < length and text[pos] == '"':
                    # Quoted string
                    pos += 1
                    buf: list[str] = []
                    while pos < length:
                        qch = text[pos]
                        if qch == "\\" and pos + 1 < length:
                            buf.append(text[pos + 1])
                            pos += 2
                            continue
                        if qch == '"':
                            pos += 1
                            break
                        buf.append(qch)
                        pos += 1
                    param_val = "".join(buf)
                else:
                    val_start = pos
                    while pos < length and text[pos] not in ";,":
                        pos += 1
                    param_val = text[val_start:pos].strip()

            if not param_name or param_count >= MAX_PARAMS_PER_LINK:
                continue
            param_count += 1

            if param_name not in params:
                params[param_name] = param_val

            if param_name == "rel":
                # RFC 8288 §3.3: only first 'rel' parameter is significant
                if not rel_tokens:
                    tokens = frozenset(tok.strip().lower() for tok in param_val.split() if tok.strip())
                    if tokens:
                        rel_tokens = tokens
            elif param_name == "type":
                if media_type is None and param_val.strip():
                    media_type = param_val.strip()
            elif param_name == "title":
                if title is None and param_val.strip():
                    title = param_val.strip()
            elif param_name == "title*":
                if title_ext is None and param_val.strip():
                    title_ext = _decode_rfc8187(param_val.strip())
            elif param_name == "hreflang":
                cleaned_hl = param_val.strip()
                if cleaned_hl and cleaned_hl not in hreflangs:
                    hreflangs.append(cleaned_hl)

        resolved_url = _resolve_http_url(raw_url, base_url=base_url)
        if not resolved_url:
            continue

        effective_title = title_ext if title_ext is not None else title
        results.append(
            ParsedLinkHeader(
                url=resolved_url,
                raw_url=raw_url,
                rel=rel_tokens,
                type=media_type,
                hreflang=hreflangs[0] if hreflangs else None,
                hreflangs=tuple(hreflangs),
                title=effective_title,
                params=params,
            )
        )

    return results


def parse_link_headers(
    headers: httpx.Headers | Mapping[str, str] | None,
    *,
    base_url: str = "",
    max_links: int = MAX_LINK_ENTRIES,
) -> list[ParsedLinkHeader]:
    """Parse all ``Link`` headers from ``httpx.Headers`` or a ``Mapping[str, str]``."""
    raw_values = _iter_raw_link_values(headers)
    if not raw_values or max_links <= 0:
        return []

    results: list[ParsedLinkHeader] = []
    remaining_chars = MAX_TOTAL_LINK_HEADER_CHARS

    for raw_val in raw_values:
        if remaining_chars <= 0 or len(results) >= max_links:
            break
        bounded_val = raw_val[: min(MAX_LINK_HEADER_CHARS, remaining_chars)]
        remaining_chars -= len(bounded_val)
        parsed = parse_link_header_value(
            bounded_val,
            base_url=base_url,
            max_links=max_links - len(results),
        )
        results.extend(parsed)

    return results
