from __future__ import annotations

import asyncio
import re
import time
from collections.abc import Awaitable, Callable, Mapping
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from itertools import combinations

import httpx

from .config import settings
from .models import (
    CacheControlDirectives,
    ConditionalProbeReport,
    FreshnessDriftPair,
    HttpFreshnessReport,
    RateLimitInfo,
    ValidationFinding,
)
from .provenance import parse_http_date, parse_utc_datetime
from .security import validate_public_url

BACKOFF_STATUS_CODES = frozenset({429, 503})
_RATE_LIMIT_HEADER_NAMES = frozenset(
    {
        "ratelimit",
        "ratelimit-limit",
        "ratelimit-remaining",
        "ratelimit-reset",
        "ratelimit-policy",
    }
)
_CACHE_CONTROL_TOKEN_RE = re.compile(
    r"""([a-zA-Z0-9_-]+)(?:\s*=\s*(?:"([^"]*)"|([^\s,;]+)))?"""
)
_LEADING_INT_RE = re.compile(r"^\s*(\d+)")
_STRUCTURED_KV_RE = re.compile(r"""\b([a-zA-Z0-9_-]+)\s*=\s*"?(\d+)"?""")
_UNIX_EPOCH_THRESHOLD = 1_000_000_000


def _get_header_values(headers: httpx.Headers | Mapping[str, str] | None, name: str) -> list[str]:
    if not headers:
        return []
    if hasattr(headers, "get_list"):
        raw_values = headers.get_list(name)
        return [val for val in raw_values if isinstance(val, str) and val.strip()]
    target = name.lower()
    values: list[str] = []
    for key, val in headers.items():
        if key.lower() == target and isinstance(val, str) and val.strip():
            values.append(val)
    return values


def _get_header(headers: httpx.Headers | Mapping[str, str] | None, name: str) -> str | None:
    values = _get_header_values(headers, name)
    if not values:
        return None
    return values[0].strip()


def _parse_non_negative_int(value: str | None) -> int | None:
    if not value:
        return None
    cleaned = value.strip()
    if not cleaned:
        return None
    if cleaned.isdigit():
        return int(cleaned)
    return None


def _parse_leading_int(value: str | None) -> int | None:
    if not value:
        return None
    match = _LEADING_INT_RE.match(value)
    if not match:
        return None
    return int(match.group(1))


def parse_retry_after(
    headers: httpx.Headers | Mapping[str, str] | None,
    *,
    now: datetime | None = None,
) -> tuple[str | None, int | None]:
    """Parse Retry-After header as raw string and normalized non-negative delay seconds."""
    raw = _get_header(headers, "retry-after")
    if raw is None:
        return None, None

    delta = _parse_non_negative_int(raw)
    if delta is not None:
        return raw, delta

    try:
        dt = parsedate_to_datetime(raw)
    except (TypeError, ValueError, IndexError, OverflowError):
        return raw, None
    if dt is None:
        return raw, None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    else:
        dt = dt.astimezone(timezone.utc)

    reference = now.astimezone(timezone.utc) if now is not None else datetime.now(timezone.utc)
    delay_seconds = max(0, int(round((dt - reference).total_seconds())))
    return raw, delay_seconds


def parse_rate_limit_headers(
    headers: httpx.Headers | Mapping[str, str] | None,
    *,
    now: datetime | None = None,
) -> tuple[dict[str, str], RateLimitInfo | None]:
    """Extract and parse standard RateLimit and X-RateLimit-* headers."""
    if not headers:
        return {}, None

    raw_headers: dict[str, str] = {}
    items = headers.multi_items() if hasattr(headers, "multi_items") else headers.items()
    for key, val in items:
        if not isinstance(key, str) or not isinstance(val, str):
            continue
        key_lower = key.strip().lower()
        val_clean = val.strip()
        if not val_clean:
            continue
        if key_lower in _RATE_LIMIT_HEADER_NAMES or key_lower.startswith("x-ratelimit-"):
            if key_lower in raw_headers:
                raw_headers[key_lower] = f"{raw_headers[key_lower]}, {val_clean}"
            else:
                raw_headers[key_lower] = val_clean

    if not raw_headers:
        return {}, None

    limit: int | None = None
    remaining: int | None = None
    reset_seconds: int | None = None
    policy: str | None = raw_headers.get("ratelimit-policy")

    # Parse IETF combined RateLimit header (e.g. `limit=100, remaining=0, reset=30` or `"default";r=0;t=30`)
    combined = raw_headers.get("ratelimit")
    if combined:
        for param_name, param_val in _STRUCTURED_KV_RE.findall(combined):
            p_lower = param_name.lower()
            int_val = int(param_val)
            if p_lower in {"limit", "q"} and limit is None:
                limit = int_val
            elif p_lower in {"remaining", "r"} and remaining is None:
                remaining = int_val
            elif p_lower in {"reset", "t"} and reset_seconds is None:
                reset_seconds = int_val

    for key in ("ratelimit-limit", "x-ratelimit-limit"):
        if limit is None and key in raw_headers:
            limit = _parse_leading_int(raw_headers[key])

    for key in ("ratelimit-remaining", "x-ratelimit-remaining"):
        if remaining is None and key in raw_headers:
            remaining = _parse_leading_int(raw_headers[key])

    reference = now.astimezone(timezone.utc) if now is not None else datetime.now(timezone.utc)
    for key in ("ratelimit-reset", "x-ratelimit-reset"):
        if reset_seconds is None and key in raw_headers:
            parsed_reset = _parse_leading_int(raw_headers[key])
            if parsed_reset is not None:
                if parsed_reset >= _UNIX_EPOCH_THRESHOLD:
                    reset_seconds = max(0, int(round(parsed_reset - reference.timestamp())))
                else:
                    reset_seconds = parsed_reset

    return raw_headers, RateLimitInfo(
        limit=limit,
        remaining=remaining,
        reset_seconds=reset_seconds,
        policy=policy,
        raw_headers=raw_headers,
    )


def extract_backoff_headers(
    headers: httpx.Headers | Mapping[str, str] | None,
    *,
    status_code: int | None = None,
    now: datetime | None = None,
) -> tuple[str | None, int | None, dict[str, str], RateLimitInfo | None]:
    """Extract Retry-After and RateLimit backoff signals for HTTP 429 and 503 responses."""
    if status_code is not None and status_code not in BACKOFF_STATUS_CODES:
        return None, None, {}, None
    retry_after_raw, retry_after_seconds = parse_retry_after(headers, now=now)
    rate_limit_headers, rate_limit_info = parse_rate_limit_headers(headers, now=now)
    return retry_after_raw, retry_after_seconds, rate_limit_headers, rate_limit_info


def parse_cache_control(headers: httpx.Headers | Mapping[str, str] | None) -> CacheControlDirectives:
    """Parse Cache-Control directives across one or more response headers."""
    values = _get_header_values(headers, "cache-control")
    if not values:
        return CacheControlDirectives()

    raw = ", ".join(val.strip() for val in values if val.strip())
    max_age: int | None = None
    s_maxage: int | None = None
    no_cache = False
    no_store = False
    must_revalidate = False
    stale_while_revalidate: int | None = None
    public = False
    private = False

    for match in _CACHE_CONTROL_TOKEN_RE.finditer(raw):
        directive = match.group(1).lower()
        val = match.group(2) if match.group(2) is not None else match.group(3)
        if directive == "max-age":
            parsed = _parse_non_negative_int(val)
            if parsed is not None:
                max_age = parsed
        elif directive == "s-maxage":
            parsed = _parse_non_negative_int(val)
            if parsed is not None:
                s_maxage = parsed
        elif directive == "no-cache":
            no_cache = True
        elif directive == "no-store":
            no_store = True
        elif directive == "must-revalidate":
            must_revalidate = True
        elif directive == "stale-while-revalidate":
            parsed = _parse_non_negative_int(val)
            if parsed is not None:
                stale_while_revalidate = parsed
        elif directive == "public":
            public = True
        elif directive == "private":
            private = True

    return CacheControlDirectives(
        raw=raw,
        max_age=max_age,
        s_maxage=s_maxage,
        no_cache=no_cache,
        no_store=no_store,
        must_revalidate=must_revalidate,
        stale_while_revalidate=stale_while_revalidate,
        public=public,
        private=private,
    )


def parse_etag(headers: httpx.Headers | Mapping[str, str] | None) -> tuple[str | None, bool | None]:
    """Parse ETag header and classify whether it is a weak (W/...) or strong validator."""
    raw = _get_header(headers, "etag")
    if not raw:
        return None, None
    is_weak = raw.startswith(("W/", "w/"))
    return raw, is_weak


def parse_expires(headers: httpx.Headers | Mapping[str, str] | None) -> tuple[str | None, str | None]:
    """Parse raw Expires header and normalized UTC ISO timestamp when valid."""
    raw = _get_header(headers, "expires")
    if not raw:
        return None, None
    return raw, parse_http_date(raw)


def parse_age(headers: httpx.Headers | Mapping[str, str] | None) -> int | None:
    """Parse non-negative integer Age header seconds."""
    return _parse_non_negative_int(_get_header(headers, "age"))


def parse_vary(headers: httpx.Headers | Mapping[str, str] | None) -> tuple[list[str], bool, bool, bool]:
    """Parse Vary header tokens and classify Accept, User-Agent, and wildcard (*)."""
    values = _get_header_values(headers, "vary")
    if not values:
        return [], False, False, False

    tokens: list[str] = []
    seen_lower: set[str] = set()
    for raw_val in values:
        for part in raw_val.split(","):
            token = part.strip()
            if not token:
                continue
            token_lower = token.lower()
            if token_lower not in seen_lower:
                seen_lower.add(token_lower)
                tokens.append(token)

    return (
        tokens,
        "accept" in seen_lower,
        "user-agent" in seen_lower,
        "*" in seen_lower,
    )


async def probe_conditional_revalidation(
    client: httpx.AsyncClient,
    final_url: str,
    *,
    initial_status_code: int,
    response_headers: httpx.Headers | Mapping[str, str] | None,
    validate_url: Callable[[str], Awaitable[None]] = validate_public_url,
    timeout_seconds: float | None = None,
    deadline: float | None = None,
) -> ConditionalProbeReport:
    """Send at most one bounded conditional GET probe (If-None-Match / If-Modified-Since)."""
    if initial_status_code != 200:
        return ConditionalProbeReport(
            attempted=False,
            skipped_reason=f"Initial response returned HTTP {initial_status_code}; conditional probe skipped.",
            url=final_url,
        )

    etag, _ = parse_etag(response_headers)
    last_modified_raw = _get_header(response_headers, "last-modified")
    if not etag and not last_modified_raw:
        return ConditionalProbeReport(
            attempted=False,
            skipped_reason="Initial response supplied neither ETag nor Last-Modified.",
            url=final_url,
        )

    probe_headers: dict[str, str] = {}
    if etag:
        probe_headers["If-None-Match"] = etag
    if last_modified_raw:
        probe_headers["If-Modified-Since"] = last_modified_raw

    base_timeout = (
        timeout_seconds
        if timeout_seconds is not None
        else settings.conditional_probe_timeout_seconds
    )
    if deadline is not None:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return ConditionalProbeReport(
                attempted=False,
                skipped_reason="Audit timeout budget exhausted before conditional probe.",
                url=final_url,
                sent_if_none_match=etag,
                sent_if_modified_since=last_modified_raw,
                timed_out=True,
                error="Conditional revalidation probe skipped because audit timeout budget was exhausted.",
            )
        effective_timeout = min(base_timeout, remaining)
    else:
        effective_timeout = base_timeout

    try:
        await validate_url(final_url)
    except ValueError as exc:
        return ConditionalProbeReport(
            attempted=False,
            skipped_reason="SSRF validation blocked conditional probe.",
            url=final_url,
            sent_if_none_match=etag,
            sent_if_modified_since=last_modified_raw,
            error=str(exc),
        )

    try:
        response = await asyncio.wait_for(
            client.get(final_url, headers=probe_headers, timeout=effective_timeout),
            timeout=effective_timeout,
        )
    except (httpx.TimeoutException, asyncio.TimeoutError):
        return ConditionalProbeReport(
            attempted=True,
            url=final_url,
            sent_if_none_match=etag,
            sent_if_modified_since=last_modified_raw,
            revalidation_supported=None,
            timed_out=True,
            error=f"Conditional revalidation probe timed out after {effective_timeout:.1f}s.",
        )
    except httpx.HTTPError as exc:
        return ConditionalProbeReport(
            attempted=True,
            url=final_url,
            sent_if_none_match=etag,
            sent_if_modified_since=last_modified_raw,
            revalidation_supported=None,
            error=str(exc) or exc.__class__.__name__,
        )

    probe_status = int(response.status_code)
    revalidation_supported: bool | None
    if probe_status == 304:
        revalidation_supported = True
    elif probe_status == 200:
        revalidation_supported = False
    else:
        revalidation_supported = None

    return ConditionalProbeReport(
        attempted=True,
        url=final_url,
        sent_if_none_match=etag,
        sent_if_modified_since=last_modified_raw,
        status_code=probe_status,
        revalidation_supported=revalidation_supported,
    )


def compare_freshness_timestamps(
    *,
    http_last_modified: str | None = None,
    structured_modified_date: str | None = None,
    sitemap_lastmod: str | None = None,
    drift_threshold_hours: float | None = None,
) -> tuple[list[FreshnessDriftPair], bool, float | None, list[ValidationFinding]]:
    """Compare normalized UTC timestamps across HTTP headers, structured metadata, and sitemap."""
    threshold_hours = (
        drift_threshold_hours
        if drift_threshold_hours is not None
        else settings.freshness_drift_threshold_hours
    )
    threshold_seconds = threshold_hours * 3600.0

    # Normalize each source to (source_name, raw_or_iso, utc_dt)
    sources: list[tuple[str, str, datetime]] = []
    if http_last_modified:
        iso_lm = parse_http_date(http_last_modified) or http_last_modified
        dt_lm = parse_utc_datetime(iso_lm)
        if dt_lm is not None:
            sources.append(("http_last_modified", iso_lm, dt_lm))
    if structured_modified_date:
        dt_mod = parse_utc_datetime(structured_modified_date)
        if dt_mod is not None:
            sources.append(("structured_modified_date", structured_modified_date, dt_mod))
    if sitemap_lastmod:
        dt_sm = parse_utc_datetime(sitemap_lastmod)
        if dt_sm is not None:
            sources.append(("sitemap_lastmod", sitemap_lastmod, dt_sm))

    pairs: list[FreshnessDriftPair] = []
    findings: list[ValidationFinding] = []
    drift_detected = False
    max_drift_hours: float | None = None

    for (src_a, ts_a, dt_a), (src_b, ts_b, dt_b) in combinations(sources, 2):
        delta_seconds = abs((dt_a - dt_b).total_seconds())
        delta_hours = round(delta_seconds / 3600.0, 2)
        exceeds = delta_seconds > threshold_seconds
        if max_drift_hours is None or delta_hours > max_drift_hours:
            max_drift_hours = delta_hours

        pairs.append(
            FreshnessDriftPair(
                source_a=src_a,
                timestamp_a=ts_a,
                source_b=src_b,
                timestamp_b=ts_b,
                delta_seconds=round(delta_seconds, 2),
                delta_hours=delta_hours,
                exceeds_threshold=exceeds,
            )
        )
        if exceeds:
            drift_detected = True
            findings.append(
                ValidationFinding(
                    code="freshness_timestamp_drift",
                    severity="warning",
                    message=(
                        f"Freshness drift of {delta_hours:.1f} hours between {src_a} ({ts_a}) "
                        f"and {src_b} ({ts_b}) exceeds the {threshold_hours:g}h threshold."
                    ),
                    target=f"{src_a} vs {src_b}",
                )
            )

    return pairs, drift_detected, max_drift_hours, findings


def build_http_freshness_report(
    *,
    status_code: int | None,
    response_headers: httpx.Headers | Mapping[str, str] | None,
    conditional_probe: ConditionalProbeReport | None = None,
    structured_modified_date: str | None = None,
    sitemap_lastmod: str | None = None,
    drift_threshold_hours: float | None = None,
) -> HttpFreshnessReport:
    """Build a complete HttpFreshnessReport from response headers, probe results, and timestamps."""
    threshold = (
        drift_threshold_hours
        if drift_threshold_hours is not None
        else settings.freshness_drift_threshold_hours
    )
    cache_control = parse_cache_control(response_headers)
    etag, etag_weak = parse_etag(response_headers)
    expires_raw, expires_utc = parse_expires(response_headers)
    age_seconds = parse_age(response_headers)
    last_modified_raw = _get_header(response_headers, "last-modified")
    last_modified_utc = parse_http_date(last_modified_raw)
    vary_tokens, vary_accept, vary_user_agent, vary_wildcard = parse_vary(response_headers)

    probe = conditional_probe if conditional_probe is not None else ConditionalProbeReport()
    findings: list[ValidationFinding] = []

    if vary_wildcard:
        findings.append(
            ValidationFinding(
                code="vary_wildcard",
                severity="warning",
                message="Vary: * prevents shared caches and AI crawlers from reusing cached responses.",
                target="Vary",
            )
        )
    if vary_user_agent:
        findings.append(
            ValidationFinding(
                code="vary_user_agent",
                severity="warning",
                message="Vary: User-Agent fragments shared caches across crawler user-agents and reduces cache hit rates.",
                target="Vary",
            )
        )
    if cache_control.no_store:
        findings.append(
            ValidationFinding(
                code="cache_no_store",
                severity="info",
                message="Cache-Control includes no-store, disabling response caching by intermediaries and crawlers.",
                target="Cache-Control",
            )
        )
    if status_code == 200 and not etag and not last_modified_raw:
        findings.append(
            ValidationFinding(
                code="missing_cache_validators",
                severity="info",
                message="Response provides neither ETag nor Last-Modified headers for conditional revalidation.",
                target="ETag/Last-Modified",
            )
        )
    if probe.attempted and probe.revalidation_supported is False:
        findings.append(
            ValidationFinding(
                code="conditional_revalidation_ignored",
                severity="warning",
                message=(
                    f"Conditional GET probe returned HTTP {probe.status_code} instead of 304 Not Modified "
                    "despite advertising ETag/Last-Modified validators."
                ),
                target=probe.url,
            )
        )

    drift_pairs, drift_detected, max_drift_hours, drift_findings = compare_freshness_timestamps(
        http_last_modified=last_modified_utc,
        structured_modified_date=structured_modified_date,
        sitemap_lastmod=sitemap_lastmod,
        drift_threshold_hours=threshold,
    )
    findings.extend(drift_findings)

    passed = not any(f.severity in {"warning", "error"} for f in findings)

    return HttpFreshnessReport(
        status_code=status_code,
        cache_control=cache_control,
        etag=etag,
        etag_weak=etag_weak,
        expires=expires_raw,
        expires_utc=expires_utc,
        age_seconds=age_seconds,
        last_modified_raw=last_modified_raw,
        last_modified=last_modified_utc,
        vary_tokens=vary_tokens,
        vary_accept=vary_accept,
        vary_user_agent=vary_user_agent,
        vary_wildcard=vary_wildcard,
        conditional_probe=probe,
        revalidation_supported=probe.revalidation_supported,
        structured_modified_date=structured_modified_date,
        sitemap_lastmod=sitemap_lastmod,
        drift_threshold_hours=threshold,
        drift_detected=drift_detected,
        max_drift_hours=max_drift_hours,
        drift_pairs=drift_pairs,
        passed=passed,
        findings=findings,
    )
