from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

from .models import WafBarrier

CHALLENGE_STATUS_CODES = frozenset({403, 429, 503})
ACCESS_BLOCK_STATUS_CODES = frozenset({401, 402, 403, 429, 503})
INTERSTITIAL_STATUS_CODES = frozenset({200, 202, 403, 429, 503})
MAX_WAF_HTML_SCAN_BYTES = 65_536

_ACCESS_BLOCK_LABELS: dict[int, tuple[str, str]] = {
    401: ("auth-required", "authentication required"),
    402: ("payment-required", "payment required"),
    403: ("forbidden", "access forbidden"),
    429: ("rate-limited", "rate limited"),
    503: ("service-unavailable", "service unavailable"),
}

_META_REFRESH_RE = re.compile(
    r"""<meta\b[^>]*http-equiv\s*=\s*["']?\s*refresh\s*["']?[^>]*>""",
    re.IGNORECASE,
)
_META_CONTENT_RE = re.compile(
    r"""content\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))""",
    re.IGNORECASE,
)
_CHALLENGE_REFRESH_MARKERS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("cloudflare", re.compile(r"/cdn-cgi/challenge-platform|/cdn-cgi/l/chk_jschl", re.IGNORECASE)),
    ("datadome", re.compile(r"captcha-delivery\.com|datadome", re.IGNORECASE)),
    ("imperva", re.compile(r"/_Incapsula_Resource", re.IGNORECASE)),
    ("akamai", re.compile(r"/_sec/cp_challenge|bm-verify", re.IGNORECASE)),
    ("aws-waf", re.compile(r"awswaf|aws-waf-captcha", re.IGNORECASE)),
)

_HTML_INTERSTITIAL_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    (
        "cloudflare",
        "cloudflare:/cdn-cgi/challenge-platform/",
        re.compile(r"/cdn-cgi/challenge-platform/", re.IGNORECASE),
    ),
    (
        "cloudflare",
        "cloudflare:window._cf_chl_opt",
        re.compile(r"window\._cf_chl_opt\b", re.IGNORECASE),
    ),
    (
        "cloudflare",
        "cloudflare:cf-browser-verification",
        re.compile(r"""(?:class|id)\s*=\s*["'][^"']*cf-browser-verification""", re.IGNORECASE),
    ),
    (
        "cloudflare",
        "cloudflare:just-a-moment-challenge",
        re.compile(
            r"<title>\s*Just a moment\.\.\.\s*</title>[\s\S]{0,4000}(?:cloudflare|challenge-platform|cf_chl|enable javascript and cookies to continue)",
            re.IGNORECASE,
        ),
    ),
    (
        "datadome",
        "datadome:captcha-delivery",
        re.compile(r"(?:geo\.|ct\.)?captcha-delivery\.com", re.IGNORECASE),
    ),
    (
        "aws-waf",
        "aws-waf:challenge-script",
        re.compile(r"AwsWafIntegration|awswaf\.com/challenge|aws-waf-captcha", re.IGNORECASE),
    ),
    (
        "perimeterx",
        "perimeterx:px-captcha",
        re.compile(r"""id\s*=\s*["']px-captcha["']""", re.IGNORECASE),
    ),
    (
        "imperva",
        "imperva:incapsula-resource",
        re.compile(r"/_Incapsula_Resource", re.IGNORECASE),
    ),
    (
        "akamai",
        "akamai:bot-manager-challenge",
        re.compile(r"/_sec/cp_challenge/|bm-verify", re.IGNORECASE),
    ),
)

_CF_STATUS_BODY_RE = re.compile(
    r"Attention Required!\s*\|\s*Cloudflare|Checking your browser before accessing|Cloudflare Ray ID:",
    re.IGNORECASE,
)


def _header_get(headers: Mapping[str, str] | None, name: str) -> str | None:
    if not headers:
        return None
    if hasattr(headers, "get"):
        direct = headers.get(name)
        if direct is not None:
            return direct
    name_lower = name.lower()
    for key, value in headers.items():
        if key.lower() == name_lower:
            return value
    return None


def _infer_block_provider(headers: Mapping[str, str] | None) -> str:
    if not headers:
        return "unknown"
    if _header_get(headers, "x-vercel-id") or _header_get(headers, "x-vercel-error"):
        return "vercel"
    if _header_get(headers, "cf-ray"):
        return "cloudflare"
    if _header_get(headers, "x-akamai-request-id") or _header_get(headers, "akamai-grn"):
        return "akamai"
    if _header_get(headers, "x-fastly-request-id"):
        return "fastly"
    server = (_header_get(headers, "server") or "").lower()
    if "cloudflare" in server:
        return "cloudflare"
    if "vercel" in server:
        return "vercel"
    if "fastly" in server:
        return "fastly"
    if "akamai" in server or "ghost" in server:
        return "akamai"
    if "nginx" in server:
        return "nginx"
    via = (_header_get(headers, "via") or "").lower()
    if "varnish" in via and _header_get(headers, "x-served-by"):
        return "fastly"
    return "unknown"


def detect_waf_barriers(response: Any, html: str = "") -> list[WafBarrier]:
    """Detect deterministic WAF and bot-challenge barriers from HTTP response and HTML body.

    Limits detection to deterministic challenge headers, explicit challenge interstitial
    markers, and challenge meta-refresh gates so normal pages never trigger false positives.
    """
    headers = getattr(response, "headers", None)
    status_code: int | None = getattr(response, "status_code", None)
    barriers: list[WafBarrier] = []
    seen: set[tuple[str, str, str]] = set()

    def _add(
        provider: str,
        signal_type: str,
        signal: str,
        detail: str,
    ) -> None:
        key = (provider, signal_type, signal)
        if key not in seen:
            seen.add(key)
            barriers.append(
                WafBarrier(
                    provider=provider,
                    signal_type=signal_type,  # type: ignore[arg-type]
                    signal=signal,
                    status_code=status_code,
                    detail=detail,
                )
            )

    # 1. Deterministic WAF challenge headers
    cf_mitigated = _header_get(headers, "cf-mitigated")
    if cf_mitigated and "challenge" in cf_mitigated.lower():
        _add(
            "cloudflare",
            "header",
            f"cf-mitigated: {cf_mitigated.strip()}",
            "Cloudflare mitigated the request with a bot challenge header.",
        )

    x_datadome = _header_get(headers, "x-datadome")
    if x_datadome and x_datadome.strip():
        _add(
            "datadome",
            "header",
            f"x-datadome: {x_datadome.strip()}",
            "DataDome bot protection header detected.",
        )
    elif status_code in CHALLENGE_STATUS_CODES:
        x_dd_cid = _header_get(headers, "x-datadome-cid")
        if x_dd_cid and x_dd_cid.strip():
            _add(
                "datadome",
                "header",
                "x-datadome-cid",
                "DataDome challenge session header returned on blocked response.",
            )

    amzn_waf = _header_get(headers, "x-amzn-waf-action")
    if amzn_waf and amzn_waf.strip().lower() in {"challenge", "captcha", "block"}:
        _add(
            "aws-waf",
            "header",
            f"x-amzn-waf-action: {amzn_waf.strip()}",
            "AWS WAF action header indicates automated traffic challenge or block.",
        )

    sucuri_block = _header_get(headers, "x-sucuri-block")
    if sucuri_block and sucuri_block.strip():
        _add(
            "sucuri",
            "header",
            f"x-sucuri-block: {sucuri_block.strip()}",
            "Sucuri WAF block header detected.",
        )

    px_blocked = _header_get(headers, "x-px-blocked") or _header_get(headers, "x-perimeterx")
    if px_blocked and px_blocked.strip():
        header_name = "x-px-blocked" if _header_get(headers, "x-px-blocked") else "x-perimeterx"
        _add(
            "perimeterx",
            "header",
            f"{header_name}: {px_blocked.strip()}",
            "PerimeterX/HUMAN bot protection header detected.",
        )

    # 2. Deterministic HTML challenge interstitials and meta-refresh gates
    if html and (status_code is None or status_code in INTERSTITIAL_STATUS_CODES):
        snippet = html[:MAX_WAF_HTML_SCAN_BYTES]

        for provider, signal, pattern in _HTML_INTERSTITIAL_PATTERNS:
            if pattern.search(snippet):
                _add(
                    provider,
                    "html_interstitial",
                    signal,
                    f"Deterministic {provider} HTML bot-challenge interstitial detected.",
                )

        # Meta-refresh challenge gates
        for match in _META_REFRESH_RE.finditer(snippet):
            tag = match.group(0)
            content_match = _META_CONTENT_RE.search(tag)
            if not content_match:
                continue
            refresh_content = (
                content_match.group(1)
                or content_match.group(2)
                or content_match.group(3)
                or ""
            ).strip()
            if not refresh_content:
                continue
            matched_provider: str | None = None
            for provider, marker_re in _CHALLENGE_REFRESH_MARKERS:
                if marker_re.search(refresh_content):
                    matched_provider = provider
                    break
            if matched_provider:
                _add(
                    matched_provider,
                    "meta_refresh",
                    f"meta-refresh: {refresh_content[:120]}",
                    f"Meta-refresh redirect to {matched_provider} challenge gate detected.",
                )
            elif status_code in CHALLENGE_STATUS_CODES:
                _add(
                    "unknown",
                    "meta_refresh",
                    f"meta-refresh: {refresh_content[:120]}",
                    f"Meta-refresh gate returned with HTTP {status_code}.",
                )

        # 3. Challenge HTTP status codes paired with explicit provider block body
        if status_code in CHALLENGE_STATUS_CODES and not barriers:
            server = (_header_get(headers, "server") or "").lower()
            if "cloudflare" in server and _CF_STATUS_BODY_RE.search(snippet):
                _add(
                    "cloudflare",
                    "status_code",
                    f"http-{status_code}:cloudflare-block",
                    f"Cloudflare returned HTTP {status_code} with an explicit challenge/block page.",
                )

    # 4. Generic HTTP 401, 402, 403, and 429 access blocks without known WAF markers
    if status_code in ACCESS_BLOCK_STATUS_CODES and not barriers:
        provider = _infer_block_provider(headers)
        slug, reason = _ACCESS_BLOCK_LABELS[status_code]
        _add(
            provider,
            "status_code",
            f"http-{status_code}:{slug}",
            f"Target returned HTTP {status_code} ({reason}) without recognized WAF challenge headers.",
        )

    return barriers
