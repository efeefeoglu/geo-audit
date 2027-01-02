from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from collections.abc import Mapping
from datetime import datetime, timezone
from typing import Literal, NamedTuple
from urllib.parse import urljoin, urlsplit

import httpx
from bs4 import BeautifulSoup

from .models import (
    AIPolicyReport,
    AITxtReport,
    AITxtRule,
    AgentEffectivePolicy,
    AgentRule,
    ContentSignalDirective,
    ContentUsageDirective,
    PageDirective,
    PolicyConflict,
    RSLContentRule,
    RSLDiscoverySource,
    RSLDocumentReport,
    RSLPaymentTerm,
    RobotsReport,
    TDMRepFileReport,
    TDMSignal,
    ValidationFinding,
)
from .provenance import parse_http_date, parse_iso_date
from .robots_parser import (
    MAX_PATTERN_LENGTH,
    MAX_ROBOTS_BYTES,
    _collapse_wildcards,
    _extract_target_path,
    _match_wildcard,
    _normalize_agent_token,
    _normalize_percent_encoding,
)

AI_AGENT_CATEGORIES: dict[str, Literal["search", "training"]] = {
    "OAI-SearchBot": "search",
    "ChatGPT-User": "search",
    "PerplexityBot": "search",
    "Perplexity-User": "search",
    "Claude-SearchBot": "search",
    "Claude-User": "search",
    "Amazonbot": "search",
    "Googlebot": "search",
    "Bingbot": "search",
    "Applebot": "search",
    "DuckAssistBot": "search",
    "MistralAI-User": "search",
    "Meta-ExternalFetcher": "search",
    "Google-CloudVertexBot": "search",
    "GPTBot": "training",
    "ClaudeBot": "training",
    "Google-Extended": "training",
    "Applebot-Extended": "training",
    "Meta-ExternalAgent": "training",
    "CCBot": "training",
    "Bytespider": "training",
    "cohere-ai": "training",
}
VALID_CONTENT_SIGNAL_KEYS = frozenset({"ai-train", "search", "ai-input"})
VALID_CONTENT_SIGNAL_VALUES = frozenset({"yes", "no"})
VALID_CONTENT_USAGE_KEYS = frozenset(
    {"bots", "train-ai", "train-genai", "ai-output", "search", "tdm", "ai", "genai"}
)
VALID_CONTENT_USAGE_VALUES = frozenset({"y", "n"})
MAX_RSL_BYTES = 512_000
_UNSAFE_RSL_XML_RE = re.compile(r"<!\s*(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)
_RSL_USAGE_TOKEN_TO_DIMENSIONS: dict[str, tuple[str, ...]] = {
    "all": ("search", "ai_train", "ai_input"),
    "ai-all": ("ai_train", "ai_input"),
    "ai-train": ("ai_train",),
    "ai-input": ("ai_input",),
    "search": ("search",),
    "tdm": ("ai_train", "ai_input"),
    "ai": ("ai_train", "ai_input"),
    "genai": ("ai_train", "ai_input"),
    "train-ai": ("ai_train",),
    "train-genai": ("ai_train",),
    "ai-output": ("ai_input",),
}
_AI_TXT_HTML_PREFIX_RE = re.compile(
    r"^\s*(?:<!doctype\s+html\b|<html\b|<head\b|<body\b|<title\b|<meta\b)",
    re.IGNORECASE,
)
_AI_TXT_USAGE_DIRECTIVE_MAP: dict[str, str] = {
    "training": "ai_train",
    "ai-train": "ai_train",
    "ai_train": "ai_train",
    "train-ai": "ai_train",
    "train-genai": "ai_train",
    "search": "search",
    "indexing": "search",
    "ai-input": "ai_input",
    "ai_input": "ai_input",
    "ai-output": "ai_input",
}
_AI_TXT_METADATA_DIRECTIVES = frozenset(
    {"license", "policy", "contact", "attribution", "sitemap", "crawl-delay", "comments", "comment"}
)
_TDM_PRECEDENCE: tuple[Literal["http_header", "html_meta", "tdmrep_json"], ...] = (
    "http_header",
    "html_meta",
    "tdmrep_json",
)
_PAGE_DIRECTIVE_BLOCKS: dict[str, tuple[str, ...]] = {
    "noindex": ("search", "ai_train", "ai_input"),
    "none": ("search", "ai_train", "ai_input"),
    "noai": ("search", "ai_train", "ai_input"),
    "noimageai": ("ai_train",),
    "nosnippet": ("ai_input",),
}


def is_blocking_max_snippet(directive: PageDirective) -> bool:
    if directive.directive != "max-snippet" or directive.value is None:
        return False
    raw = directive.value.strip()
    if not raw:
        return False
    try:
        return int(raw) == 0
    except ValueError:
        return False


def parse_unavailable_after_datetime(value: str | None) -> datetime | None:
    if not isinstance(value, str):
        return None
    cleaned = value.strip()
    if not cleaned:
        return None
    normalized = parse_iso_date(cleaned) or parse_http_date(cleaned)
    if normalized is None:
        return None
    try:
        if len(normalized) == 10:
            return datetime.fromisoformat(normalized).replace(tzinfo=timezone.utc)
        return datetime.fromisoformat(normalized.replace("Z", "+00:00"))
    except ValueError:
        return None


def is_expired_unavailable_after(
    directive: PageDirective,
    *,
    now: datetime | None = None,
) -> bool:
    if directive.directive != "unavailable_after":
        return False
    parsed = parse_unavailable_after_datetime(directive.value)
    if parsed is None:
        return False
    if now is None:
        now_utc = datetime.now(timezone.utc)
    elif now.tzinfo is None:
        now_utc = now.replace(tzinfo=timezone.utc)
    else:
        now_utc = now.astimezone(timezone.utc)
    return parsed <= now_utc


def format_page_directive_token(directive: PageDirective) -> str:
    if directive.value is not None and directive.value != "":
        return f"{directive.directive}:{directive.value}"
    return directive.directive


def page_directive_blocked_dimensions(
    directive: PageDirective,
    *,
    now: datetime | None = None,
) -> tuple[str, ...]:
    if directive.directive in _PAGE_DIRECTIVE_BLOCKS:
        return _PAGE_DIRECTIVE_BLOCKS[directive.directive]
    if directive.directive == "max-snippet" and is_blocking_max_snippet(directive):
        return ("ai_input",)
    if directive.directive == "unavailable_after" and is_expired_unavailable_after(directive, now=now):
        return ("search", "ai_train", "ai_input")
    return ()
_CONTENT_SIGNAL_TO_DIMENSION: dict[str, str] = {
    "search": "search",
    "ai-train": "ai_train",
    "ai-input": "ai_input",
}


def _get_header_values(
    headers: httpx.Headers | Mapping[str, str] | None,
    name: str,
) -> list[str]:
    if not headers:
        return []
    if hasattr(headers, "get_list"):
        return [val for val in headers.get_list(name) if isinstance(val, str)]
    target = name.lower()
    return [val for key, val in headers.items() if key.lower() == target and isinstance(val, str)]


def _normalize_policy_url(value: object, base_url: str = "") -> str | None:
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


def parse_content_signal_value(
    raw_value: str,
) -> tuple[dict[str, Literal["yes", "no"]], list[str]]:
    """Parse a Content-Signal directive value into valid key=value pairs and malformed entries."""
    signals: dict[str, Literal["yes", "no"]] = {}
    malformed: list[str] = []

    stripped = raw_value.strip()
    if not stripped:
        return signals, ["Empty Content-Signal directive"]

    for part in stripped.split(","):
        entry = part.strip()
        if not entry:
            malformed.append(f"Empty Content-Signal segment in '{stripped}'")
            continue
        if "=" not in entry:
            malformed.append(entry)
            continue
        raw_key, raw_val = entry.split("=", 1)
        key = raw_key.strip().lower()
        val = raw_val.strip().lower()
        if key not in VALID_CONTENT_SIGNAL_KEYS or val not in VALID_CONTENT_SIGNAL_VALUES:
            malformed.append(entry)
            continue
        signals[key] = val  # type: ignore[assignment]

    return signals, malformed


def parse_content_signals_from_headers(
    response_headers: httpx.Headers | Mapping[str, str] | None,
) -> tuple[list[ContentSignalDirective], list[str]]:
    """Parse Content-Signal directives from HTTP response headers."""
    values = _get_header_values(response_headers, "content-signal")
    if not values:
        return [], []

    merged_signals: dict[str, Literal["yes", "no"]] = {}
    malformed: list[str] = []
    raw_parts: list[str] = []

    for header_val in values:
        raw_parts.append(header_val.strip())
        parsed, bad = parse_content_signal_value(header_val)
        merged_signals.update(parsed)
        malformed.extend(bad)

    directives: list[ContentSignalDirective] = []
    if merged_signals:
        directives.append(
            ContentSignalDirective(
                source="http_header",
                user_agent=None,
                signals=merged_signals,
                raw=", ".join(part for part in raw_parts if part),
            )
        )
    return directives, malformed


def parse_content_signals_from_robots(
    robots_text: str | None,
) -> tuple[list[ContentSignalDirective], list[str]]:
    """Parse Content-Signal directives from robots.txt scoped by User-agent group."""
    if not robots_text:
        return [], []

    raw_bytes = robots_text.encode("utf-8", errors="replace")
    if len(raw_bytes) > MAX_ROBOTS_BYTES:
        robots_text = raw_bytes[:MAX_ROBOTS_BYTES].decode("utf-8", errors="ignore")
    if robots_text.startswith("\ufeff"):
        robots_text = robots_text.lstrip("\ufeff")

    current_agents: list[str] = []
    display_names: dict[str, str] = {}
    agent_order: list[str] = []
    signals_by_agent: dict[str, dict[str, Literal["yes", "no"]]] = {}
    raw_by_agent: dict[str, list[str]] = {}
    malformed: list[str] = []
    seen_rule_in_group = False

    for raw_line in robots_text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line or ":" not in line:
            continue

        field, value = line.split(":", 1)
        field_lower = field.strip().lower()
        value = value.strip()

        if field_lower in ("sitemap", "license"):
            continue

        if field_lower == "user-agent":
            token = _normalize_agent_token(value)
            if not token:
                continue
            token_lower = token.lower()
            if seen_rule_in_group:
                current_agents = []
                seen_rule_in_group = False
            if token_lower not in display_names:
                display_names[token_lower] = token
            if token_lower not in current_agents:
                current_agents.append(token_lower)
            continue

        if field_lower == "content-signal":
            if not current_agents:
                malformed.append(f"Orphan Content-Signal outside User-agent group: {value or '(empty)'}")
                continue
            seen_rule_in_group = True
            parsed, bad = parse_content_signal_value(value)
            malformed.extend(bad)
            if parsed:
                for agent_key in current_agents:
                    if agent_key not in signals_by_agent:
                        signals_by_agent[agent_key] = {}
                        raw_by_agent[agent_key] = []
                        agent_order.append(agent_key)
                    signals_by_agent[agent_key].update(parsed)
                    raw_by_agent[agent_key].append(value)
            continue

        if current_agents:
            seen_rule_in_group = True

    directives = [
        ContentSignalDirective(
            source="robots.txt",
            user_agent=display_names[agent_key],
            signals=signals_by_agent[agent_key],
            raw=", ".join(raw_by_agent[agent_key]),
        )
        for agent_key in agent_order
    ]
    return directives, malformed


def _split_rfc8941_dictionary(raw: str) -> tuple[list[str], bool]:
    """Split an RFC 8941 Structured Field Dictionary on top-level commas.

    Respects double-quoted string parameter values and backslash escapes
    (RFC 8941 Section 3.3.3). Returns ``(parts, has_unclosed_quote)``.
    """
    parts: list[str] = []
    current: list[str] = []
    in_quotes = False
    escaped = False

    for ch in raw:
        if escaped:
            current.append(ch)
            escaped = False
            continue
        if in_quotes:
            current.append(ch)
            if ch == "\\":
                escaped = True
            elif ch == '"':
                in_quotes = False
            continue
        if ch == '"':
            in_quotes = True
            current.append(ch)
        elif ch == ",":
            parts.append("".join(current))
            current = []
        else:
            current.append(ch)

    parts.append("".join(current))
    return parts, (in_quotes or escaped)


def parse_content_usage_value(
    raw_value: str,
) -> tuple[dict[str, Literal["y", "n"]], list[str]]:
    """Parse an IETF aipref Content-Usage Structured Field Dictionary into preferences and malformed entries."""
    preferences: dict[str, Literal["y", "n"]] = {}
    malformed: list[str] = []

    stripped = raw_value.strip()
    if not stripped:
        return preferences, ["Empty Content-Usage directive"]

    parts, has_unclosed_quote = _split_rfc8941_dictionary(stripped)
    last_idx = len(parts) - 1

    for idx, part in enumerate(parts):
        entry = part.strip()
        if not entry:
            malformed.append(f"Empty Content-Usage segment in '{stripped}'")
            continue
        if idx == last_idx and has_unclosed_quote:
            malformed.append(entry)
            continue
        if "=" not in entry:
            malformed.append(entry)
            continue
        raw_key, raw_val = entry.split("=", 1)
        key = raw_key.strip().lower()
        # Strip optional RFC 8941 Structured Field parameters (e.g. ';foo="a,b"')
        val_bare = raw_val.split(";", 1)[0].strip().lower()
        if key not in VALID_CONTENT_USAGE_KEYS or val_bare not in VALID_CONTENT_USAGE_VALUES:
            malformed.append(entry)
            continue
        preferences[key] = val_bare  # type: ignore[assignment]

    return preferences, malformed


def parse_content_usage_from_headers(
    response_headers: httpx.Headers | Mapping[str, str] | None,
) -> tuple[list[ContentUsageDirective], list[str]]:
    """Parse IETF Content-Usage directives from HTTP response headers."""
    values = _get_header_values(response_headers, "content-usage")
    if not values:
        return [], []

    merged_prefs: dict[str, Literal["y", "n"]] = {}
    malformed: list[str] = []
    raw_parts: list[str] = []

    for header_val in values:
        raw_parts.append(header_val.strip())
        parsed, bad = parse_content_usage_value(header_val)
        merged_prefs.update(parsed)
        malformed.extend(bad)

    directives: list[ContentUsageDirective] = []
    if merged_prefs:
        directives.append(
            ContentUsageDirective(
                source="http_header",
                user_agent=None,
                path=None,
                preferences=merged_prefs,
                raw=", ".join(part for part in raw_parts if part),
            )
        )
    return directives, malformed


def _content_usage_prefs_to_dimensions(
    preferences: Mapping[str, Literal["y", "n"]],
) -> dict[str, Literal["y", "n"]]:
    """Map IETF aipref Content-Usage vocabulary keys to (search, ai_train, ai_input) dimensions.

    Supports both current IETF aipref-vocab keys (`tdm`, `ai`, `genai`, `search`) and
    legacy keys (`bots`, `train-ai`, `train-genai`, `ai-output`, `search`).
    More specific categories override broader parent categories:
    - search: `search` > `bots`
    - ai_train: `genai` > `ai` > `tdm` > `bots` (with legacy `train-genai`/`train-ai` mapped cleanly)
    - ai_input: `ai-output` > `genai` > `ai` > `tdm` > `bots`
    """
    dims: dict[str, Literal["y", "n"]] = {}
    bots_val = preferences.get("bots")
    tdm_val = preferences.get("tdm")

    # search dimension: search > bots
    if "search" in preferences:
        dims["search"] = preferences["search"]
    elif bots_val is not None:
        dims["search"] = bots_val

    # ai_train dimension: genai > ai > tdm > bots, preserving legacy train-ai/train-genai behavior
    if "genai" in preferences:
        if "train-genai" in preferences and preferences["train-genai"] == "n":
            dims["ai_train"] = "n"
        else:
            dims["ai_train"] = preferences["genai"]
    elif "train-genai" in preferences or "train-ai" in preferences:
        if (
            preferences.get("train-genai") == "n"
            or preferences.get("train-ai") == "n"
            or preferences.get("ai") == "n"
        ):
            dims["ai_train"] = "n"
        else:
            dims["ai_train"] = "y"
    elif "ai" in preferences:
        dims["ai_train"] = preferences["ai"]
    elif tdm_val is not None:
        dims["ai_train"] = tdm_val
    elif bots_val is not None:
        dims["ai_train"] = bots_val

    # ai_input dimension: ai-output > genai > ai > tdm > bots
    if "ai-output" in preferences:
        dims["ai_input"] = preferences["ai-output"]
    elif "genai" in preferences:
        dims["ai_input"] = preferences["genai"]
    elif "ai" in preferences:
        dims["ai_input"] = preferences["ai"]
    elif tdm_val is not None:
        dims["ai_input"] = tdm_val
    elif bots_val is not None:
        dims["ai_input"] = bots_val

    return dims


def parse_content_usage_from_robots(
    robots_text: str | None,
    target_url: str = "",
) -> tuple[list[ContentUsageDirective], list[str]]:
    """Parse IETF Content-Usage directives from robots.txt scoped by User-agent group."""
    if not robots_text:
        return [], []

    raw_bytes = robots_text.encode("utf-8", errors="replace")
    if len(raw_bytes) > MAX_ROBOTS_BYTES:
        robots_text = raw_bytes[:MAX_ROBOTS_BYTES].decode("utf-8", errors="ignore")
    if robots_text.startswith("\ufeff"):
        robots_text = robots_text.lstrip("\ufeff")

    target_path = _extract_target_path(target_url) if target_url else None
    current_agents: list[str] = []
    display_names: dict[str, str] = {}
    entry_order: list[tuple[str, str | None]] = []
    prefs_by_key: dict[tuple[str, str | None], dict[str, Literal["y", "n"]]] = {}
    raw_by_key: dict[tuple[str, str | None], list[str]] = {}
    malformed: list[str] = []
    seen_rule_in_group = False

    for raw_line in robots_text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line or ":" not in line:
            continue

        field, value = line.split(":", 1)
        field_lower = field.strip().lower()
        value = value.strip()

        if field_lower in ("sitemap", "license"):
            continue

        if field_lower == "user-agent":
            token = _normalize_agent_token(value)
            if not token:
                continue
            token_lower = token.lower()
            if seen_rule_in_group:
                current_agents = []
                seen_rule_in_group = False
            if token_lower not in display_names:
                display_names[token_lower] = token
            if token_lower not in current_agents:
                current_agents.append(token_lower)
            continue

        if field_lower == "content-usage":
            if not current_agents:
                malformed.append(f"Orphan Content-Usage outside User-agent group: {value or '(empty)'}")
                continue
            seen_rule_in_group = True
            path_scope: str | None = None
            prefs_raw = value
            if value.startswith("/"):
                parts = value.split(None, 1)
                if len(parts) < 2:
                    malformed.append(f"Missing Content-Usage preferences after path '{value}'")
                    continue
                path_scope, prefs_raw = parts[0], parts[1].strip()
            parsed, bad = parse_content_usage_value(prefs_raw)
            malformed.extend(bad)
            if path_scope is not None and target_path is not None:
                if not _match_tdmrep_location(path_scope, target_path):
                    continue
            if parsed:
                for agent_key in current_agents:
                    composite_key = (agent_key, path_scope)
                    if composite_key not in prefs_by_key:
                        prefs_by_key[composite_key] = {}
                        raw_by_key[composite_key] = []
                        entry_order.append(composite_key)
                    prefs_by_key[composite_key].update(parsed)
                    raw_by_key[composite_key].append(value)
            continue

        if current_agents:
            seen_rule_in_group = True

    directives = [
        ContentUsageDirective(
            source="robots.txt",
            user_agent=display_names[agent_key],
            path=path_scope,
            preferences=prefs_by_key[(agent_key, path_scope)],
            raw=", ".join(raw_by_key[(agent_key, path_scope)]),
        )
        for agent_key, path_scope in entry_order
    ]
    return directives, malformed


def _parse_ai_txt_bool_value(raw_value: str) -> Literal["allowed", "blocked"] | None:
    cleaned = raw_value.strip().lower()
    if cleaned in {"allow", "allowed", "yes", "y", "true", "1"}:
        return "allowed"
    if cleaned in {"disallow", "disallowed", "deny", "no", "n", "false", "0"}:
        return "blocked"
    return None


def parse_ai_txt(
    text: str,
    target_url: str,
    url: str,
) -> AITxtReport:
    """Parse an /ai.txt file and evaluate its agent and usage rules against target_url."""
    cleaned = text.lstrip("\ufeff")
    stripped = cleaned.strip()
    if not stripped:
        return AITxtReport(url=url, found=True, valid=False, error="ai.txt is empty")

    if _AI_TXT_HTML_PREFIX_RE.match(stripped):
        return AITxtReport(
            url=url,
            found=True,
            valid=False,
            error="ai.txt appears to be HTML rather than plain text",
        )

    raw_bytes = cleaned.encode("utf-8", errors="replace")
    if len(raw_bytes) > MAX_ROBOTS_BYTES:
        cleaned = raw_bytes[:MAX_ROBOTS_BYTES].decode("utf-8", errors="ignore")

    rules: list[AITxtRule] = []
    # group_key -> list of (directive, match_pattern, anchored, specificity)
    group_rules: dict[str, list[tuple[Literal["allow", "disallow"], str, bool, int]]] = {}
    display_names: dict[str, str] = {}
    usage_by_group: dict[str, dict[str, Literal["allowed", "blocked"]]] = {}
    issues: list[str] = []

    current_agents: list[str] = []
    seen_rule_in_group = False

    for raw_line in cleaned.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        if ":" not in line:
            issues.append(f"Malformed line in ai.txt: {line}")
            continue

        field, value = line.split(":", 1)
        field_lower = field.strip().lower()
        value = value.strip()

        if field_lower == "user-agent":
            token = _normalize_agent_token(value)
            if not token:
                issues.append("Empty User-agent directive in ai.txt")
                continue
            token_lower = token.lower()
            if seen_rule_in_group:
                current_agents = []
                seen_rule_in_group = False
            if token_lower not in display_names:
                display_names[token_lower] = token
            if token_lower not in group_rules:
                group_rules[token_lower] = []
            if token_lower not in current_agents:
                current_agents.append(token_lower)
            continue

        if field_lower in ("allow", "disallow"):
            if not current_agents:
                issues.append(f"Orphan {field.strip()} directive outside User-agent group in ai.txt")
                continue
            seen_rule_in_group = True
            if not value:
                continue
            raw_pattern = value[:MAX_PATTERN_LENGTH]
            normalized = _normalize_percent_encoding(raw_pattern)
            if not normalized.startswith("/") and not normalized.startswith("*"):
                normalized = "/" + normalized
            anchored = normalized.endswith("$")
            core = normalized[:-1] if anchored else normalized
            collapsed_core = _collapse_wildcards(core)
            specificity = len(normalized.encode("utf-8"))
            directive_lit: Literal["allow", "disallow"] = "allow" if field_lower == "allow" else "disallow"
            for agent_key in current_agents:
                group_rules[agent_key].append((directive_lit, collapsed_core, anchored, specificity))
                rules.append(
                    AITxtRule(
                        user_agent=display_names[agent_key],
                        directive=directive_lit,
                        pattern=raw_pattern,
                    )
                )
            continue

        if field_lower == "content-usage":
            target_groups = current_agents if current_agents else ["*"]
            if current_agents:
                seen_rule_in_group = True
            if "*" not in display_names and "*" in target_groups:
                display_names["*"] = "*"
            parsed_cu, bad_cu = parse_content_usage_value(value)
            for b in bad_cu:
                issues.append(f"Malformed Content-Usage in ai.txt: {b}")
            dims = _content_usage_prefs_to_dimensions(parsed_cu)
            for agent_key in target_groups:
                label = display_names.get(agent_key, agent_key)
                usage_by_group.setdefault(label, {})
                for dim, val in dims.items():
                    usage_by_group[label][dim] = "allowed" if val == "y" else "blocked"
            continue

        if field_lower == "content-signal":
            target_groups = current_agents if current_agents else ["*"]
            if current_agents:
                seen_rule_in_group = True
            if "*" not in display_names and "*" in target_groups:
                display_names["*"] = "*"
            parsed_cs, bad_cs = parse_content_signal_value(value)
            for b in bad_cs:
                issues.append(f"Malformed Content-Signal in ai.txt: {b}")
            for agent_key in target_groups:
                label = display_names.get(agent_key, agent_key)
                usage_by_group.setdefault(label, {})
                for cs_key, val in parsed_cs.items():
                    dim = _CONTENT_SIGNAL_TO_DIMENSION[cs_key]
                    usage_by_group[label][dim] = "allowed" if val == "yes" else "blocked"
            continue

        if field_lower in _AI_TXT_USAGE_DIRECTIVE_MAP:
            target_groups = current_agents if current_agents else ["*"]
            if current_agents:
                seen_rule_in_group = True
            if "*" not in display_names and "*" in target_groups:
                display_names["*"] = "*"
            verdict = _parse_ai_txt_bool_value(value)
            if verdict is None:
                issues.append(f"Invalid {field.strip()} value in ai.txt: '{value}'")
            else:
                dim = _AI_TXT_USAGE_DIRECTIVE_MAP[field_lower]
                for agent_key in target_groups:
                    label = display_names.get(agent_key, agent_key)
                    usage_by_group.setdefault(label, {})
                    usage_by_group[label][dim] = verdict
            continue

        if field_lower in _AI_TXT_METADATA_DIRECTIVES:
            if current_agents:
                seen_rule_in_group = True
            continue

        if current_agents:
            seen_rule_in_group = True

    # Evaluate path rules per known AI agent (exact group > '*' group, longest-match specificity)
    target_path = _extract_target_path(target_url)
    matched_agents: dict[str, Literal["allowed", "blocked"]] = {}
    for agent_name in AI_AGENT_CATEGORIES:
        agent_lower = agent_name.lower()
        group_key: str | None = None
        if agent_lower in group_rules:
            group_key = agent_lower
        elif "*" in group_rules:
            group_key = "*"
        if group_key is None:
            continue
        best: tuple[Literal["allow", "disallow"], str, bool, int] | None = None
        for entry in group_rules[group_key]:
            directive_lit, match_pattern, anchored, specificity = entry
            if not _match_wildcard(match_pattern, target_path, anchored=anchored):
                continue
            if best is None:
                best = entry
            elif specificity > best[3]:
                best = entry
            elif specificity == best[3] and directive_lit == "allow" and best[0] != "allow":
                best = entry
        if best is not None:
            matched_agents[agent_name] = "allowed" if best[0] == "allow" else "blocked"

    has_directives = bool(rules or usage_by_group)
    is_valid = has_directives and len(issues) == 0
    error_msg: str | None = None
    if not has_directives and not issues:
        error_msg = "ai.txt contains no recognized agent or usage rules"
    elif issues:
        error_msg = "; ".join(issues)

    return AITxtReport(
        url=url,
        found=True,
        valid=is_valid,
        rules=rules,
        usage_preferences=usage_by_group,
        matched_agents=matched_agents,
        issues=issues,
        error=error_msg,
    )


def _parse_tdm_reservation_value(
    raw_value: object,
) -> Literal["reserved", "not_reserved"] | None:
    if isinstance(raw_value, bool):
        return None
    if isinstance(raw_value, int):
        if raw_value == 1:
            return "reserved"
        if raw_value == 0:
            return "not_reserved"
        return None
    if isinstance(raw_value, str):
        cleaned = raw_value.strip()
        if cleaned == "1":
            return "reserved"
        if cleaned == "0":
            return "not_reserved"
    return None


def parse_tdm_from_headers(
    response_headers: httpx.Headers | Mapping[str, str] | None,
    base_url: str = "",
) -> tuple[TDMSignal | None, list[str]]:
    """Parse W3C TDM-Reservation and TDM-Policy HTTP response headers."""
    issues: list[str] = []
    res_values = _get_header_values(response_headers, "tdm-reservation")
    pol_values = _get_header_values(response_headers, "tdm-policy")

    if not res_values and not pol_values:
        return None, issues

    raw_reservation = res_values[0].strip() if res_values else None
    reservation: Literal["reserved", "not_reserved"] | None = None
    if raw_reservation is not None:
        reservation = _parse_tdm_reservation_value(raw_reservation)
        if reservation is None:
            issues.append(f"Invalid TDM-Reservation HTTP header value: '{raw_reservation}'")

    policy_url: str | None = None
    if pol_values:
        raw_policy = pol_values[0].strip()
        policy_url = _normalize_policy_url(raw_policy, base_url=base_url)
        if raw_policy and policy_url is None:
            issues.append(f"Invalid TDM-Policy HTTP header URL: '{raw_policy}'")

    if reservation is None and policy_url is None:
        return None, issues

    return (
        TDMSignal(
            source="http_header",
            reservation=reservation,
            policy_url=policy_url,
            raw_reservation=raw_reservation,
        ),
        issues,
    )


def parse_tdm_from_html(
    html: str,
    base_url: str = "",
) -> tuple[TDMSignal | None, list[str]]:
    """Parse W3C tdm-reservation and tdm-policy HTML <meta> tags."""
    issues: list[str] = []
    if not html:
        return None, issues

    soup = BeautifulSoup(html, "html.parser")
    raw_reservation: str | None = None
    reservation: Literal["reserved", "not_reserved"] | None = None
    policy_url: str | None = None
    seen_reservation_meta = False
    seen_policy_meta = False

    for meta in soup.find_all("meta"):
        name = meta.get("name")
        content = meta.get("content")
        if not isinstance(name, str) or not isinstance(content, str):
            continue
        name_lower = name.strip().lower()
        if name_lower == "tdm-reservation" and not seen_reservation_meta:
            seen_reservation_meta = True
            raw_reservation = content.strip()
            reservation = _parse_tdm_reservation_value(raw_reservation)
            if reservation is None:
                issues.append(f"Invalid HTML meta tdm-reservation value: '{raw_reservation}'")
        elif name_lower == "tdm-policy" and not seen_policy_meta:
            seen_policy_meta = True
            raw_policy = content.strip()
            policy_url = _normalize_policy_url(raw_policy, base_url=base_url)
            if raw_policy and policy_url is None:
                issues.append(f"Invalid HTML meta tdm-policy URL: '{raw_policy}'")

    if reservation is None and policy_url is None:
        return None, issues

    return (
        TDMSignal(
            source="html_meta",
            reservation=reservation,
            policy_url=policy_url,
            raw_reservation=raw_reservation,
        ),
        issues,
    )


def _match_tdmrep_location(pattern: str, target_path: str) -> bool:
    """Match a W3C tdmrep.json location pattern against a target URL path."""
    raw_pattern = pattern.strip()[:MAX_PATTERN_LENGTH]
    if not raw_pattern:
        return False
    normalized = _normalize_percent_encoding(raw_pattern)
    if not normalized.startswith("/") and not normalized.startswith("*"):
        normalized = "/" + normalized
    anchored = normalized.endswith("$")
    core = normalized[:-1] if anchored else normalized
    collapsed_core = _collapse_wildcards(core)
    return _match_wildcard(collapsed_core, target_path, anchored=anchored)


def parse_tdmrep_json(
    text: str,
    target_url: str,
    url: str,
) -> TDMRepFileReport:
    """Validate a /.well-known/tdmrep.json payload and match its rules against target_url."""
    cleaned = text.lstrip("\ufeff").strip()
    if not cleaned:
        return TDMRepFileReport(url=url, found=True, valid=False, error="tdmrep.json is empty")

    try:
        payload = json.loads(cleaned)
    except (json.JSONDecodeError, TypeError) as exc:
        return TDMRepFileReport(url=url, found=True, valid=False, error=f"Invalid JSON in tdmrep.json: {exc}")

    if not isinstance(payload, list):
        return TDMRepFileReport(
            url=url,
            found=True,
            valid=False,
            error="tdmrep.json must be a JSON array of rule objects",
        )

    target_path = _extract_target_path(target_url)
    valid_rules = 0
    errors: list[str] = []
    matched_location: str | None = None
    matched_reservation: Literal["reserved", "not_reserved"] | None = None
    matched_policy_url: str | None = None

    for idx, entry in enumerate(payload):
        if not isinstance(entry, dict):
            errors.append(f"Rule #{idx + 1} is not an object")
            continue
        location = entry.get("location")
        if not isinstance(location, str) or not location.strip():
            errors.append(f"Rule #{idx + 1} is missing a valid 'location' string")
            continue
        reservation = _parse_tdm_reservation_value(entry.get("tdm-reservation"))
        if reservation is None:
            errors.append(f"Rule #{idx + 1} has invalid 'tdm-reservation' value")
            continue

        policy_url: str | None = None
        if "tdm-policy" in entry and entry["tdm-policy"] is not None:
            raw_policy = entry["tdm-policy"]
            if not isinstance(raw_policy, str) or not raw_policy.strip():
                errors.append(f"Rule #{idx + 1} has invalid 'tdm-policy' value")
                continue
            policy_url = _normalize_policy_url(raw_policy, base_url=url)
            if policy_url is None:
                errors.append(f"Rule #{idx + 1} has invalid 'tdm-policy' URL")
                continue

        valid_rules += 1
        if matched_location is None and _match_tdmrep_location(location, target_path):
            matched_location = location.strip()
            matched_reservation = reservation
            matched_policy_url = policy_url

    is_valid = len(errors) == 0
    return TDMRepFileReport(
        url=url,
        found=True,
        valid=is_valid,
        rule_count=valid_rules,
        matched_location=matched_location,
        matched_reservation=matched_reservation,
        matched_policy_url=matched_policy_url,
        error="; ".join(errors) if errors else None,
    )


def _xml_local_tag(tag: str) -> str:
    if "}" in tag:
        return tag.rsplit("}", 1)[1]
    return tag


def _match_rsl_content_url(pattern: str, target_url: str) -> bool:
    """Match an RSL <content url='...'> pattern against target_url."""
    cleaned = pattern.strip()
    if not cleaned or cleaned == "/":
        return True
    parsed_pat = urlsplit(cleaned)
    target_path = _extract_target_path(target_url)
    if parsed_pat.scheme and parsed_pat.netloc:
        parsed_target = urlsplit(target_url)
        if (
            parsed_pat.scheme.lower() != parsed_target.scheme.lower()
            or parsed_pat.netloc.lower() != parsed_target.netloc.lower()
        ):
            return False
        pat_path = parsed_pat.path or "/"
        if parsed_pat.query:
            pat_path = f"{pat_path}?{parsed_pat.query}"
        return _match_tdmrep_location(pat_path, target_path)
    return _match_tdmrep_location(cleaned, target_path)


def _merge_rsl_token_map(
    target: dict[str, list[str]],
    source: Mapping[str, list[str]],
) -> None:
    for key, values in source.items():
        bucket = target.setdefault(key, [])
        for val in values:
            if val not in bucket:
                bucket.append(val)


def _extract_rsl_license_elements(
    container: ET.Element,
    permits: dict[str, list[str]],
    prohibits: dict[str, list[str]],
    payments: list[RSLPaymentTerm],
) -> None:
    for child in container:
        tag = _xml_local_tag(child.tag).lower()
        if tag in ("permits", "prohibits"):
            rule_type = (child.get("type") or "usage").strip().lower() or "usage"
            raw_text = "".join(child.itertext()).strip()
            tokens = [tok.strip().lower() for tok in re.split(r"[\s,]+", raw_text) if tok.strip()]
            if tokens:
                dest = permits if tag == "permits" else prohibits
                bucket = dest.setdefault(rule_type, [])
                for tok in tokens:
                    if tok not in bucket:
                        bucket.append(tok)
        elif tag == "payment":
            pay_type = (child.get("type") or "").strip().lower() or "unknown"
            standard: str | None = None
            custom: str | None = None
            amount: str | None = None
            currency: str | None = None
            for pchild in child:
                ptag = _xml_local_tag(pchild.tag).lower()
                text_val = "".join(pchild.itertext()).strip() or None
                if ptag == "standard" and text_val:
                    standard = text_val
                elif ptag == "custom" and text_val:
                    custom = text_val
                elif ptag == "amount" and text_val:
                    amount = text_val
                    raw_curr = (pchild.get("currency") or "").strip()
                    if raw_curr:
                        currency = raw_curr
            term = RSLPaymentTerm(
                type=pay_type,
                standard=standard,
                custom=custom,
                amount=amount,
                currency=currency,
            )
            if term not in payments:
                payments.append(term)


def parse_rsl_xml(
    xml_text: str,
    target_url: str,
    url: str,
    *,
    source: RSLDiscoverySource,
    max_bytes: int = MAX_RSL_BYTES,
) -> RSLDocumentReport:
    """Safely parse an RSL 1.0 XML document (blocking XXE and oversized payloads) and match rules to target_url."""
    raw_bytes = xml_text.encode("utf-8", errors="replace")
    if len(raw_bytes) > max_bytes:
        return RSLDocumentReport(
            url=url,
            source=source,
            found=True,
            valid=False,
            error=f"RSL XML exceeded maximum size limit ({max_bytes} bytes)",
        )

    cleaned = xml_text.lstrip("\ufeff").strip()
    if not cleaned:
        return RSLDocumentReport(
            url=url,
            source=source,
            found=True,
            valid=False,
            error="RSL XML is empty",
        )

    if _UNSAFE_RSL_XML_RE.search(cleaned):
        return RSLDocumentReport(
            url=url,
            source=source,
            found=True,
            valid=False,
            error="RSL XML contains disallowed DOCTYPE or ENTITY declarations",
        )

    try:
        root = ET.fromstring(cleaned)
    except ET.ParseError as exc:
        return RSLDocumentReport(
            url=url,
            source=source,
            found=True,
            valid=False,
            error=f"Malformed RSL XML: {exc}",
        )

    if _xml_local_tag(root.tag).lower() != "rsl":
        return RSLDocumentReport(
            url=url,
            source=source,
            found=True,
            valid=False,
            error=f"Unexpected root element '<{_xml_local_tag(root.tag)}>'; expected '<rsl>'",
        )

    content_elements = [
        child for child in root if _xml_local_tag(child.tag).lower() == "content"
    ]
    direct_licenses = [
        child for child in root if _xml_local_tag(child.tag).lower() == "license"
    ]

    if not content_elements and not direct_licenses:
        return RSLDocumentReport(
            url=url,
            source=source,
            found=True,
            valid=False,
            error="RSL document contains no <content> or <license> rules",
        )

    content_rules: list[RSLContentRule] = []
    agg_permits: dict[str, list[str]] = {}
    agg_prohibits: dict[str, list[str]] = {}
    agg_payments: list[RSLPaymentTerm] = []

    if content_elements:
        for content_el in content_elements:
            url_pattern = (content_el.get("url") or "/").strip() or "/"
            server = (content_el.get("server") or "").strip() or None
            matched = _match_rsl_content_url(url_pattern, target_url)
            rule_permits: dict[str, list[str]] = {}
            rule_prohibits: dict[str, list[str]] = {}
            rule_payments: list[RSLPaymentTerm] = []

            license_children = [
                child for child in content_el if _xml_local_tag(child.tag).lower() == "license"
            ]
            if license_children:
                for lic_el in license_children:
                    _extract_rsl_license_elements(
                        lic_el, rule_permits, rule_prohibits, rule_payments
                    )
            else:
                _extract_rsl_license_elements(
                    content_el, rule_permits, rule_prohibits, rule_payments
                )

            rule = RSLContentRule(
                url_pattern=url_pattern,
                matched=matched,
                server=server,
                permits=rule_permits,
                prohibits=rule_prohibits,
                payments=rule_payments,
            )
            content_rules.append(rule)
            if matched:
                _merge_rsl_token_map(agg_permits, rule_permits)
                _merge_rsl_token_map(agg_prohibits, rule_prohibits)
                for term in rule_payments:
                    if term not in agg_payments:
                        agg_payments.append(term)
    else:
        rule_permits = {}
        rule_prohibits = {}
        rule_payments = []
        for lic_el in direct_licenses:
            _extract_rsl_license_elements(lic_el, rule_permits, rule_prohibits, rule_payments)
        content_rules.append(
            RSLContentRule(
                url_pattern="/",
                matched=True,
                permits=rule_permits,
                prohibits=rule_prohibits,
                payments=rule_payments,
            )
        )
        _merge_rsl_token_map(agg_permits, rule_permits)
        _merge_rsl_token_map(agg_prohibits, rule_prohibits)
        agg_payments.extend(rule_payments)

    matched_count = sum(1 for rule in content_rules if rule.matched)
    return RSLDocumentReport(
        url=url,
        source=source,
        found=True,
        valid=True,
        content_rules=content_rules,
        matched_rule_count=matched_count,
        permits=agg_permits,
        prohibits=agg_prohibits,
        payments=agg_payments,
    )


def _rsl_doc_usage_dimensions(
    doc: RSLDocumentReport,
) -> tuple[set[str], set[str]]:
    """Return (permitted_dims, prohibited_dims) derived from a valid RSLDocumentReport's usage rules."""
    permitted: set[str] = set()
    prohibited: set[str] = set()
    if not doc.found or not doc.valid or doc.matched_rule_count == 0:
        return permitted, prohibited
    for token in doc.permits.get("usage", []):
        for dim in _RSL_USAGE_TOKEN_TO_DIMENSIONS.get(token.lower(), ()):
            permitted.add(dim)
    for token in doc.prohibits.get("usage", []):
        for dim in _RSL_USAGE_TOKEN_TO_DIMENSIONS.get(token.lower(), ()):
            prohibited.add(dim)
    return permitted, prohibited


_DIMENSION_LABELS: dict[str, str] = {
    "search": "search",
    "ai_train": "AI training",
    "ai_input": "AI input",
}


class _PolicyVote(NamedTuple):
    layer: str
    display: str
    scope: Literal["agent", "global"]
    detail: str


def _layer_sort_key(layer: str) -> tuple[int, str]:
    if layer == "robots.txt":
        return (0, layer)
    if layer.startswith("page_directive:"):
        return (1, layer)
    if layer.startswith("content_usage:"):
        return (2, layer)
    if layer.startswith("content_signal:"):
        return (3, layer)
    if layer == "ai.txt":
        return (4, layer)
    if layer == "tdm" or layer.startswith("tdm:"):
        return (5, layer)
    if layer == "rsl" or layer.startswith("rsl:"):
        return (6, layer)
    return (7, layer)


def _detect_policy_conflicts(
    *,
    content_signals: list[ContentSignalDirective] | None = None,
    content_usage: list[ContentUsageDirective] | None = None,
    ai_txt_file: AITxtReport | None = None,
    rsl_documents: list[RSLDocumentReport] | None = None,
    tdm_signals: list[TDMSignal],
    effective_tdm: Literal["reserved", "not_reserved", "not_declared"] = "not_declared",
    tdm_reservation_source: Literal["http_header", "html_meta", "tdmrep_json"] | None = None,
    robots_report: RobotsReport | None = None,
    now: datetime | None = None,
    reconciled_conflicts: list[PolicyConflict] | None = None,
) -> list[PolicyConflict]:
    """Assemble deduplicated report-level policy conflicts from global TDM/RSL layer mismatches and reconciled agent votes."""
    conflicts: list[PolicyConflict] = []
    seen_messages: set[str] = set()

    def _add_conflict(layers: list[str], message: str) -> None:
        if message not in seen_messages:
            seen_messages.add(message)
            conflicts.append(PolicyConflict(layers=layers, message=message))

    # 1. Global conflicts between W3C TDM layers (http_header vs html_meta vs tdmrep_json)
    declared_tdm = [sig for sig in tdm_signals if sig.reservation is not None]
    for i in range(len(declared_tdm)):
        for j in range(i + 1, len(declared_tdm)):
            first = declared_tdm[i]
            second = declared_tdm[j]
            if first.reservation != second.reservation:
                _add_conflict(
                    [f"tdm:{first.source}", f"tdm:{second.source}"],
                    (
                        f"W3C TDM reservation conflict: {first.source} declares "
                        f"'{first.reservation}' while {second.source} declares '{second.reservation}'."
                    ),
                )

    # 1b. Global conflicts between multiple RSL documents
    valid_rsl = [doc for doc in (rsl_documents or []) if doc.found and doc.valid and doc.matched_rule_count > 0]
    for i in range(len(valid_rsl)):
        first_perm, first_prohib = _rsl_doc_usage_dimensions(valid_rsl[i])
        for j in range(i + 1, len(valid_rsl)):
            second_perm, second_prohib = _rsl_doc_usage_dimensions(valid_rsl[j])
            for dim in ("search", "ai_train", "ai_input"):
                if (dim in first_perm and dim in second_prohib) or (
                    dim in first_prohib and dim in second_perm
                ):
                    first_verb = "permits" if dim in first_perm else "prohibits"
                    second_verb = "permits" if dim in second_perm else "prohibits"
                    _add_conflict(
                        [f"rsl:{valid_rsl[i].source}", f"rsl:{valid_rsl[j].source}"],
                        (
                            f"RSL policy conflict for {_DIMENSION_LABELS[dim]}: "
                            f"{valid_rsl[i].source} ({valid_rsl[i].url}) {first_verb} {_DIMENSION_LABELS[dim]} "
                            f"while {valid_rsl[j].source} ({valid_rsl[j].url}) {second_verb} {_DIMENSION_LABELS[dim]}."
                        ),
                    )

    # 2. Conflicts derived from unified per-agent policy reconciliation
    if reconciled_conflicts is None:
        _, reconciled_conflicts = _reconcile_agent_policies_with_conflicts(
            robots_report=robots_report,
            content_signals=list(content_signals) if content_signals else [],
            effective_tdm=effective_tdm,
            tdm_reservation_source=tdm_reservation_source,
            content_usage=content_usage,
            ai_txt_file=ai_txt_file,
            rsl_documents=rsl_documents,
            now=now,
        )

    for conflict in reconciled_conflicts:
        _add_conflict(conflict.layers, conflict.message)

    return conflicts


def _resolve_agent_content_signals_detailed(
    agent: str,
    content_signals: list[ContentSignalDirective],
) -> tuple[
    dict[str, tuple[Literal["yes", "no"], str, Literal["agent", "global"]]],
    list[str],
    list[PolicyConflict],
]:
    """Resolve effective Content-Signal values for a single agent with RFC 9309 group selection.

    Precedence: http_header > robots.txt (exact agent) > robots.txt (*).
    An exact matching User-agent group supersedes '*' without merging wildcard signals.
    """
    agent_lower = agent.lower()
    wildcard_robots: dict[str, Literal["yes", "no"]] = {}
    exact_robots: dict[str, Literal["yes", "no"]] = {}
    has_exact_robots = False
    header_vals: dict[str, Literal["yes", "no"]] = {}

    for cs in content_signals:
        if cs.source == "http_header":
            header_vals.update(cs.signals)
        elif cs.source == "robots.txt":
            if cs.user_agent == "*":
                wildcard_robots.update(cs.signals)
            elif cs.user_agent and cs.user_agent.lower() == agent_lower:
                has_exact_robots = True
                exact_robots.update(cs.signals)

    robots_effective: dict[str, Literal["yes", "no"]] = (
        exact_robots if has_exact_robots else wildcard_robots
    )
    robots_scope: Literal["agent", "global"] = "agent" if has_exact_robots else "global"
    robots_label = agent if has_exact_robots else "*"

    resolved: dict[str, tuple[Literal["yes", "no"], str, Literal["agent", "global"]]] = {}
    agent_conflicts: list[str] = []
    report_conflicts: list[PolicyConflict] = []

    for key in ("search", "ai-train", "ai-input"):
        if key in header_vals:
            resolved[key] = (header_vals[key], "content_signal:http_header", "global")
            if key in robots_effective and robots_effective[key] != header_vals[key]:
                agent_conflicts.append(
                    f"Content-Signal conflict for '{key}': HTTP header declares '{header_vals[key]}' "
                    f"while robots.txt declares '{robots_effective[key]}'."
                )
                report_conflicts.append(
                    PolicyConflict(
                        layers=["content_signal:http_header", "content_signal:robots.txt"],
                        message=(
                            f"Content-Signal conflict for '{key}': HTTP header declares '{header_vals[key]}' "
                            f"while robots.txt ({robots_label}) declares '{robots_effective[key]}'."
                        ),
                    )
                )
        elif key in robots_effective:
            resolved[key] = (robots_effective[key], "content_signal:robots.txt", robots_scope)

    return resolved, agent_conflicts, report_conflicts


def _resolve_agent_content_signals(
    agent: str,
    content_signals: list[ContentSignalDirective],
) -> tuple[dict[str, tuple[Literal["yes", "no"], str]], list[str]]:
    """Resolve effective Content-Signal values for a single agent with deterministic precedence.

    Precedence: http_header > robots.txt (exact agent) > robots.txt (*).
    Returns (resolved_by_key, per_agent_conflicts).
    """
    detailed, agent_conflicts, _ = _resolve_agent_content_signals_detailed(agent, content_signals)
    resolved: dict[str, tuple[Literal["yes", "no"], str]] = {
        key: (val, layer) for key, (val, layer, _) in detailed.items()
    }
    return resolved, agent_conflicts


def _resolve_agent_content_usage_detailed(
    agent: str,
    content_usage: list[ContentUsageDirective],
) -> tuple[
    dict[str, tuple[Literal["y", "n"], str, Literal["agent", "global"]]],
    list[str],
    list[PolicyConflict],
]:
    """Resolve effective IETF Content-Usage dimensions for a single agent.

    Precedence: http_header > robots.txt (exact agent) > robots.txt (*).
    Within the selected robots.txt User-agent group, matching directives are applied in
    ascending path-length order so the longest matching path wins.
    """
    agent_lower = agent.lower()
    wildcard_directives: list[ContentUsageDirective] = []
    exact_directives: list[ContentUsageDirective] = []
    header_prefs: dict[str, Literal["y", "n"]] = {}

    for cu in content_usage:
        if cu.source == "http_header":
            header_prefs.update(cu.preferences)
        elif cu.source == "robots.txt":
            if cu.user_agent == "*":
                wildcard_directives.append(cu)
            elif cu.user_agent and cu.user_agent.lower() == agent_lower:
                exact_directives.append(cu)

    has_exact_robots = bool(exact_directives)
    selected_robots = exact_directives if has_exact_robots else wildcard_directives
    prefs_by_path: dict[str | None, dict[str, Literal["y", "n"]]] = {}
    for cu in selected_robots:
        if cu.path not in prefs_by_path:
            prefs_by_path[cu.path] = {}
        prefs_by_path[cu.path].update(cu.preferences)

    robots_dims: dict[str, Literal["y", "n"]] = {}
    for _, prefs in sorted(
        prefs_by_path.items(),
        key=lambda item: len(item[0]) if item[0] else 0,
    ):
        robots_dims.update(_content_usage_prefs_to_dimensions(prefs))

    header_dims = _content_usage_prefs_to_dimensions(header_prefs)
    robots_scope: Literal["agent", "global"] = "agent" if has_exact_robots else "global"
    robots_label = agent if has_exact_robots else "*"

    resolved: dict[str, tuple[Literal["y", "n"], str, Literal["agent", "global"]]] = {}
    agent_conflicts: list[str] = []
    report_conflicts: list[PolicyConflict] = []

    for dim in ("search", "ai_train", "ai_input"):
        if dim in header_dims:
            resolved[dim] = (header_dims[dim], "content_usage:http_header", "global")
            if dim in robots_dims and robots_dims[dim] != header_dims[dim]:
                agent_conflicts.append(
                    f"Content-Usage conflict for '{dim}': HTTP header declares '{header_dims[dim]}' "
                    f"while robots.txt declares '{robots_dims[dim]}'."
                )
                report_conflicts.append(
                    PolicyConflict(
                        layers=["content_usage:http_header", "content_usage:robots.txt"],
                        message=(
                            f"Content-Usage conflict for '{dim}': HTTP header declares '{header_dims[dim]}' "
                            f"while robots.txt ({robots_label}) declares '{robots_dims[dim]}'."
                        ),
                    )
                )
        elif dim in robots_dims:
            resolved[dim] = (robots_dims[dim], "content_usage:robots.txt", robots_scope)

    return resolved, agent_conflicts, report_conflicts


def _resolve_agent_content_usage(
    agent: str,
    content_usage: list[ContentUsageDirective],
) -> tuple[dict[str, tuple[Literal["y", "n"], str]], list[str]]:
    """Resolve effective IETF Content-Usage dimensions for a single agent.

    Precedence: http_header > robots.txt (exact agent) > robots.txt (*).
    """
    detailed, agent_conflicts, _ = _resolve_agent_content_usage_detailed(agent, content_usage)
    resolved: dict[str, tuple[Literal["y", "n"], str]] = {
        dim: (val, layer) for dim, (val, layer, _) in detailed.items()
    }
    return resolved, agent_conflicts


def _reconcile_agent_policies_with_conflicts(
    *,
    robots_report: RobotsReport | None,
    content_signals: list[ContentSignalDirective],
    effective_tdm: Literal["reserved", "not_reserved", "not_declared"],
    tdm_reservation_source: Literal["http_header", "html_meta", "tdmrep_json"] | None,
    content_usage: list[ContentUsageDirective] | None = None,
    ai_txt_file: AITxtReport | None = None,
    rsl_documents: list[RSLDocumentReport] | None = None,
    now: datetime | None = None,
) -> tuple[list[AgentEffectivePolicy], list[PolicyConflict]]:
    """Deterministically reconcile all policy layers per agent and derive deduplicated report-level conflicts."""
    if robots_report is not None and robots_report.agents:
        agent_rules = list(robots_report.agents)
    else:
        agent_rules = [
            AgentRule(agent=name, status="unknown", category=category)
            for name, category in AI_AGENT_CATEGORIES.items()
        ]
    page_directives = list(robots_report.page_directives) if robots_report is not None else []
    robots_found = bool(robots_report is not None and robots_report.found)
    usage_directives = list(content_usage) if content_usage else []
    ai_txt_valid = bool(ai_txt_file is not None and ai_txt_file.found and ai_txt_file.valid)
    ai_txt_usage_by_lower: dict[str, dict[str, Literal["allowed", "blocked"]]] = (
        {key.lower(): prefs for key, prefs in ai_txt_file.usage_preferences.items()}
        if ai_txt_valid and ai_txt_file is not None
        else {}
    )
    ai_txt_exact_rule_agents: set[str] = (
        {r.user_agent.lower() for r in ai_txt_file.rules if r.user_agent != "*"}
        if ai_txt_valid and ai_txt_file is not None
        else set()
    )
    rsl_permitted_dims: set[str] = set()
    rsl_prohibited_dims: set[str] = set()
    for rsl_doc in rsl_documents or []:
        doc_perm, doc_prohib = _rsl_doc_usage_dimensions(rsl_doc)
        rsl_permitted_dims.update(doc_perm)
        rsl_prohibited_dims.update(doc_prohib)

    # Precompute category-wide robots.txt statuses strictly from robots.txt agent rules
    # (excluding WAF barriers and aggregate pass flags so single-bot blocks and WAFs
    # do not trigger false conflicts against wildcard/global usage declarations).
    training_all_allowed = False
    training_all_blocked = False
    search_all_allowed = False
    search_all_blocked = False
    if robots_found and robots_report is not None and robots_report.agents:
        training_agents = [r for r in robots_report.agents if r.category == "training"]
        search_agents = [r for r in robots_report.agents if r.category == "search"]
        training_all_allowed = bool(training_agents) and all(r.status == "allowed" for r in training_agents)
        training_all_blocked = bool(training_agents) and all(r.status == "blocked" for r in training_agents)
        search_all_allowed = bool(search_agents) and all(r.status == "allowed" for r in search_agents)
        search_all_blocked = bool(search_agents) and all(r.status == "blocked" for r in search_agents)

    policies: list[AgentEffectivePolicy] = []
    report_conflicts: list[PolicyConflict] = []
    seen_report_messages: set[str] = set()

    def _add_report_conflict(layers: list[str], message: str) -> None:
        if message not in seen_report_messages:
            seen_report_messages.add(message)
            report_conflicts.append(PolicyConflict(layers=layers, message=message))

    for rule in agent_rules:
        agent = rule.agent
        agent_lower = agent.lower()
        crawl = rule.status
        sources: list[str] = []
        agent_conflicts: list[str] = []

        def _add_source(layer: str) -> None:
            if layer not in sources:
                sources.append(layer)

        def _add_agent_conflict(msg: str) -> None:
            if msg not in agent_conflicts:
                agent_conflicts.append(msg)

        if robots_report is not None and (robots_found or crawl != "unknown"):
            _add_source("robots.txt")

        # Track structured allow/block votes per dimension
        allows: dict[str, list[_PolicyVote]] = {"search": [], "ai_train": [], "ai_input": []}
        blocks: dict[str, list[_PolicyVote]] = {"search": [], "ai_train": [], "ai_input": []}

        # 1. robots.txt crawl rule
        if crawl == "blocked":
            for dim in ("search", "ai_train", "ai_input"):
                blocks[dim].append(_PolicyVote("robots.txt", "robots.txt", "agent", "blocks"))
        elif crawl == "allowed" and robots_found:
            if rule.category == "search":
                allows["search"].append(_PolicyVote("robots.txt", "robots.txt", "agent", "allows"))
            elif rule.category == "training":
                allows["ai_train"].append(_PolicyVote("robots.txt", "robots.txt", "agent", "allows"))

        # 2. Page directives (x-robots-tag and <meta>)
        for directive in page_directives:
            if directive.target is not None and directive.target.lower() != agent_lower:
                continue
            blocked_dims = page_directive_blocked_dimensions(directive, now=now)
            if not blocked_dims:
                continue
            layer = f"page_directive:{directive.source}"
            _add_source(layer)
            directive_label = format_page_directive_token(directive)
            pd_scope: Literal["agent", "global"] = "agent" if directive.target is not None else "global"
            target_label = f" ({directive.target})" if directive.target else ""
            pd_detail = f"{directive.source}{target_label} declares '{directive_label}'"
            pd_display = f"{directive.source} ({directive_label})"
            for dim in blocked_dims:
                blocks[dim].append(_PolicyVote(layer, pd_display, pd_scope, pd_detail))

        # 3. Content-Signal (http_header > robots.txt exact > robots.txt *)
        cs_resolved, cs_agent_conflicts, cs_report_conflicts = _resolve_agent_content_signals_detailed(
            agent, content_signals
        )
        for msg in cs_agent_conflicts:
            _add_agent_conflict(msg)
        for rc in cs_report_conflicts:
            _add_report_conflict(rc.layers, rc.message)
        for cs_key, (val, layer, cs_scope) in cs_resolved.items():
            dim = _CONTENT_SIGNAL_TO_DIMENSION[cs_key]
            _add_source(layer)
            cs_source = layer.split(":", 1)[1]
            scope_suffix = f", {agent}" if cs_scope == "agent" else ""
            cs_detail = f"Content-Signal ({cs_source}{scope_suffix}) declares {cs_key}={val}"
            vote = _PolicyVote(layer, layer, cs_scope, cs_detail)
            if val == "no":
                blocks[dim].append(vote)
            else:
                allows[dim].append(vote)

        # 4. IETF Content-Usage (http_header > robots.txt exact > robots.txt *)
        cu_resolved, cu_agent_conflicts, cu_report_conflicts = _resolve_agent_content_usage_detailed(
            agent, usage_directives
        )
        for msg in cu_agent_conflicts:
            _add_agent_conflict(msg)
        for rc in cu_report_conflicts:
            _add_report_conflict(rc.layers, rc.message)
        for dim, (val, layer, cu_scope) in cu_resolved.items():
            _add_source(layer)
            cu_source = layer.split(":", 1)[1]
            scope_suffix = f", {agent}" if cu_scope == "agent" else ""
            dim_label = _DIMENSION_LABELS[dim]
            verb = "allows" if val == "y" else "disallows"
            cu_detail = f"Content-Usage ({cu_source}{scope_suffix}) {verb} {dim_label}"
            vote = _PolicyVote(layer, layer, cu_scope, cu_detail)
            if val == "n":
                blocks[dim].append(vote)
            else:
                allows[dim].append(vote)

        # 5. /ai.txt agent and usage rules
        if ai_txt_valid and ai_txt_file is not None:
            ai_txt_agent_status = ai_txt_file.matched_agents.get(agent)
            ai_txt_rule_scope: Literal["agent", "global"] = (
                "agent" if agent_lower in ai_txt_exact_rule_agents else "global"
            )
            ai_txt_rule_label = f"ai.txt ({agent})" if ai_txt_rule_scope == "agent" else "ai.txt"
            if ai_txt_agent_status == "blocked":
                _add_source("ai.txt")
                for dim in ("search", "ai_train", "ai_input"):
                    blocks[dim].append(
                        _PolicyVote(
                            "ai.txt",
                            "ai.txt",
                            ai_txt_rule_scope,
                            f"{ai_txt_rule_label} blocks {_DIMENSION_LABELS[dim]}",
                        )
                    )
            elif ai_txt_agent_status == "allowed":
                _add_source("ai.txt")
                if rule.category == "search":
                    allows["search"].append(
                        _PolicyVote(
                            "ai.txt",
                            "ai.txt",
                            ai_txt_rule_scope,
                            f"{ai_txt_rule_label} allows search",
                        )
                    )
                elif rule.category == "training":
                    allows["ai_train"].append(
                        _PolicyVote(
                            "ai.txt",
                            "ai.txt",
                            ai_txt_rule_scope,
                            f"{ai_txt_rule_label} allows AI training",
                        )
                    )

            # Follow RFC 9309 group selection for /ai.txt usage preferences:
            # exact agent usage overrides '*'; agents with an exact path rule group
            # do not inherit conflicting wildcard usage preferences.
            if agent_lower in ai_txt_usage_by_lower:
                ai_txt_effective_usage = ai_txt_usage_by_lower[agent_lower]
                ai_txt_usage_scope: Literal["agent", "global"] = "agent"
            elif agent_lower not in ai_txt_exact_rule_agents:
                ai_txt_effective_usage = ai_txt_usage_by_lower.get("*", {})
                ai_txt_usage_scope = "global"
            else:
                ai_txt_effective_usage = {}
                ai_txt_usage_scope = "agent"

            ai_txt_usage_label = f"ai.txt ({agent})" if ai_txt_usage_scope == "agent" else "ai.txt"
            for dim, verdict in ai_txt_effective_usage.items():
                if dim not in allows:
                    continue
                _add_source("ai.txt")
                dim_label = _DIMENSION_LABELS[dim]
                if verdict == "blocked":
                    blocks[dim].append(
                        _PolicyVote(
                            "ai.txt",
                            "ai.txt",
                            ai_txt_usage_scope,
                            f"{ai_txt_usage_label} disallows {dim_label}",
                        )
                    )
                else:
                    allows[dim].append(
                        _PolicyVote(
                            "ai.txt",
                            "ai.txt",
                            ai_txt_usage_scope,
                            f"{ai_txt_usage_label} allows {dim_label}",
                        )
                    )

        # 6. Effective W3C TDM reservation
        if effective_tdm != "not_declared":
            tdm_display = f"tdm:{tdm_reservation_source}" if tdm_reservation_source else "tdm"
            _add_source(tdm_display)
            if effective_tdm == "reserved":
                blocks["ai_train"].append(
                    _PolicyVote(
                        "tdm",
                        tdm_display,
                        "global",
                        "W3C TDM reserves TDM rights (TDM-Reservation: 1)",
                    )
                )
            elif effective_tdm == "not_reserved":
                allows["ai_train"].append(
                    _PolicyVote(
                        "tdm",
                        tdm_display,
                        "global",
                        "W3C TDM declares TDM is not reserved (TDM-Reservation: 0)",
                    )
                )

        # 7. RSL 1.0 usage rules (prohibits wins over permits within RSL)
        for dim in ("search", "ai_train", "ai_input"):
            if dim in rsl_prohibited_dims:
                _add_source("rsl")
                blocks[dim].append(
                    _PolicyVote(
                        "rsl",
                        "rsl",
                        "global",
                        f"RSL prohibits {_DIMENSION_LABELS[dim]}",
                    )
                )
            elif dim in rsl_permitted_dims:
                _add_source("rsl")
                allows[dim].append(
                    _PolicyVote(
                        "rsl",
                        "rsl",
                        "global",
                        f"RSL permits {_DIMENSION_LABELS[dim]}",
                    )
                )

        # Resolve final effective permission per dimension (restrictive/opt-out wins;
        # undeclared dimensions remain 'unknown') and emit unified cross-layer conflicts.
        effective_dims: dict[str, Literal["allowed", "blocked", "unknown"]] = {}
        for dim in ("search", "ai_train", "ai_input"):
            if blocks[dim]:
                effective_dims[dim] = "blocked"
                if allows[dim]:
                    has_cross_layer = any(
                        b.layer != a.layer for b in blocks[dim] for a in allows[dim]
                    )
                    if has_cross_layer:
                        _add_agent_conflict(
                            f"{dim}: blocked by {', '.join(dict.fromkeys(v.display for v in blocks[dim]))} "
                            f"but allowed by {', '.join(dict.fromkeys(v.display for v in allows[dim]))}."
                        )
                    for b_vote in blocks[dim]:
                        for a_vote in allows[dim]:
                            if b_vote.layer == a_vote.layer:
                                continue
                            first_vote, second_vote = (
                                (b_vote, a_vote)
                                if _layer_sort_key(b_vote.layer) <= _layer_sort_key(a_vote.layer)
                                else (a_vote, b_vote)
                            )
                            if first_vote.layer == "robots.txt":
                                robots_blocks = first_vote is b_vote
                                other = second_vote
                                # robots.txt allow + page_directive block (e.g. noindex/max-snippet:0) is valid practice
                                if other.layer.startswith("page_directive:"):
                                    continue
                                dim_matches_category = (
                                    (rule.category == "training" and dim == "ai_train")
                                    or (rule.category == "search" and dim == "search")
                                )
                                if other.layer == "ai.txt":
                                    if other.scope != "agent" and not dim_matches_category:
                                        continue
                                else:
                                    if not dim_matches_category:
                                        continue
                                    if other.scope == "global":
                                        if rule.category == "training":
                                            if robots_blocks and not training_all_blocked:
                                                continue
                                            if not robots_blocks and not training_all_allowed:
                                                continue
                                        elif rule.category == "search":
                                            if robots_blocks and not search_all_blocked:
                                                continue
                                            if not robots_blocks and not search_all_allowed:
                                                continue

                                action = "blocks" if robots_blocks else "allows"
                                if other.scope == "agent":
                                    subject = agent
                                elif rule.category == "training":
                                    all_same = training_all_blocked if robots_blocks else training_all_allowed
                                    subject = "AI training crawlers" if all_same else "some AI training crawlers"
                                else:
                                    all_same = search_all_blocked if robots_blocks else search_all_allowed
                                    subject = "AI search crawlers" if all_same else "some AI search crawlers"
                                _add_report_conflict(
                                    [first_vote.layer, second_vote.layer],
                                    f"robots.txt {action} {subject}, but {other.detail}.",
                                )
                            else:
                                # Search-agent-targeted page directives do not conflict with W3C TDM
                                if (
                                    first_vote.layer.startswith("page_directive:")
                                    and second_vote.layer == "tdm"
                                    and first_vote.scope == "agent"
                                    and rule.category != "training"
                                ):
                                    continue
                                _add_report_conflict(
                                    [first_vote.layer, second_vote.layer],
                                    f"{first_vote.detail}, but {second_vote.detail}.",
                                )
            elif allows[dim]:
                effective_dims[dim] = "allowed"
            else:
                effective_dims[dim] = "unknown"

        policies.append(
            AgentEffectivePolicy(
                agent=agent,
                category=rule.category,
                crawl=crawl,
                search=effective_dims["search"],
                ai_train=effective_dims["ai_train"],
                ai_input=effective_dims["ai_input"],
                sources=sources,
                conflicts=agent_conflicts,
            )
        )

    return policies, report_conflicts


def reconcile_agent_policies(
    *,
    robots_report: RobotsReport | None,
    content_signals: list[ContentSignalDirective],
    effective_tdm: Literal["reserved", "not_reserved", "not_declared"],
    tdm_reservation_source: Literal["http_header", "html_meta", "tdmrep_json"] | None,
    content_usage: list[ContentUsageDirective] | None = None,
    ai_txt_file: AITxtReport | None = None,
    rsl_documents: list[RSLDocumentReport] | None = None,
    now: datetime | None = None,
) -> list[AgentEffectivePolicy]:
    """Deterministically reconcile robots.txt, page directives, Content-Signal, Content-Usage, ai.txt, W3C TDMRep, and RSL per agent."""
    policies, _ = _reconcile_agent_policies_with_conflicts(
        robots_report=robots_report,
        content_signals=content_signals,
        effective_tdm=effective_tdm,
        tdm_reservation_source=tdm_reservation_source,
        content_usage=content_usage,
        ai_txt_file=ai_txt_file,
        rsl_documents=rsl_documents,
        now=now,
    )
    return policies


def build_ai_policy_report(
    *,
    final_url: str,
    response_headers: httpx.Headers | Mapping[str, str] | None,
    html: str,
    robots_text: str | None,
    robots_report: RobotsReport | None,
    tdmrep_file: TDMRepFileReport,
    ai_txt_file: AITxtReport | None = None,
    rsl_documents: list[RSLDocumentReport] | None = None,
    now: datetime | None = None,
) -> AIPolicyReport:
    """Assemble the complete AIPolicyReport with Content-Usage, ai.txt, Content-Signal, and W3C TDM precedence."""
    header_cs, header_malformed = parse_content_signals_from_headers(response_headers)
    robots_cs, robots_malformed = parse_content_signals_from_robots(robots_text)
    content_signals = [*header_cs, *robots_cs]
    malformed_content_signals = [*header_malformed, *robots_malformed]

    header_cu, header_cu_malformed = parse_content_usage_from_headers(response_headers)
    robots_cu, robots_cu_malformed = parse_content_usage_from_robots(robots_text, target_url=final_url)
    content_usage = [*header_cu, *robots_cu]
    malformed_content_usage = [*header_cu_malformed, *robots_cu_malformed]

    issues: list[str] = []
    findings: list[ValidationFinding] = []
    if malformed_content_signals:
        msg = f"Malformed Content-Signal directive(s): {', '.join(malformed_content_signals)}"
        issues.append(msg)
        findings.append(
            ValidationFinding(
                code="ai_policy_malformed_content_signal",
                severity="error",
                message=msg,
                target=final_url,
            )
        )
    if malformed_content_usage:
        msg = f"Malformed Content-Usage directive(s): {', '.join(malformed_content_usage)}"
        issues.append(msg)
        findings.append(
            ValidationFinding(
                code="ai_policy_malformed_content_usage",
                severity="error",
                message=msg,
                target=final_url,
            )
        )

    tdm_signals: list[TDMSignal] = []
    header_tdm, header_tdm_issues = parse_tdm_from_headers(response_headers, base_url=final_url)
    issues.extend(header_tdm_issues)
    for msg in header_tdm_issues:
        findings.append(
            ValidationFinding(
                code="ai_policy_tdm_header_invalid",
                severity="warning",
                message=msg,
                target=final_url,
            )
        )
    if header_tdm is not None:
        tdm_signals.append(header_tdm)

    meta_tdm, meta_tdm_issues = parse_tdm_from_html(html, base_url=final_url)
    issues.extend(meta_tdm_issues)
    for msg in meta_tdm_issues:
        findings.append(
            ValidationFinding(
                code="ai_policy_tdm_meta_invalid",
                severity="warning",
                message=msg,
                target=final_url,
            )
        )
    if meta_tdm is not None:
        tdm_signals.append(meta_tdm)

    if tdmrep_file.found and tdmrep_file.matched_reservation is not None:
        tdm_signals.append(
            TDMSignal(
                source="tdmrep_json",
                reservation=tdmrep_file.matched_reservation,
                policy_url=tdmrep_file.matched_policy_url,
                matched_location=tdmrep_file.matched_location,
                raw_reservation="1" if tdmrep_file.matched_reservation == "reserved" else "0",
            )
        )

    if tdmrep_file.found and not tdmrep_file.valid and tdmrep_file.error:
        msg = f"Invalid /.well-known/tdmrep.json: {tdmrep_file.error}"
        issues.append(msg)
        findings.append(
            ValidationFinding(
                code="ai_policy_invalid_tdmrep",
                severity="error",
                message=msg,
                target=tdmrep_file.url,
            )
        )

    if ai_txt_file is not None and ai_txt_file.found and not ai_txt_file.valid and ai_txt_file.error:
        msg = f"Invalid /ai.txt: {ai_txt_file.error}"
        issues.append(msg)
        findings.append(
            ValidationFinding(
                code="ai_policy_invalid_ai_txt",
                severity="error",
                message=msg,
                target=ai_txt_file.url,
            )
        )

    rsl_docs = list(rsl_documents) if rsl_documents else []
    rsl_discovered_urls: list[str] = []
    rsl_permits: dict[str, list[str]] = {}
    rsl_prohibits: dict[str, list[str]] = {}
    rsl_payments: list[RSLPaymentTerm] = []
    has_invalid_rsl = False

    for doc in rsl_docs:
        if doc.source != "well_known" or doc.found:
            if doc.url not in rsl_discovered_urls:
                rsl_discovered_urls.append(doc.url)
        if doc.found and doc.valid:
            _merge_rsl_token_map(rsl_permits, doc.permits)
            _merge_rsl_token_map(rsl_prohibits, doc.prohibits)
            for term in doc.payments:
                if term not in rsl_payments:
                    rsl_payments.append(term)
        elif doc.source == "well_known" and not doc.found:
            # Missing /.well-known/rsl.xml (404) is treated as not declared, not a policy failure
            continue
        else:
            has_invalid_rsl = True
            detail = doc.error or "invalid RSL policy document"
            msg = f"Invalid RSL policy ({doc.source}) at '{doc.url}': {detail}"
            issues.append(msg)
            findings.append(
                ValidationFinding(
                    code="ai_policy_invalid_rsl",
                    severity="error",
                    message=msg,
                    target=doc.url,
                )
            )

    # Resolve effective W3C TDM reservation using protocol precedence:
    # http_header > html_meta > tdmrep_json
    signals_by_source = {sig.source: sig for sig in tdm_signals if sig.reservation is not None}
    tdm_reservation: Literal["reserved", "not_reserved", "not_declared"] = "not_declared"
    tdm_reservation_source: Literal["http_header", "html_meta", "tdmrep_json"] | None = None
    tdm_policy_url: str | None = None

    for source in _TDM_PRECEDENCE:
        winning = signals_by_source.get(source)
        if winning is not None and winning.reservation is not None:
            tdm_reservation = winning.reservation
            tdm_reservation_source = source
            if winning.reservation == "reserved":
                tdm_policy_url = winning.policy_url
            break

    effective_policies, reconciled_conflicts = _reconcile_agent_policies_with_conflicts(
        robots_report=robots_report,
        content_signals=content_signals,
        effective_tdm=tdm_reservation,
        tdm_reservation_source=tdm_reservation_source,
        content_usage=content_usage,
        ai_txt_file=ai_txt_file,
        rsl_documents=rsl_docs,
        now=now,
    )

    conflicts = _detect_policy_conflicts(
        tdm_signals=tdm_signals,
        rsl_documents=rsl_docs,
        reconciled_conflicts=reconciled_conflicts,
    )
    for conflict in conflicts:
        issues.append(conflict.message)
        findings.append(
            ValidationFinding(
                code="ai_policy_conflict",
                severity="warning",
                message=conflict.message,
                target=", ".join(conflict.layers) if conflict.layers else final_url,
            )
        )

    has_policy_declarations = bool(
        content_signals
        or content_usage
        or tdm_signals
        or (ai_txt_file is not None and ai_txt_file.found and ai_txt_file.valid)
        or any(doc.found and doc.valid for doc in rsl_docs)
    )
    passed = (
        not conflicts
        and not malformed_content_signals
        and not malformed_content_usage
        and not (tdmrep_file.found and not tdmrep_file.valid)
        and not (ai_txt_file is not None and ai_txt_file.found and not ai_txt_file.valid)
        and not has_invalid_rsl
    )

    return AIPolicyReport(
        content_signals=content_signals,
        malformed_content_signals=malformed_content_signals,
        content_usage=content_usage,
        malformed_content_usage=malformed_content_usage,
        ai_txt=ai_txt_file,
        rsl_discovered_urls=rsl_discovered_urls,
        rsl_documents=[doc for doc in rsl_docs if doc.source != "well_known" or doc.found],
        rsl_permits=rsl_permits,
        rsl_prohibits=rsl_prohibits,
        rsl_payments=rsl_payments,
        tdm_signals=tdm_signals,
        tdm_reservation=tdm_reservation,
        tdm_reservation_source=tdm_reservation_source,
        tdm_policy_url=tdm_policy_url,
        tdmrep_file=tdmrep_file,
        effective_policies=effective_policies,
        conflicts=conflicts,
        has_policy_declarations=has_policy_declarations,
        passed=passed,
        issues=issues,
        findings=findings,
    )
