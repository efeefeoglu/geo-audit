from __future__ import annotations

import json
import re
from collections.abc import Mapping
from datetime import datetime, timezone
from typing import Literal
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
    RobotsReport,
    TDMRepFileReport,
    TDMSignal,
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
VALID_CONTENT_USAGE_KEYS = frozenset({"bots", "train-ai", "train-genai", "ai-output", "search"})
VALID_CONTENT_USAGE_VALUES = frozenset({"y", "n"})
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

        if field_lower == "sitemap":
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


def parse_content_usage_value(
    raw_value: str,
) -> tuple[dict[str, Literal["y", "n"]], list[str]]:
    """Parse an IETF aipref Content-Usage Structured Field Dictionary into preferences and malformed entries."""
    preferences: dict[str, Literal["y", "n"]] = {}
    malformed: list[str] = []

    stripped = raw_value.strip()
    if not stripped:
        return preferences, ["Empty Content-Usage directive"]

    for part in stripped.split(","):
        entry = part.strip()
        if not entry:
            malformed.append(f"Empty Content-Usage segment in '{stripped}'")
            continue
        if "=" not in entry:
            malformed.append(entry)
            continue
        raw_key, raw_val = entry.split("=", 1)
        key = raw_key.strip().lower()
        # Strip optional RFC 8941 Structured Field parameters (e.g. ';foo=bar')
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

    More specific categories override broader parent categories (`bots`):
    - search: `search` > `bots`
    - ai_train: (`train-genai`, `train-ai`) > `bots` (restrictive 'n' wins between train-ai and train-genai)
    - ai_input: `ai-output` > `bots`
    """
    dims: dict[str, Literal["y", "n"]] = {}
    bots_val = preferences.get("bots")

    if "search" in preferences:
        dims["search"] = preferences["search"]
    elif bots_val is not None:
        dims["search"] = bots_val

    if "train-genai" in preferences or "train-ai" in preferences:
        if preferences.get("train-genai") == "n" or preferences.get("train-ai") == "n":
            dims["ai_train"] = "n"
        else:
            dims["ai_train"] = "y"
    elif bots_val is not None:
        dims["ai_train"] = bots_val

    if "ai-output" in preferences:
        dims["ai_input"] = preferences["ai-output"]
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

        if field_lower == "sitemap":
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


def _detect_policy_conflicts(
    *,
    content_signals: list[ContentSignalDirective],
    content_usage: list[ContentUsageDirective] | None = None,
    ai_txt_file: AITxtReport | None = None,
    tdm_signals: list[TDMSignal],
    effective_tdm: Literal["reserved", "not_reserved", "not_declared"],
    robots_report: RobotsReport | None,
    now: datetime | None = None,
) -> list[PolicyConflict]:
    conflicts: list[PolicyConflict] = []
    seen_messages: set[str] = set()
    usage_directives = list(content_usage) if content_usage else []

    def _add_conflict(layers: list[str], message: str) -> None:
        if message not in seen_messages:
            seen_messages.add(message)
            conflicts.append(PolicyConflict(layers=layers, message=message))

    # Precompute per-category robots.txt statuses strictly from robots.txt agent rules
    # (excluding WAF barriers and aggregate pass flags so single-bot blocks and WAFs
    # do not trigger false conflicts against wildcard/global usage declarations).
    agents_by_lower: dict[str, AgentRule] = {}
    training_all_allowed = False
    training_all_blocked = False
    search_all_allowed = False
    search_all_blocked = False
    if robots_report is not None and robots_report.found and robots_report.agents:
        agents_by_lower = {rule.agent.lower(): rule for rule in robots_report.agents}
        training_agents = [rule for rule in robots_report.agents if rule.category == "training"]
        search_agents = [rule for rule in robots_report.agents if rule.category == "search"]
        training_all_allowed = bool(training_agents) and all(rule.status == "allowed" for rule in training_agents)
        training_all_blocked = bool(training_agents) and all(rule.status == "blocked" for rule in training_agents)
        search_all_allowed = bool(search_agents) and all(rule.status == "allowed" for rule in search_agents)
        search_all_blocked = bool(search_agents) and all(rule.status == "blocked" for rule in search_agents)

    # 1. Conflicts between W3C TDM layers (http_header vs html_meta vs tdmrep_json)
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

    # 2. Conflicts between HTTP header Content-Signal and robots.txt Content-Signal
    header_cs = [cs for cs in content_signals if cs.source == "http_header"]
    robots_cs = [cs for cs in content_signals if cs.source == "robots.txt"]
    if header_cs and robots_cs:
        header_signals = header_cs[0].signals
        for rcs in robots_cs:
            for key, header_val in header_signals.items():
                robots_val = rcs.signals.get(key)
                if robots_val is not None and robots_val != header_val:
                    agent_label = rcs.user_agent or "*"
                    _add_conflict(
                        ["content_signal:http_header", "content_signal:robots.txt"],
                        (
                            f"Content-Signal conflict for '{key}': HTTP header declares '{header_val}' "
                            f"while robots.txt ({agent_label}) declares '{robots_val}'."
                        ),
                    )

    # 2b. Conflicts between HTTP header Content-Usage and robots.txt Content-Usage
    header_cu = [cu for cu in usage_directives if cu.source == "http_header"]
    robots_cu = [cu for cu in usage_directives if cu.source == "robots.txt"]
    if header_cu and robots_cu:
        header_cu_dims = _content_usage_prefs_to_dimensions(header_cu[0].preferences)
        for rcu in robots_cu:
            robots_cu_dims = _content_usage_prefs_to_dimensions(rcu.preferences)
            for dim, header_val in header_cu_dims.items():
                robots_val = robots_cu_dims.get(dim)
                if robots_val is not None and robots_val != header_val:
                    agent_label = rcu.user_agent or "*"
                    _add_conflict(
                        ["content_usage:http_header", "content_usage:robots.txt"],
                        (
                            f"Content-Usage conflict for '{dim}': HTTP header declares '{header_val}' "
                            f"while robots.txt ({agent_label}) declares '{robots_val}'."
                        ),
                    )

    # 2c. Conflicts between Content-Usage and Content-Signal
    for cu in usage_directives:
        cu_dims = _content_usage_prefs_to_dimensions(cu.preferences)
        cu_layer = f"content_usage:{cu.source}"
        for cs in content_signals:
            if (
                cu.user_agent
                and cu.user_agent != "*"
                and cs.user_agent
                and cs.user_agent != "*"
                and cu.user_agent.lower() != cs.user_agent.lower()
            ):
                continue
            cs_layer = f"content_signal:{cs.source}"
            for cs_key, dim in _CONTENT_SIGNAL_TO_DIMENSION.items():
                cs_val = cs.signals.get(cs_key)
                cu_val = cu_dims.get(dim)
                if cs_val is None or cu_val is None:
                    continue
                if (cs_val == "yes" and cu_val == "n") or (cs_val == "no" and cu_val == "y"):
                    _add_conflict(
                        [cu_layer, cs_layer],
                        (
                            f"Content-Usage ({cu.source}) declares {dim}='{cu_val}', "
                            f"but Content-Signal ({cs.source}) declares {cs_key}={cs_val}."
                        ),
                    )

    # 3. Conflicts between robots.txt crawler rules and Content-Signal directives (per-agent)
    if robots_report is not None and robots_report.found:
        for cs in content_signals:
            layer_name = f"content_signal:{cs.source}"
            agent_scope = cs.user_agent
            if agent_scope and agent_scope != "*":
                matched_agent = agents_by_lower.get(agent_scope.lower())
                if matched_agent is not None:
                    ai_train = cs.signals.get("ai-train")
                    if matched_agent.category == "training" and ai_train is not None:
                        if matched_agent.status == "blocked" and ai_train == "yes":
                            _add_conflict(
                                ["robots.txt", layer_name],
                                (
                                    f"robots.txt blocks {matched_agent.agent}, but Content-Signal "
                                    f"({cs.source}, {agent_scope}) declares ai-train=yes."
                                ),
                            )
                        elif matched_agent.status == "allowed" and ai_train == "no":
                            _add_conflict(
                                ["robots.txt", layer_name],
                                (
                                    f"robots.txt allows {matched_agent.agent}, but Content-Signal "
                                    f"({cs.source}, {agent_scope}) declares ai-train=no."
                                ),
                            )
                    search_sig = cs.signals.get("search")
                    if matched_agent.category == "search" and search_sig is not None:
                        if matched_agent.status == "blocked" and search_sig == "yes":
                            _add_conflict(
                                ["robots.txt", layer_name],
                                (
                                    f"robots.txt blocks {matched_agent.agent}, but Content-Signal "
                                    f"({cs.source}, {agent_scope}) declares search=yes."
                                ),
                            )
                        elif matched_agent.status == "allowed" and search_sig == "no":
                            _add_conflict(
                                ["robots.txt", layer_name],
                                (
                                    f"robots.txt allows {matched_agent.agent}, but Content-Signal "
                                    f"({cs.source}, {agent_scope}) declares search=no."
                                ),
                            )
            else:
                ai_train = cs.signals.get("ai-train")
                if ai_train == "yes" and training_all_blocked:
                    _add_conflict(
                        ["robots.txt", layer_name],
                        (
                            f"robots.txt blocks AI training crawlers, but Content-Signal "
                            f"({cs.source}) declares ai-train=yes."
                        ),
                    )
                elif ai_train == "no" and training_all_allowed:
                    _add_conflict(
                        ["robots.txt", layer_name],
                        (
                            f"robots.txt allows AI training crawlers, but Content-Signal "
                            f"({cs.source}) declares ai-train=no."
                        ),
                    )
                search_sig = cs.signals.get("search")
                if search_sig == "yes" and search_all_blocked:
                    _add_conflict(
                        ["robots.txt", layer_name],
                        (
                            f"robots.txt blocks AI search crawlers, but Content-Signal "
                            f"({cs.source}) declares search=yes."
                        ),
                    )
                elif search_sig == "no" and search_all_allowed:
                    _add_conflict(
                        ["robots.txt", layer_name],
                        (
                            f"robots.txt allows AI search crawlers, but Content-Signal "
                            f"({cs.source}) declares search=no."
                        ),
                    )

        # 3b. Conflicts between robots.txt crawler rules and Content-Usage directives (per-agent)
        for cu in usage_directives:
            layer_name = f"content_usage:{cu.source}"
            cu_dims = _content_usage_prefs_to_dimensions(cu.preferences)
            agent_scope = cu.user_agent
            if agent_scope and agent_scope != "*":
                matched_agent = agents_by_lower.get(agent_scope.lower())
                if matched_agent is not None:
                    cu_train = cu_dims.get("ai_train")
                    if matched_agent.category == "training" and cu_train is not None:
                        if matched_agent.status == "blocked" and cu_train == "y":
                            _add_conflict(
                                ["robots.txt", layer_name],
                                (
                                    f"robots.txt blocks {matched_agent.agent}, but Content-Usage "
                                    f"({cu.source}, {agent_scope}) allows AI training."
                                ),
                            )
                        elif matched_agent.status == "allowed" and cu_train == "n":
                            _add_conflict(
                                ["robots.txt", layer_name],
                                (
                                    f"robots.txt allows {matched_agent.agent}, but Content-Usage "
                                    f"({cu.source}, {agent_scope}) disallows AI training."
                                ),
                            )
                    cu_search = cu_dims.get("search")
                    if matched_agent.category == "search" and cu_search is not None:
                        if matched_agent.status == "blocked" and cu_search == "y":
                            _add_conflict(
                                ["robots.txt", layer_name],
                                (
                                    f"robots.txt blocks {matched_agent.agent}, but Content-Usage "
                                    f"({cu.source}, {agent_scope}) allows search."
                                ),
                            )
                        elif matched_agent.status == "allowed" and cu_search == "n":
                            _add_conflict(
                                ["robots.txt", layer_name],
                                (
                                    f"robots.txt allows {matched_agent.agent}, but Content-Usage "
                                    f"({cu.source}, {agent_scope}) disallows search."
                                ),
                            )
            else:
                cu_train = cu_dims.get("ai_train")
                if cu_train == "y" and training_all_blocked:
                    _add_conflict(
                        ["robots.txt", layer_name],
                        (
                            f"robots.txt blocks AI training crawlers, but Content-Usage "
                            f"({cu.source}) allows AI training."
                        ),
                    )
                elif cu_train == "n" and training_all_allowed:
                    _add_conflict(
                        ["robots.txt", layer_name],
                        (
                            f"robots.txt allows AI training crawlers, but Content-Usage "
                            f"({cu.source}) disallows AI training."
                        ),
                    )
                cu_search = cu_dims.get("search")
                if cu_search == "y" and search_all_blocked:
                    _add_conflict(
                        ["robots.txt", layer_name],
                        (
                            f"robots.txt blocks AI search crawlers, but Content-Usage "
                            f"({cu.source}) allows search."
                        ),
                    )
                elif cu_search == "n" and search_all_allowed:
                    _add_conflict(
                        ["robots.txt", layer_name],
                        (
                            f"robots.txt allows AI search crawlers, but Content-Usage "
                            f"({cu.source}) disallows search."
                        ),
                    )

    # 4. Conflicts between robots.txt training rules and effective W3C TDM reservation (per-agent)
    if robots_report is not None and robots_report.found and effective_tdm != "not_declared":
        if effective_tdm == "reserved" and training_all_allowed:
            _add_conflict(
                ["robots.txt", "tdm"],
                "robots.txt allows AI training crawlers, but W3C TDM reserves TDM rights (TDM-Reservation: 1).",
            )
        elif effective_tdm == "not_reserved" and training_all_blocked:
            _add_conflict(
                ["robots.txt", "tdm"],
                "robots.txt blocks AI training crawlers, but W3C TDM declares TDM is not reserved (TDM-Reservation: 0).",
            )

    # 5. Conflicts between Content-Signal / Content-Usage ai_train and effective W3C TDM reservation
    if effective_tdm != "not_declared":
        for cs in content_signals:
            ai_train = cs.signals.get("ai-train")
            if ai_train is None:
                continue
            layer_name = f"content_signal:{cs.source}"
            if ai_train == "yes" and effective_tdm == "reserved":
                _add_conflict(
                    [layer_name, "tdm"],
                    (
                        f"Content-Signal ({cs.source}) declares ai-train=yes, "
                        "but W3C TDM reserves TDM rights (TDM-Reservation: 1)."
                    ),
                )
            elif ai_train == "no" and effective_tdm == "not_reserved":
                _add_conflict(
                    [layer_name, "tdm"],
                    (
                        f"Content-Signal ({cs.source}) declares ai-train=no, "
                        "but W3C TDM declares TDM is not reserved (TDM-Reservation: 0)."
                    ),
                )

        for cu in usage_directives:
            cu_train = _content_usage_prefs_to_dimensions(cu.preferences).get("ai_train")
            if cu_train is None:
                continue
            layer_name = f"content_usage:{cu.source}"
            if cu_train == "y" and effective_tdm == "reserved":
                _add_conflict(
                    [layer_name, "tdm"],
                    (
                        f"Content-Usage ({cu.source}) allows AI training, "
                        "but W3C TDM reserves TDM rights (TDM-Reservation: 1)."
                    ),
                )
            elif cu_train == "n" and effective_tdm == "not_reserved":
                _add_conflict(
                    [layer_name, "tdm"],
                    (
                        f"Content-Usage ({cu.source}) disallows AI training, "
                        "but W3C TDM declares TDM is not reserved (TDM-Reservation: 0)."
                    ),
                )

    # 5b. Conflicts involving /ai.txt usage preferences against W3C TDM
    if ai_txt_file is not None and ai_txt_file.found and ai_txt_file.valid and effective_tdm != "not_declared":
        wildcard_usage = ai_txt_file.usage_preferences.get("*", {})
        ai_txt_train = wildcard_usage.get("ai_train")
        if ai_txt_train == "allowed" and effective_tdm == "reserved":
            _add_conflict(
                ["ai.txt", "tdm"],
                "ai.txt allows AI training, but W3C TDM reserves TDM rights (TDM-Reservation: 1).",
            )
        elif ai_txt_train == "blocked" and effective_tdm == "not_reserved":
            _add_conflict(
                ["ai.txt", "tdm"],
                "ai.txt disallows AI training, but W3C TDM declares TDM is not reserved (TDM-Reservation: 0).",
            )

    # 6. Conflicts involving page-level directives (x-robots-tag / <meta>) vs Content-Signal, Content-Usage, and W3C TDM
    page_directives: list[PageDirective] = list(robots_report.page_directives) if robots_report is not None else []
    for directive in page_directives:
        blocked_dims = page_directive_blocked_dimensions(directive, now=now)
        if not blocked_dims:
            continue
        pd_layer = f"page_directive:{directive.source}"
        target_label = f" ({directive.target})" if directive.target else ""
        directive_label = format_page_directive_token(directive)

        for cs in content_signals:
            if (
                directive.target
                and cs.user_agent
                and cs.user_agent != "*"
                and directive.target.lower() != cs.user_agent.lower()
            ):
                continue
            cs_layer = f"content_signal:{cs.source}"
            for cs_key, dim in _CONTENT_SIGNAL_TO_DIMENSION.items():
                if dim in blocked_dims and cs.signals.get(cs_key) == "yes":
                    _add_conflict(
                        [pd_layer, cs_layer],
                        (
                            f"{directive.source}{target_label} declares '{directive_label}', "
                            f"but Content-Signal ({cs.source}) declares {cs_key}=yes."
                        ),
                    )

        for cu in usage_directives:
            if (
                directive.target
                and cu.user_agent
                and cu.user_agent != "*"
                and directive.target.lower() != cu.user_agent.lower()
            ):
                continue
            cu_layer = f"content_usage:{cu.source}"
            cu_dims = _content_usage_prefs_to_dimensions(cu.preferences)
            for dim in blocked_dims:
                if cu_dims.get(dim) == "y":
                    _add_conflict(
                        [pd_layer, cu_layer],
                        (
                            f"{directive.source}{target_label} declares '{directive_label}', "
                            f"but Content-Usage ({cu.source}) allows {dim}."
                        ),
                    )

        if "ai_train" in blocked_dims and effective_tdm == "not_reserved":
            target_is_training_or_global = (
                directive.target is None
                or AI_AGENT_CATEGORIES.get(directive.target) == "training"
                or any(
                    name.lower() == directive.target.lower() and cat == "training"
                    for name, cat in AI_AGENT_CATEGORIES.items()
                )
            )
            if target_is_training_or_global:
                _add_conflict(
                    [pd_layer, "tdm"],
                    (
                        f"{directive.source}{target_label} declares '{directive_label}', "
                        "but W3C TDM declares TDM is not reserved (TDM-Reservation: 0)."
                    ),
                )

    return conflicts


def _resolve_agent_content_signals(
    agent: str,
    content_signals: list[ContentSignalDirective],
) -> tuple[dict[str, tuple[Literal["yes", "no"], str]], list[str]]:
    """Resolve effective Content-Signal values for a single agent with deterministic precedence.

    Precedence: http_header > robots.txt (exact agent) > robots.txt (*).
    Returns (resolved_by_key, per_agent_conflicts).
    """
    agent_lower = agent.lower()
    wildcard_robots: dict[str, Literal["yes", "no"]] = {}
    exact_robots: dict[str, Literal["yes", "no"]] = {}
    header_vals: dict[str, Literal["yes", "no"]] = {}

    for cs in content_signals:
        if cs.source == "http_header":
            header_vals.update(cs.signals)
        elif cs.source == "robots.txt":
            if cs.user_agent == "*":
                wildcard_robots.update(cs.signals)
            elif cs.user_agent and cs.user_agent.lower() == agent_lower:
                exact_robots.update(cs.signals)

    robots_effective: dict[str, Literal["yes", "no"]] = {**wildcard_robots, **exact_robots}
    resolved: dict[str, tuple[Literal["yes", "no"], str]] = {}
    conflicts: list[str] = []

    for key in ("search", "ai-train", "ai-input"):
        if key in header_vals:
            resolved[key] = (header_vals[key], "content_signal:http_header")
            if key in robots_effective and robots_effective[key] != header_vals[key]:
                conflicts.append(
                    f"Content-Signal conflict for '{key}': HTTP header declares '{header_vals[key]}' "
                    f"while robots.txt declares '{robots_effective[key]}'."
                )
        elif key in robots_effective:
            resolved[key] = (robots_effective[key], "content_signal:robots.txt")

    return resolved, conflicts


def _resolve_agent_content_usage(
    agent: str,
    content_usage: list[ContentUsageDirective],
) -> tuple[dict[str, tuple[Literal["y", "n"], str]], list[str]]:
    """Resolve effective IETF Content-Usage dimensions for a single agent.

    Precedence: http_header > robots.txt (exact agent) > robots.txt (*).
    """
    agent_lower = agent.lower()
    wildcard_prefs: dict[str, Literal["y", "n"]] = {}
    exact_prefs: dict[str, Literal["y", "n"]] = {}
    header_prefs: dict[str, Literal["y", "n"]] = {}

    for cu in content_usage:
        if cu.source == "http_header":
            header_prefs.update(cu.preferences)
        elif cu.source == "robots.txt":
            if cu.user_agent == "*":
                wildcard_prefs.update(cu.preferences)
            elif cu.user_agent and cu.user_agent.lower() == agent_lower:
                exact_prefs.update(cu.preferences)

    robots_dims = _content_usage_prefs_to_dimensions({**wildcard_prefs, **exact_prefs})
    header_dims = _content_usage_prefs_to_dimensions(header_prefs)
    resolved: dict[str, tuple[Literal["y", "n"], str]] = {}
    conflicts: list[str] = []

    for dim in ("search", "ai_train", "ai_input"):
        if dim in header_dims:
            resolved[dim] = (header_dims[dim], "content_usage:http_header")
            if dim in robots_dims and robots_dims[dim] != header_dims[dim]:
                conflicts.append(
                    f"Content-Usage conflict for '{dim}': HTTP header declares '{header_dims[dim]}' "
                    f"while robots.txt declares '{robots_dims[dim]}'."
                )
        elif dim in robots_dims:
            resolved[dim] = (robots_dims[dim], "content_usage:robots.txt")

    return resolved, conflicts


def reconcile_agent_policies(
    *,
    robots_report: RobotsReport | None,
    content_signals: list[ContentSignalDirective],
    effective_tdm: Literal["reserved", "not_reserved", "not_declared"],
    tdm_reservation_source: Literal["http_header", "html_meta", "tdmrep_json"] | None,
    content_usage: list[ContentUsageDirective] | None = None,
    ai_txt_file: AITxtReport | None = None,
    now: datetime | None = None,
) -> list[AgentEffectivePolicy]:
    """Deterministically reconcile robots.txt, page directives, Content-Signal, Content-Usage, ai.txt, and W3C TDMRep per agent."""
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

    policies: list[AgentEffectivePolicy] = []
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

        # Track explicit allow/block votes per dimension: (layer, reason)
        allows: dict[str, list[str]] = {"search": [], "ai_train": [], "ai_input": []}
        blocks: dict[str, list[str]] = {"search": [], "ai_train": [], "ai_input": []}

        # 1. robots.txt crawl rule
        if crawl == "blocked":
            for dim in ("search", "ai_train", "ai_input"):
                blocks[dim].append("robots.txt")
        elif crawl == "allowed" and robots_found:
            if rule.category == "search":
                allows["search"].append("robots.txt")
            elif rule.category == "training":
                allows["ai_train"].append("robots.txt")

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
            for dim in blocked_dims:
                blocks[dim].append(f"{directive.source} ({directive_label})")

        # 3. Content-Signal (http_header > robots.txt exact > robots.txt *)
        cs_resolved, cs_conflicts = _resolve_agent_content_signals(agent, content_signals)
        for msg in cs_conflicts:
            _add_agent_conflict(msg)
        for cs_key, (val, layer) in cs_resolved.items():
            dim = _CONTENT_SIGNAL_TO_DIMENSION[cs_key]
            _add_source(layer)
            if val == "no":
                blocks[dim].append(layer)
            else:
                allows[dim].append(layer)

        # 4. IETF Content-Usage (http_header > robots.txt exact > robots.txt *)
        cu_resolved, cu_conflicts = _resolve_agent_content_usage(agent, usage_directives)
        for msg in cu_conflicts:
            _add_agent_conflict(msg)
        for dim, (val, layer) in cu_resolved.items():
            _add_source(layer)
            if val == "n":
                blocks[dim].append(layer)
            else:
                allows[dim].append(layer)

        # 5. /ai.txt agent and usage rules
        if ai_txt_valid and ai_txt_file is not None:
            ai_txt_agent_status = ai_txt_file.matched_agents.get(agent)
            if ai_txt_agent_status == "blocked":
                _add_source("ai.txt")
                for dim in ("search", "ai_train", "ai_input"):
                    blocks[dim].append("ai.txt")
            elif ai_txt_agent_status == "allowed":
                _add_source("ai.txt")
                if rule.category == "search":
                    allows["search"].append("ai.txt")
                elif rule.category == "training":
                    allows["ai_train"].append("ai.txt")

            ai_txt_effective_usage: dict[str, Literal["allowed", "blocked"]] = {
                **ai_txt_usage_by_lower.get("*", {}),
                **ai_txt_usage_by_lower.get(agent_lower, {}),
            }
            for dim, verdict in ai_txt_effective_usage.items():
                if dim not in allows:
                    continue
                _add_source("ai.txt")
                if verdict == "blocked":
                    blocks[dim].append("ai.txt")
                else:
                    allows[dim].append("ai.txt")

        # 6. Effective W3C TDM reservation
        if effective_tdm != "not_declared":
            tdm_layer = f"tdm:{tdm_reservation_source}" if tdm_reservation_source else "tdm"
            _add_source(tdm_layer)
            if effective_tdm == "reserved":
                blocks["ai_train"].append(tdm_layer)
            elif effective_tdm == "not_reserved":
                allows["ai_train"].append(tdm_layer)

        # Resolve final effective permission per dimension (restrictive/opt-out wins;
        # undeclared dimensions remain 'unknown')
        effective_dims: dict[str, Literal["allowed", "blocked", "unknown"]] = {}
        for dim in ("search", "ai_train", "ai_input"):
            if blocks[dim]:
                effective_dims[dim] = "blocked"
                if allows[dim]:
                    _add_agent_conflict(
                        f"{dim}: blocked by {', '.join(dict.fromkeys(blocks[dim]))} "
                        f"but allowed by {', '.join(dict.fromkeys(allows[dim]))}."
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
    if malformed_content_signals:
        issues.append(f"Malformed Content-Signal directive(s): {', '.join(malformed_content_signals)}")
    if malformed_content_usage:
        issues.append(f"Malformed Content-Usage directive(s): {', '.join(malformed_content_usage)}")

    tdm_signals: list[TDMSignal] = []
    header_tdm, header_tdm_issues = parse_tdm_from_headers(response_headers, base_url=final_url)
    issues.extend(header_tdm_issues)
    if header_tdm is not None:
        tdm_signals.append(header_tdm)

    meta_tdm, meta_tdm_issues = parse_tdm_from_html(html, base_url=final_url)
    issues.extend(meta_tdm_issues)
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
        issues.append(f"Invalid /.well-known/tdmrep.json: {tdmrep_file.error}")

    if ai_txt_file is not None and ai_txt_file.found and not ai_txt_file.valid and ai_txt_file.error:
        issues.append(f"Invalid /ai.txt: {ai_txt_file.error}")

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

    conflicts = _detect_policy_conflicts(
        content_signals=content_signals,
        content_usage=content_usage,
        ai_txt_file=ai_txt_file,
        tdm_signals=tdm_signals,
        effective_tdm=tdm_reservation,
        robots_report=robots_report,
        now=now,
    )
    for conflict in conflicts:
        issues.append(conflict.message)

    effective_policies = reconcile_agent_policies(
        robots_report=robots_report,
        content_signals=content_signals,
        effective_tdm=tdm_reservation,
        tdm_reservation_source=tdm_reservation_source,
        content_usage=content_usage,
        ai_txt_file=ai_txt_file,
        now=now,
    )

    has_policy_declarations = bool(
        content_signals
        or content_usage
        or tdm_signals
        or (ai_txt_file is not None and ai_txt_file.found and ai_txt_file.valid)
    )
    passed = (
        not conflicts
        and not malformed_content_signals
        and not malformed_content_usage
        and not (tdmrep_file.found and not tdmrep_file.valid)
        and not (ai_txt_file is not None and ai_txt_file.found and not ai_txt_file.valid)
    )

    return AIPolicyReport(
        content_signals=content_signals,
        malformed_content_signals=malformed_content_signals,
        content_usage=content_usage,
        malformed_content_usage=malformed_content_usage,
        ai_txt=ai_txt_file,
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
    )
