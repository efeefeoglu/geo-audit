from __future__ import annotations

import json
from collections.abc import Mapping
from typing import Literal
from urllib.parse import urljoin, urlsplit

import httpx
from bs4 import BeautifulSoup

from .models import (
    AIPolicyReport,
    AgentEffectivePolicy,
    AgentRule,
    ContentSignalDirective,
    PageDirective,
    PolicyConflict,
    RobotsReport,
    TDMRepFileReport,
    TDMSignal,
)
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
    tdm_signals: list[TDMSignal],
    effective_tdm: Literal["reserved", "not_reserved", "not_declared"],
    robots_report: RobotsReport | None,
) -> list[PolicyConflict]:
    conflicts: list[PolicyConflict] = []
    seen_messages: set[str] = set()

    def _add_conflict(layers: list[str], message: str) -> None:
        if message not in seen_messages:
            seen_messages.add(message)
            conflicts.append(PolicyConflict(layers=layers, message=message))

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

    # 3. Conflicts between robots.txt crawler rules and Content-Signal directives
    if robots_report is not None and robots_report.found:
        agents_by_lower = {rule.agent.lower(): rule for rule in robots_report.agents}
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
                if ai_train == "yes" and not robots_report.training_passed:
                    _add_conflict(
                        ["robots.txt", layer_name],
                        (
                            f"robots.txt blocks AI training crawlers, but Content-Signal "
                            f"({cs.source}) declares ai-train=yes."
                        ),
                    )
                elif ai_train == "no" and robots_report.training_passed:
                    _add_conflict(
                        ["robots.txt", layer_name],
                        (
                            f"robots.txt allows AI training crawlers, but Content-Signal "
                            f"({cs.source}) declares ai-train=no."
                        ),
                    )
                search_sig = cs.signals.get("search")
                if search_sig == "yes" and not robots_report.search_passed:
                    _add_conflict(
                        ["robots.txt", layer_name],
                        (
                            f"robots.txt blocks AI search crawlers, but Content-Signal "
                            f"({cs.source}) declares search=yes."
                        ),
                    )
                elif search_sig == "no" and robots_report.search_passed:
                    _add_conflict(
                        ["robots.txt", layer_name],
                        (
                            f"robots.txt allows AI search crawlers, but Content-Signal "
                            f"({cs.source}) declares search=no."
                        ),
                    )

    # 4. Conflicts between robots.txt training rules and effective W3C TDM reservation
    if robots_report is not None and robots_report.found and effective_tdm != "not_declared":
        if effective_tdm == "reserved" and robots_report.training_passed:
            _add_conflict(
                ["robots.txt", "tdm"],
                "robots.txt allows AI training crawlers, but W3C TDM reserves TDM rights (TDM-Reservation: 1).",
            )
        elif effective_tdm == "not_reserved" and not robots_report.training_passed:
            _add_conflict(
                ["robots.txt", "tdm"],
                "robots.txt blocks AI training crawlers, but W3C TDM declares TDM is not reserved (TDM-Reservation: 0).",
            )

    # 5. Conflicts between Content-Signal ai-train and effective W3C TDM reservation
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

    # 6. Conflicts involving page-level directives (x-robots-tag / <meta>) vs Content-Signal and W3C TDM
    page_directives: list[PageDirective] = list(robots_report.page_directives) if robots_report is not None else []
    for directive in page_directives:
        blocked_dims = _PAGE_DIRECTIVE_BLOCKS.get(directive.directive, ())
        if not blocked_dims:
            continue
        pd_layer = f"page_directive:{directive.source}"
        target_label = f" ({directive.target})" if directive.target else ""

        for cs in content_signals:
            # Skip if both are scoped to different specific agents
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
                            f"{directive.source}{target_label} declares '{directive.directive}', "
                            f"but Content-Signal ({cs.source}) declares {cs_key}=yes."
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
                        f"{directive.source}{target_label} declares '{directive.directive}', "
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


def reconcile_agent_policies(
    *,
    robots_report: RobotsReport | None,
    content_signals: list[ContentSignalDirective],
    effective_tdm: Literal["reserved", "not_reserved", "not_declared"],
    tdm_reservation_source: Literal["http_header", "html_meta", "tdmrep_json"] | None,
) -> list[AgentEffectivePolicy]:
    """Deterministically reconcile robots.txt, page directives, Content-Signal, and W3C TDMRep per agent."""
    if robots_report is not None and robots_report.agents:
        agent_rules = list(robots_report.agents)
    else:
        agent_rules = [
            AgentRule(agent=name, status="unknown", category=category)
            for name, category in AI_AGENT_CATEGORIES.items()
        ]
    page_directives = list(robots_report.page_directives) if robots_report is not None else []
    robots_found = bool(robots_report is not None and robots_report.found)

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
            blocked_dims = _PAGE_DIRECTIVE_BLOCKS.get(directive.directive, ())
            if not blocked_dims:
                continue
            layer = f"page_directive:{directive.source}"
            _add_source(layer)
            for dim in blocked_dims:
                blocks[dim].append(f"{directive.source} ({directive.directive})")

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

        # 4. Effective W3C TDM reservation
        if effective_tdm != "not_declared":
            tdm_layer = f"tdm:{tdm_reservation_source}" if tdm_reservation_source else "tdm"
            _add_source(tdm_layer)
            if effective_tdm == "reserved":
                blocks["ai_train"].append(tdm_layer)
            elif effective_tdm == "not_reserved":
                allows["ai_train"].append(tdm_layer)

        # Resolve final effective permission per dimension (restrictive/opt-out wins)
        effective_dims: dict[str, Literal["allowed", "blocked", "unknown"]] = {}
        for dim in ("search", "ai_train", "ai_input"):
            if blocks[dim]:
                effective_dims[dim] = "blocked"
                if allows[dim]:
                    _add_agent_conflict(
                        f"{dim}: blocked by {', '.join(dict.fromkeys(blocks[dim]))} "
                        f"but allowed by {', '.join(dict.fromkeys(allows[dim]))}."
                    )
            elif allows[dim] or crawl == "allowed":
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
) -> AIPolicyReport:
    """Assemble the complete AIPolicyReport with W3C TDM precedence and cross-layer conflict detection."""
    header_cs, header_malformed = parse_content_signals_from_headers(response_headers)
    robots_cs, robots_malformed = parse_content_signals_from_robots(robots_text)
    content_signals = [*header_cs, *robots_cs]
    malformed_content_signals = [*header_malformed, *robots_malformed]

    issues: list[str] = []
    if malformed_content_signals:
        issues.append(f"Malformed Content-Signal directive(s): {', '.join(malformed_content_signals)}")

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
        tdm_signals=tdm_signals,
        effective_tdm=tdm_reservation,
        robots_report=robots_report,
    )
    for conflict in conflicts:
        issues.append(conflict.message)

    effective_policies = reconcile_agent_policies(
        robots_report=robots_report,
        content_signals=content_signals,
        effective_tdm=tdm_reservation,
        tdm_reservation_source=tdm_reservation_source,
    )

    has_policy_declarations = bool(content_signals or tdm_signals)
    passed = (
        not conflicts
        and not malformed_content_signals
        and not (tdmrep_file.found and not tdmrep_file.valid)
    )

    return AIPolicyReport(
        content_signals=content_signals,
        malformed_content_signals=malformed_content_signals,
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
