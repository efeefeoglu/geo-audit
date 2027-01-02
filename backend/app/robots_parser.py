from __future__ import annotations

import math
from dataclasses import dataclass
from urllib.parse import urlsplit

MAX_ROBOTS_BYTES = 512 * 1024  # RFC 9309 Section 2.5 recommends at least 500 KiB
MAX_RULES_PER_FILE = 10_000
MAX_PATTERN_LENGTH = 2_048

_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")
_UNRESERVED_BYTES = frozenset(
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~"
)


@dataclass(frozen=True)
class RobotsRule:
    directive: str  # "allow" or "disallow"
    raw_pattern: str
    normalized_pattern: str
    match_pattern: str
    anchored: bool
    specificity: int

    @property
    def rule_text(self) -> str:
        label = "Allow" if self.directive == "allow" else "Disallow"
        return f"{label}: {self.raw_pattern}"


@dataclass(frozen=True)
class RobotsMatchResult:
    allowed: bool
    matched_rule: str | None = None
    matched_group: str | None = None
    crawl_delay: float | None = None


def _normalize_percent_encoding(value: str) -> str:
    """Normalize percent-encoding per RFC 9309 Section 2.2.2.

    - Unreserved ASCII characters that are percent-encoded are decoded.
    - Reserved / non-unreserved percent-encoded sequences keep uppercase hex.
    - Non-ASCII UTF-8 characters are percent-encoded with uppercase hex.
    """
    out: list[str] = []
    i = 0
    length = len(value)
    while i < length:
        ch = value[i]
        if (
            ch == "%"
            and i + 2 < length
            and value[i + 1] in _HEX_DIGITS
            and value[i + 2] in _HEX_DIGITS
        ):
            byte_val = int(value[i + 1 : i + 3], 16)
            if byte_val in _UNRESERVED_BYTES:
                out.append(chr(byte_val))
            else:
                out.append(f"%{byte_val:02X}")
            i += 3
            continue

        code = ord(ch)
        if code < 0x80:
            out.append(ch)
        else:
            for b in ch.encode("utf-8"):
                out.append(f"%{b:02X}")
        i += 1
    return "".join(out)


def _collapse_wildcards(pattern: str) -> str:
    """Collapse consecutive '*' characters into a single '*' to avoid redundant work."""
    if "**" not in pattern:
        return pattern
    out: list[str] = []
    prev_star = False
    for ch in pattern:
        if ch == "*":
            if not prev_star:
                out.append(ch)
                prev_star = True
        else:
            out.append(ch)
            prev_star = False
    return "".join(out)


def _match_wildcard(pattern: str, text: str, *, anchored: bool) -> bool:
    """Deterministic linear/bounded two-pointer glob matcher supporting '*'.

    If anchored is False, performs a prefix match (equivalent to matching pattern + '*').
    Never uses backtracking regexes, preventing ReDoS on adversarial patterns.
    """
    effective_pattern = pattern if anchored else (pattern + "*" if not pattern.endswith("*") else pattern)
    p_idx = 0
    t_idx = 0
    p_len = len(effective_pattern)
    t_len = len(text)
    star_idx = -1
    match_idx = 0

    while t_idx < t_len:
        if p_idx < p_len and effective_pattern[p_idx] == text[t_idx]:
            p_idx += 1
            t_idx += 1
        elif p_idx < p_len and effective_pattern[p_idx] == "*":
            star_idx = p_idx
            match_idx = t_idx
            p_idx += 1
        elif star_idx != -1:
            p_idx = star_idx + 1
            match_idx += 1
            t_idx = match_idx
        else:
            return False

    while p_idx < p_len and effective_pattern[p_idx] == "*":
        p_idx += 1

    return p_idx == p_len


def _extract_target_path(target_url: str) -> str:
    parts = urlsplit(target_url)
    path = parts.path or "/"
    if not path.startswith("/"):
        path = "/" + path
    if parts.query:
        path = f"{path}?{parts.query}"
    return _normalize_percent_encoding(path)


def _normalize_agent_token(raw_token: str) -> str:
    token = raw_token.strip()
    if not token:
        return ""
    if token == "*":
        return "*"
    # Strip optional version suffix (e.g. "GPTBot/1.0" -> "GPTBot")
    token = token.split("/", 1)[0].strip()
    return token


class RobotsTxtParser:
    """Pure-Python RFC 9309 Robots Exclusion Protocol parser."""

    def __init__(self, content: str = "") -> None:
        self._groups: dict[str, list[RobotsRule]] = {}
        self._group_display_names: dict[str, str] = {}
        self._crawl_delays: dict[str, float] = {}
        self._sitemaps: list[str] = []
        self._licenses: list[str] = []
        self._byte_length: int = 0
        self._truncated: bool = False
        if content:
            self.parse(content)

    @property
    def byte_length(self) -> int:
        return self._byte_length

    @property
    def truncated(self) -> bool:
        return self._truncated

    @property
    def sitemaps(self) -> list[str]:
        return list(self._sitemaps)

    @property
    def licenses(self) -> list[str]:
        return list(self._licenses)

    @property
    def crawl_delays(self) -> dict[str, float]:
        return {
            self._group_display_names[agent_key]: delay
            for agent_key, delay in self._crawl_delays.items()
        }

    def crawl_delay(self, user_agent: str) -> float | None:
        agent_token = _normalize_agent_token(user_agent).lower()
        if agent_token and agent_token in self._groups:
            return self._crawl_delays.get(agent_token)
        if "*" in self._groups:
            return self._crawl_delays.get("*")
        return None

    def parse(self, content: str) -> None:
        self._groups.clear()
        self._group_display_names.clear()
        self._crawl_delays.clear()
        self._sitemaps.clear()
        self._licenses.clear()

        raw_bytes = content.encode("utf-8", errors="replace")
        self._byte_length = len(raw_bytes)
        self._truncated = self._byte_length > MAX_ROBOTS_BYTES
        if self._truncated:
            content = raw_bytes[:MAX_ROBOTS_BYTES].decode("utf-8", errors="ignore")

        if content.startswith("\ufeff"):
            content = content.lstrip("\ufeff")

        current_agents: list[str] = []
        seen_rule_in_group = False
        total_rules = 0

        for raw_line in content.splitlines():
            # Strip comments starting with '#'
            line = raw_line.split("#", 1)[0].strip()
            if not line or ":" not in line:
                continue

            field, value = line.split(":", 1)
            field_lower = field.strip().lower()
            value = value.strip()

            if field_lower == "sitemap":
                if value:
                    self._sitemaps.append(value)
                continue

            if field_lower == "license":
                if value:
                    self._licenses.append(value)
                continue

            if field_lower == "user-agent":
                token = _normalize_agent_token(value)
                if not token:
                    continue
                token_lower = token.lower()
                if seen_rule_in_group:
                    current_agents = []
                    seen_rule_in_group = False
                if token_lower not in self._groups:
                    self._groups[token_lower] = []
                    self._group_display_names[token_lower] = token
                if token_lower not in current_agents:
                    current_agents.append(token_lower)
                continue

            if field_lower in ("allow", "disallow"):
                if not current_agents:
                    continue
                seen_rule_in_group = True
                if not value:
                    # RFC 9309 Section 2.2.2: empty Allow/Disallow path is ignored.
                    continue
                if total_rules >= MAX_RULES_PER_FILE:
                    continue

                raw_pattern = value[:MAX_PATTERN_LENGTH]
                normalized = _normalize_percent_encoding(raw_pattern)
                if not normalized.startswith("/") and not normalized.startswith("*"):
                    normalized = "/" + normalized

                anchored = normalized.endswith("$")
                core = normalized[:-1] if anchored else normalized
                collapsed_core = _collapse_wildcards(core)
                specificity = len(normalized.encode("utf-8"))

                rule = RobotsRule(
                    directive=field_lower,
                    raw_pattern=raw_pattern,
                    normalized_pattern=normalized,
                    match_pattern=collapsed_core,
                    anchored=anchored,
                    specificity=specificity,
                )
                for agent_key in current_agents:
                    self._groups[agent_key].append(rule)
                total_rules += 1
                continue

            if field_lower == "crawl-delay":
                if current_agents:
                    seen_rule_in_group = True
                    try:
                        delay = float(value)
                    except ValueError:
                        delay = None
                    if delay is not None and math.isfinite(delay) and delay >= 0:
                        for agent_key in current_agents:
                            self._crawl_delays[agent_key] = delay
                continue

            # Other directives end the consecutive User-agent header block
            if current_agents:
                seen_rule_in_group = True

    def evaluate(self, user_agent: str, target_url: str) -> RobotsMatchResult:
        agent_token = _normalize_agent_token(user_agent).lower()
        group_key: str | None = None

        if agent_token and agent_token in self._groups:
            group_key = agent_token
        elif "*" in self._groups:
            group_key = "*"

        if group_key is None:
            return RobotsMatchResult(allowed=True, matched_rule=None, matched_group=None, crawl_delay=None)

        matched_group = self._group_display_names[group_key]
        group_delay = self._crawl_delays.get(group_key)
        rules = self._groups[group_key]
        if not rules:
            return RobotsMatchResult(
                allowed=True,
                matched_rule=None,
                matched_group=matched_group,
                crawl_delay=group_delay,
            )

        target_path = _extract_target_path(target_url)
        best_rule: RobotsRule | None = None

        for rule in rules:
            if not _match_wildcard(rule.match_pattern, target_path, anchored=rule.anchored):
                continue
            if best_rule is None:
                best_rule = rule
            elif rule.specificity > best_rule.specificity:
                best_rule = rule
            elif rule.specificity == best_rule.specificity and rule.directive == "allow" and best_rule.directive != "allow":
                best_rule = rule

        if best_rule is None:
            return RobotsMatchResult(
                allowed=True,
                matched_rule=None,
                matched_group=matched_group,
                crawl_delay=group_delay,
            )

        return RobotsMatchResult(
            allowed=best_rule.directive == "allow",
            matched_rule=best_rule.rule_text,
            matched_group=matched_group,
            crawl_delay=group_delay,
        )

    def can_fetch(self, user_agent: str, target_url: str) -> bool:
        return self.evaluate(user_agent, target_url).allowed
