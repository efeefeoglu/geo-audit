"""Deterministic weighted scoring and normalized findings aggregation for Geo Audit."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

from .models import (
    AgentDiscoveryReport,
    AIPolicyReport,
    AuditFinding,
    AuditSummary,
    ContentStructureReport,
    CrawlAccessReport,
    DiscoveryReport,
    HttpFreshnessReport,
    JavaScriptReport,
    LLMsReport,
    MarkdownDeliveryReport,
    PillarScore,
    ProvenanceReport,
    RobotsReport,
    SchemaReport,
    SeverityCounts,
    SiteSampleSummary,
    ValidationFinding,
)

PillarId = Literal["crawl", "policy", "content"]

PILLAR_ORDER: tuple[PillarId, ...] = ("crawl", "content", "policy")
PILLAR_TITLES: dict[PillarId, str] = {
    "crawl": "Crawl & access",
    "policy": "AI policy & delivery",
    "content": "Content & trust",
}

SEVERITY_RANK: dict[str, int] = {
    "error": 0,
    "warning": 1,
    "info": 2,
}

PILLAR_RANK: dict[PillarId, int] = {
    "crawl": 0,
    "content": 1,
    "policy": 2,
}

CRITICAL_HTTP_STATUS_CODES: frozenset[int] = frozenset({401, 402, 403, 429, 451, 503})
CRITICAL_BLOCKER_SCORE_PENALTY = 20
CRITICAL_BLOCKER_SCORE_CAP = 45


@dataclass(frozen=True)
class ModuleSpec:
    category: str
    pillar: PillarId
    weight: float


MODULE_SPECS: tuple[ModuleSpec, ...] = (
    # Core crawlability & access (highest weight)
    ModuleSpec(category="crawl_access", pillar="crawl", weight=22.0),
    ModuleSpec(category="robots", pillar="crawl", weight=18.0),
    ModuleSpec(category="javascript", pillar="crawl", weight=12.0),
    ModuleSpec(category="discovery", pillar="crawl", weight=10.0),
    ModuleSpec(category="http_freshness", pillar="crawl", weight=4.0),
    # Content & trust
    ModuleSpec(category="schema", pillar="content", weight=8.0),
    ModuleSpec(category="content_structure", pillar="content", weight=8.0),
    ModuleSpec(category="provenance", pillar="content", weight=8.0),
    ModuleSpec(category="site_sample", pillar="content", weight=6.0),
    # AI policy & optional delivery/discovery checks (lower weight)
    ModuleSpec(category="ai_policy", pillar="policy", weight=6.0),
    ModuleSpec(category="llms", pillar="policy", weight=3.0),
    ModuleSpec(category="markdown_delivery", pillar="policy", weight=3.0),
    ModuleSpec(category="agent_discovery", pillar="policy", weight=3.0),
)

CATEGORY_RANK: dict[str, int] = {
    spec.category: index for index, spec in enumerate(MODULE_SPECS)
}


def build_crawl_access_findings(report: CrawlAccessReport) -> list[ValidationFinding]:
    """Derive structured ValidationFinding records from a CrawlAccessReport."""
    findings: list[ValidationFinding] = []
    target = report.final_url or report.initial_url

    if report.redirect_loop:
        findings.append(
            ValidationFinding(
                code="crawl_redirect_loop",
                severity="error",
                message=report.error or f"Redirect loop detected while fetching {target}.",
                target=target,
            )
        )

    if report.max_hops_exceeded:
        findings.append(
            ValidationFinding(
                code="crawl_max_redirects_exceeded",
                severity="error",
                message=report.error or f"Exceeded maximum redirect hops while fetching {target}.",
                target=target,
            )
        )

    if report.waf_detected:
        if report.waf_barriers:
            seen_barriers: set[tuple[str, str, int | None]] = set()
            for barrier in report.waf_barriers:
                key = (barrier.provider, barrier.signal, barrier.status_code)
                if key in seen_barriers:
                    continue
                seen_barriers.add(key)
                detail = f" ({barrier.detail})" if barrier.detail else ""
                status_note = f" [HTTP {barrier.status_code}]" if barrier.status_code is not None else ""
                findings.append(
                    ValidationFinding(
                        code="crawl_waf_barrier",
                        severity="error",
                        message=(
                            f"WAF/bot-management barrier detected from {barrier.provider} "
                            f"via {barrier.signal_type} '{barrier.signal}'{status_note}{detail}."
                        ),
                        target=target,
                    )
                )
        else:
            findings.append(
                ValidationFinding(
                    code="crawl_waf_barrier",
                    severity="error",
                    message=f"WAF/bot-management barrier detected on {target}.",
                    target=target,
                )
            )

    if report.access_gate_detected:
        if report.access_gate_type == "payment_required":
            code = "crawl_payment_required"
            msg = f"Target returned HTTP {report.final_status_code} Payment Required access gate."
        else:
            code = "crawl_auth_required"
            schemes = (
                f" (schemes: {', '.join(report.www_authenticate_schemes)})"
                if report.www_authenticate_schemes
                else ""
            )
            msg = f"Target returned HTTP {report.final_status_code} Authentication Required access gate{schemes}."
        findings.append(
            ValidationFinding(
                code=code,
                severity="error",
                message=msg,
                target=target,
            )
        )
    elif report.final_status_code >= 400:
        findings.append(
            ValidationFinding(
                code="crawl_http_blocked",
                severity="error",
                message=f"Target returned blocking HTTP status {report.final_status_code}.",
                target=target,
            )
        )

    for probe in report.crawler_probes:
        if not probe.accessible:
            severity: Literal["error", "warning"] = "error" if probe.category == "search" else "warning"
            detail = (
                probe.error
                or (f"HTTP {probe.status_code}" if probe.status_code is not None else "inaccessible")
            )
            findings.append(
                ValidationFinding(
                    code="crawl_probe_blocked",
                    severity=severity,
                    message=f"Crawler probe for {probe.agent} ({probe.category}) was blocked: {detail}.",
                    target=probe.agent,
                )
            )
        elif not probe.parity_passed:
            findings.append(
                ValidationFinding(
                    code="crawl_probe_parity_mismatch",
                    severity="warning",
                    message=(
                        f"Crawler probe for {probe.agent} ({probe.category}) diverged from baseline response."
                    ),
                    target=probe.agent,
                )
            )

    if not findings and not report.passed:
        findings.append(
            ValidationFinding(
                code="crawl_access_failed",
                severity="error",
                message=report.error or f"Crawl access check failed for {target}.",
                target=target,
            )
        )

    return findings


def _is_http_freshness_evaluated(report: HttpFreshnessReport) -> bool:
    return (
        report.status_code is not None
        or bool(report.findings)
        or report.etag is not None
        or report.last_modified is not None
        or report.cache_control.raw is not None
        or report.conditional_probe.attempted
    )


def _evaluate_module(
    category: str,
    *,
    robots: RobotsReport,
    crawl_access: CrawlAccessReport,
    llms: LLMsReport,
    javascript: JavaScriptReport,
    schema_org: SchemaReport,
    content_structure: ContentStructureReport,
    provenance: ProvenanceReport,
    discovery: DiscoveryReport,
    ai_policy: AIPolicyReport,
    markdown_delivery: MarkdownDeliveryReport,
    agent_discovery: AgentDiscoveryReport,
    http_freshness: HttpFreshnessReport,
    site_sample: SiteSampleSummary | None,
) -> bool | None:
    """Return True (passed), False (attention/failed), or None (untested)."""
    if category == "crawl_access":
        return bool(crawl_access.passed)
    if category == "robots":
        return bool(robots.passed)
    if category == "javascript":
        if not javascript.rendering_available or javascript.js_reliant is None:
            return None
        return not bool(javascript.js_reliant)
    if category == "discovery":
        return bool(discovery.passed)
    if category == "http_freshness":
        if not _is_http_freshness_evaluated(http_freshness):
            return None
        return bool(http_freshness.passed)
    if category == "schema":
        return bool(schema_org.passed)
    if category == "content_structure":
        return bool(content_structure.passed)
    if category == "provenance":
        return bool(provenance.passed)
    if category == "site_sample":
        if site_sample is None or not site_sample.enabled:
            return None
        return bool(site_sample.passed)
    if category == "ai_policy":
        return bool(ai_policy.passed)
    if category == "llms":
        return bool(llms.passed)
    if category == "markdown_delivery":
        return bool(markdown_delivery.passed)
    if category == "agent_discovery":
        return bool(agent_discovery.passed)
    return None


def _detect_critical_blockers(
    *,
    crawl_access: CrawlAccessReport,
    robots: RobotsReport,
) -> bool:
    if (
        crawl_access.waf_detected
        or crawl_access.access_gate_detected
        or crawl_access.redirect_loop
        or crawl_access.max_hops_exceeded
        or crawl_access.final_status_code in CRITICAL_HTTP_STATUS_CODES
        or crawl_access.final_status_code >= 400
    ):
        return True

    if any(probe.category == "search" and not probe.accessible for probe in crawl_access.crawler_probes):
        return True

    if any(f.severity == "error" for f in crawl_access.findings):
        return True

    if not robots.search_passed:
        return True

    if any(f.severity == "error" for f in robots.findings):
        return True

    return False


def _assign_tier(*, score: int, evaluated_count: int, has_critical_blockers: bool) -> str:
    if evaluated_count == 0:
        return "Not evaluated"
    if has_critical_blockers:
        return "Critical blockers"
    if score >= 75:
        return "AI-ready foundation"
    if score >= 50:
        return "A solid start"
    return "Needs improvement"


def build_audit_summary(
    *,
    robots: RobotsReport,
    crawl_access: CrawlAccessReport,
    llms: LLMsReport,
    javascript: JavaScriptReport,
    schema_org: SchemaReport,
    content_structure: ContentStructureReport,
    provenance: ProvenanceReport,
    discovery: DiscoveryReport,
    ai_policy: AIPolicyReport,
    markdown_delivery: MarkdownDeliveryReport,
    agent_discovery: AgentDiscoveryReport,
    http_freshness: HttpFreshnessReport | None = None,
    site_sample: SiteSampleSummary | None = None,
) -> AuditSummary:
    """Compute the deterministic weighted AuditSummary and unified sorted findings."""
    effective_http_freshness = http_freshness if http_freshness is not None else HttpFreshnessReport()

    effective_crawl_findings = (
        crawl_access.findings
        if crawl_access.findings
        else build_crawl_access_findings(crawl_access)
    )
    effective_crawl_access = (
        crawl_access
        if crawl_access.findings or not effective_crawl_findings
        else crawl_access.model_copy(update={"findings": effective_crawl_findings})
    )

    evaluated_count = 0
    passed_count = 0
    attention_count = 0
    untested_count = 0
    total_weight = 0.0
    passed_weight = 0.0

    pillar_totals: dict[PillarId, dict[str, float | int]] = {
        pillar: {
            "evaluated_count": 0,
            "passed_count": 0,
            "attention_count": 0,
            "untested_count": 0,
            "total_weight": 0.0,
            "passed_weight": 0.0,
        }
        for pillar in ("crawl", "policy", "content")
    }

    for spec in MODULE_SPECS:
        outcome = _evaluate_module(
            spec.category,
            robots=robots,
            crawl_access=effective_crawl_access,
            llms=llms,
            javascript=javascript,
            schema_org=schema_org,
            content_structure=content_structure,
            provenance=provenance,
            discovery=discovery,
            ai_policy=ai_policy,
            markdown_delivery=markdown_delivery,
            agent_discovery=agent_discovery,
            http_freshness=effective_http_freshness,
            site_sample=site_sample,
        )
        bucket = pillar_totals[spec.pillar]
        if outcome is None:
            untested_count += 1
            bucket["untested_count"] = int(bucket["untested_count"]) + 1
            continue

        evaluated_count += 1
        total_weight += spec.weight
        bucket["evaluated_count"] = int(bucket["evaluated_count"]) + 1
        bucket["total_weight"] = float(bucket["total_weight"]) + spec.weight
        if outcome:
            passed_count += 1
            passed_weight += spec.weight
            bucket["passed_count"] = int(bucket["passed_count"]) + 1
            bucket["passed_weight"] = float(bucket["passed_weight"]) + spec.weight
        else:
            attention_count += 1
            bucket["attention_count"] = int(bucket["attention_count"]) + 1

    has_critical_blockers = _detect_critical_blockers(
        crawl_access=effective_crawl_access,
        robots=robots,
    )

    if evaluated_count == 0 or total_weight <= 0.0:
        score = 0
    else:
        raw_score = round((passed_weight / total_weight) * 100)
        if has_critical_blockers:
            score = min(max(0, raw_score - CRITICAL_BLOCKER_SCORE_PENALTY), CRITICAL_BLOCKER_SCORE_CAP)
        else:
            score = max(0, min(100, raw_score))

    pillar_scores: dict[str, PillarScore] = {}
    for pillar_id in ("crawl", "policy", "content"):
        bucket = pillar_totals[pillar_id]
        p_weight = float(bucket["total_weight"])
        p_passed_weight = float(bucket["passed_weight"])
        p_score = round((p_passed_weight / p_weight) * 100) if p_weight > 0.0 else 0
        pillar_scores[pillar_id] = PillarScore(
            pillar=pillar_id,
            title=PILLAR_TITLES[pillar_id],
            score=max(0, min(100, p_score)),
            evaluated_count=int(bucket["evaluated_count"]),
            passed_count=int(bucket["passed_count"]),
            attention_count=int(bucket["attention_count"]),
            untested_count=int(bucket["untested_count"]),
            weight=round(p_weight, 2),
        )

    sub_report_findings: list[tuple[str, PillarId, list[ValidationFinding]]] = [
        ("crawl_access", "crawl", list(effective_crawl_access.findings)),
        ("robots", "crawl", list(robots.findings)),
        ("javascript", "crawl", list(javascript.findings)),
        ("discovery", "crawl", list(discovery.findings)),
        ("http_freshness", "crawl", list(effective_http_freshness.findings)),
        ("schema", "content", list(schema_org.findings)),
        ("content_structure", "content", list(content_structure.findings)),
        ("provenance", "content", list(provenance.findings)),
        (
            "site_sample",
            "content",
            list(site_sample.findings) if site_sample is not None and site_sample.enabled else [],
        ),
        ("ai_policy", "policy", list(ai_policy.findings)),
        ("llms", "policy", list(llms.findings)),
        ("markdown_delivery", "policy", list(markdown_delivery.findings)),
        ("agent_discovery", "policy", list(agent_discovery.findings)),
    ]

    unified_findings: list[AuditFinding] = []
    seen_finding_keys: set[tuple[str, str, str, str | None, str]] = set()
    for category, pillar, raw_findings in sub_report_findings:
        for finding in raw_findings:
            dedup_key = (category, finding.code, finding.severity, finding.target, finding.message)
            if dedup_key in seen_finding_keys:
                continue
            seen_finding_keys.add(dedup_key)
            unified_findings.append(
                AuditFinding(
                    category=category,
                    pillar=pillar,
                    code=finding.code,
                    severity=finding.severity,
                    message=finding.message,
                    target=finding.target,
                )
            )

    unified_findings.sort(
        key=lambda f: (
            SEVERITY_RANK.get(f.severity, 3),
            PILLAR_RANK.get(f.pillar, 3),
            CATEGORY_RANK.get(f.category, 99),
            f.code,
            f.target or "",
            f.message,
        )
    )

    severity_counts = SeverityCounts(
        error=sum(1 for f in unified_findings if f.severity == "error"),
        warning=sum(1 for f in unified_findings if f.severity == "warning"),
        info=sum(1 for f in unified_findings if f.severity == "info"),
    )

    tier = _assign_tier(
        score=score,
        evaluated_count=evaluated_count,
        has_critical_blockers=has_critical_blockers,
    )

    return AuditSummary(
        score=score,
        tier=tier,
        has_critical_blockers=has_critical_blockers,
        evaluated_count=evaluated_count,
        passed_count=passed_count,
        attention_count=attention_count,
        untested_count=untested_count,
        severity_counts=severity_counts,
        pillar_scores=pillar_scores,
        findings=unified_findings,
    )
