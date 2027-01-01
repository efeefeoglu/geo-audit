"""Unit and integration tests for backend AuditSummary and normalized sub-report findings."""

from __future__ import annotations

import asyncio
from unittest.mock import AsyncMock

import httpx
from fastapi.testclient import TestClient

from app import main as main_module
from app import reports as reports_module
from app.ai_policy import build_ai_policy_report
from app.config import settings
from app.llms_audit import build_llms_findings
from app.markdown_delivery import build_direct_markdown_reports
from app.metadata_extractor import extract_page_metadata
from app.models import (
    AgentCardReport,
    AgentDiscoveryReport,
    AgentRule,
    AIPolicyReport,
    ApiCatalogReport,
    AuditResponse,
    ContentStructureFinding,
    ContentStructureReport,
    CrawlAccessReport,
    DiscoveryReport,
    HttpFreshnessReport,
    JavaScriptReport,
    LLMsFileReport,
    LLMsReport,
    MCPServerCardReport,
    MarkdownDeliveryReport,
    OAuthProtectedResourceReport,
    ProvenanceReport,
    RobotsReport,
    SchemaReport,
    SiteSampleSummary,
    TDMRepFileReport,
    ValidationFinding,
    WafBarrier,
)
from app.scoring import build_audit_summary, build_crawl_access_findings


def _make_healthy_subreports() -> dict[str, object]:
    url = "https://example.com/"
    return {
        "robots": RobotsReport(
            url="https://example.com/robots.txt",
            found=True,
            passed=True,
            search_passed=True,
            training_passed=True,
            agents=[AgentRule(agent="OAI-SearchBot", status="allowed", category="search")],
        ),
        "crawl_access": CrawlAccessReport(
            initial_url=url,
            final_url=url,
            final_status_code=200,
            content_type="text/html",
            is_html=True,
            passed=True,
        ),
        "llms": LLMsReport(
            passed=True,
            files=[
                LLMsFileReport(
                    url="https://example.com/llms.txt",
                    found=True,
                    valid_markdown=True,
                    has_h1=True,
                )
            ],
        ),
        "javascript": JavaScriptReport(
            raw_word_count=500,
            rendered_word_count=510,
            raw_to_rendered_ratio=0.98,
            js_reliant=False,
            rendering_available=True,
        ),
        "schema_org": SchemaReport(
            script_count=1,
            types=["Organization"],
            key_entities={"Organization": True},
            invalid_script_count=0,
            passed=True,
            valid_context_count=1,
        ),
        "content_structure": ContentStructureReport(
            landmarks={"main": 1},
            has_primary_landmark=True,
            heading_counts={"h1": 1, "h2": 2},
            h1_count=1,
            skipped_heading_levels=[],
            heading_hierarchy_valid=True,
            list_count=1,
            data_table_count=0,
            faq_count=0,
            total_word_count=500,
            main_content_word_count=420,
            content_density=0.84,
            passed=True,
            issues=[],
            chunkability_score=90,
        ),
        "provenance": ProvenanceReport(
            passed=True,
            canonical_url=url,
            canonical_status="match",
            canonical_matches_final_url=True,
            authors=["Jane Doe"],
            publishers=["Example Inc."],
            published_date="2026-01-10",
            modified_date="2026-01-15",
        ),
        "discovery": DiscoveryReport(
            sitemap_url="https://example.com/sitemap.xml",
            sitemap_source="robots",
            sitemap_found=True,
            sitemap_valid=True,
            passed=True,
        ),
        "ai_policy": AIPolicyReport(
            tdmrep_file=TDMRepFileReport(url="https://example.com/.well-known/tdmrep.json", found=False),
            passed=True,
        ),
        "markdown_delivery": MarkdownDeliveryReport(
            probed_url=url,
            status_code=200,
            content_type="text/markdown",
            serves_markdown=True,
            valid_markdown=True,
            vary_accept=True,
            html_vary_accept=True,
            delivery_mode="negotiated",
            negotiated_passed=True,
            passed=True,
        ),
        "agent_discovery": AgentDiscoveryReport(
            agent_card=AgentCardReport(url="https://example.com/.well-known/agent-card.json"),
            api_catalog=ApiCatalogReport(url="https://example.com/.well-known/api-catalog"),
            oauth_protected_resource=OAuthProtectedResourceReport(
                url="https://example.com/.well-known/oauth-protected-resource"
            ),
            mcp_server_card=MCPServerCardReport(url="https://example.com/.well-known/mcp/server-card.json"),
            passed=True,
        ),
        "http_freshness": HttpFreshnessReport(
            status_code=200,
            etag='"abc123"',
            passed=True,
        ),
        "site_sample": None,
    }


def test_healthy_audit_scores_100_and_marks_disabled_site_sample_untested():
    subreports = _make_healthy_subreports()
    summary = build_audit_summary(**subreports)

    assert summary.score == 100
    assert summary.tier == "AI-ready foundation"
    assert summary.has_critical_blockers is False
    assert summary.evaluated_count == 12
    assert summary.passed_count == 12
    assert summary.attention_count == 0
    assert summary.untested_count == 1  # disabled site_sample
    assert summary.severity_counts.error == 0
    assert summary.severity_counts.warning == 0
    assert summary.severity_counts.info == 0
    assert summary.findings == []
    assert set(summary.pillar_scores.keys()) == {"crawl", "policy", "content"}
    assert summary.pillar_scores["crawl"].score == 100
    assert summary.pillar_scores["policy"].score == 100
    assert summary.pillar_scores["content"].score == 100

    # Deterministic across repeated calls
    assert summary == build_audit_summary(**subreports)


def test_waf_or_403_blocker_scores_strictly_lower_than_missing_optional_checks():
    # Site A: missing only optional llms.txt and markdown_delivery
    optional_missing = _make_healthy_subreports()
    optional_missing["llms"] = LLMsReport(
        passed=False,
        files=[LLMsFileReport(url="https://example.com/llms.txt", found=False, valid_markdown=False, has_h1=False)],
        findings=[
            ValidationFinding(
                code="llms_not_found",
                severity="warning",
                message="No llms.txt or llms-full.txt file was found.",
                target="https://example.com/llms.txt",
            )
        ],
    )
    optional_missing["markdown_delivery"] = MarkdownDeliveryReport(
        probed_url="https://example.com/",
        status_code=200,
        content_type="text/html",
        serves_markdown=False,
        passed=False,
        issues=["Server returned HTML fallback instead of Markdown for Accept: text/markdown"],
        findings=[
            ValidationFinding(
                code="markdown_not_served",
                severity="warning",
                message="Server returned HTML fallback instead of Markdown for Accept: text/markdown",
                target="https://example.com/",
            )
        ],
    )
    optional_summary = build_audit_summary(**optional_missing)

    # Site B: passes everything except a WAF / HTTP 403 crawl blocker
    waf_blocked = _make_healthy_subreports()
    waf_report = CrawlAccessReport(
        initial_url="https://example.com/",
        final_url="https://example.com/",
        final_status_code=403,
        waf_detected=True,
        waf_barriers=[
            WafBarrier(
                provider="Cloudflare",
                signal_type="header",
                signal="cf-mitigated",
                status_code=403,
            )
        ],
        passed=False,
    )
    waf_report = waf_report.model_copy(update={"findings": build_crawl_access_findings(waf_report)})
    waf_blocked["crawl_access"] = waf_report
    waf_summary = build_audit_summary(**waf_blocked)

    assert optional_summary.has_critical_blockers is False
    assert optional_summary.score >= 90
    assert waf_summary.has_critical_blockers is True
    assert waf_summary.tier == "Critical blockers"
    assert waf_summary.score <= 45
    assert waf_summary.score < optional_summary.score
    assert waf_summary.severity_counts.error >= 1
    assert waf_summary.findings[0].category == "crawl_access"
    assert waf_summary.findings[0].pillar == "crawl"
    assert waf_summary.findings[0].severity == "error"


def test_untested_javascript_and_disabled_site_sample_not_counted_as_failed():
    subreports = _make_healthy_subreports()
    subreports["javascript"] = JavaScriptReport(
        raw_word_count=450,
        rendered_word_count=None,
        raw_to_rendered_ratio=None,
        js_reliant=None,
        rendering_available=False,
        error="Playwright unavailable",
    )
    subreports["site_sample"] = SiteSampleSummary(enabled=False, passed=False)

    summary = build_audit_summary(**subreports)

    assert summary.score == 100
    assert summary.evaluated_count == 11
    assert summary.passed_count == 11
    assert summary.attention_count == 0
    assert summary.untested_count == 2
    assert summary.pillar_scores["crawl"].untested_count == 1
    assert summary.pillar_scores["content"].untested_count == 1


def test_includes_agent_discovery_and_enabled_site_sample_findings_sorted():
    subreports = _make_healthy_subreports()
    subreports["agent_discovery"] = AgentDiscoveryReport(
        agent_card=AgentCardReport(url="https://example.com/.well-known/agent-card.json"),
        api_catalog=ApiCatalogReport(url="https://example.com/.well-known/api-catalog"),
        oauth_protected_resource=OAuthProtectedResourceReport(
            url="https://example.com/.well-known/oauth-protected-resource"
        ),
        mcp_server_card=MCPServerCardReport(url="https://example.com/.well-known/mcp/server-card.json"),
        passed=False,
        findings=[
            ValidationFinding(
                code="agent_card_invalid_schema",
                severity="error",
                message="Agent card is missing required skills field.",
                target="https://example.com/.well-known/agent-card.json",
            )
        ],
    )
    subreports["site_sample"] = SiteSampleSummary(
        enabled=True,
        sampled_count=3,
        completed_count=3,
        failed_count=1,
        passed=False,
        findings=[
            ValidationFinding(
                code="sampled_page_http_error",
                severity="warning",
                message="Sampled page returned HTTP 500.",
                target="https://example.com/docs/broken",
            )
        ],
    )

    summary = build_audit_summary(**subreports)

    assert summary.evaluated_count == 13
    assert summary.untested_count == 0
    assert summary.attention_count == 2
    assert summary.passed_count == 11
    assert summary.severity_counts.error == 1
    assert summary.severity_counts.warning == 1
    # Sorted: error before warning
    assert [f.code for f in summary.findings] == [
        "agent_card_invalid_schema",
        "sampled_page_http_error",
    ]
    assert summary.findings[0].category == "agent_discovery"
    assert summary.findings[0].pillar == "policy"
    assert summary.findings[1].category == "site_sample"
    assert summary.findings[1].pillar == "content"


def test_subreport_findings_emission_and_content_structure_alignment():
    # ContentStructureFinding is aligned with ValidationFinding (supports info + target)
    cs_finding = ContentStructureFinding(
        code="heading_anchor_note",
        severity="info",
        message="Subheadings include anchor IDs.",
        target="#overview",
    )
    assert isinstance(cs_finding, ValidationFinding)
    assert cs_finding.severity == "info"
    assert cs_finding.target == "#overview"

    # LLMsReport findings
    llms_files = [
        LLMsFileReport(
            url="https://example.com/llms.txt",
            found=True,
            valid_markdown=True,
            has_h1=False,
            broken_link_count=2,
            issues=["Missing H1 heading"],
        )
    ]
    llms_findings = build_llms_findings(llms_files, None, False)
    llms_codes = {f.code for f in llms_findings}
    assert "llms_missing_h1" in llms_codes
    assert "llms_broken_links" in llms_codes

    # SchemaReport findings (legacy issues preserved)
    html = """
    <html>
      <head>
        <title>Example Page</title>
        <script type="application/ld+json">{ invalid json</script>
      </head>
      <body><main><h1>Example</h1></main></body>
    </html>
    """
    extracted = extract_page_metadata(html, base_url="https://example.com/")
    assert extracted.schema_report.issues
    assert any(f.code == "schema_invalid_jsonld" and f.severity == "error" for f in extracted.schema_report.findings)

    # AIPolicyReport findings (legacy issues preserved)
    ai_policy = build_ai_policy_report(
        final_url="https://example.com/",
        response_headers={"Content-Signal": "invalid-token"},
        html="<html></html>",
        robots_text=None,
        robots_report=None,
        tdmrep_file=TDMRepFileReport(
            url="https://example.com/.well-known/tdmrep.json",
            found=True,
            valid=False,
            error="Invalid JSON",
        ),
    )
    assert ai_policy.issues
    ai_codes = {f.code for f in ai_policy.findings}
    assert "ai_policy_malformed_content_signal" in ai_codes
    assert "ai_policy_invalid_tdmrep" in ai_codes

    # MarkdownDeliveryReport findings (legacy issues preserved)
    md_report, _ = build_direct_markdown_reports(
        final_url="https://example.com/doc.md",
        status_code=200,
        content_type="text/markdown",
        markdown_text="<!doctype html><html><body>Not markdown</body></html>",
        byte_length=55,
    )
    assert md_report.issues
    assert any(f.code == "markdown_html_disguised" and f.severity == "error" for f in md_report.findings)


def test_api_audit_and_mcp_get_report_serialize_top_level_summary(monkeypatch):
    subreports = _make_healthy_subreports()
    summary = build_audit_summary(**subreports)
    response_model = AuditResponse(
        requested_url="https://example.com/",
        final_url="https://example.com/",
        robots=subreports["robots"],
        crawl_access=subreports["crawl_access"],
        llms=subreports["llms"],
        javascript=subreports["javascript"],
        schema=subreports["schema_org"],
        content_structure=subreports["content_structure"],
        provenance=subreports["provenance"],
        discovery=subreports["discovery"],
        ai_policy=subreports["ai_policy"],
        markdown_delivery=subreports["markdown_delivery"],
        agent_discovery=subreports["agent_discovery"],
        http_freshness=subreports["http_freshness"],
        site_sample=subreports["site_sample"],
        summary=summary,
    )

    monkeypatch.setattr(main_module, "run_audit", AsyncMock(return_value=response_model))
    monkeypatch.setattr(reports_module, "run_audit", AsyncMock(return_value=response_model))
    monkeypatch.setattr(settings, "mcp_api_key", "secret-token")

    client = TestClient(main_module.app)

    # POST /api/audit
    api_resp = client.post("/api/audit", json={"url": "https://example.com/"})
    assert api_resp.status_code == 200
    api_data = api_resp.json()
    assert "summary" in api_data
    assert api_data["summary"]["score"] == 100
    assert api_data["summary"]["tier"] == "AI-ready foundation"
    assert api_data["summary"]["has_critical_blockers"] is False
    assert api_data["summary"]["evaluated_count"] == 12
    assert "schema" in api_data  # alias preserved

    # MCP get_report
    mcp_data = asyncio.run(reports_module.get_report("example.com"))
    assert "summary" in mcp_data
    assert mcp_data["summary"]["score"] == 100
    assert mcp_data["summary"]["pillar_scores"]["crawl"]["score"] == 100
    assert "schema" in mcp_data
