import asyncio
import httpx

from app import auditor
from app.auditor import check_markdown_delivery, run_audit
from app.config import Settings
from app.content_structure import analyze_content_structure
from app.dom_snapshot import build_dom_snapshot
from app.markdown_delivery import (
    analyze_markdown_parity,
    build_direct_markdown_reports,
    compute_token_metrics,
    extract_html_structural_counts,
    extract_markdown_ast_stats,
)
from app.token_budget import BPE_ENCODING_NAME, count_bpe_tokens


def _mock_client(handler) -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


# ---------------------------------------------------------------------------
# Fail-closed zero-word HTML baseline
# ---------------------------------------------------------------------------


def test_analyze_markdown_parity_fails_closed_on_zero_word_baseline_for_stub():
    spa_raw_html = "<!doctype html><html><head><title>App</title></head><body><div id='root'></div></body></html>"
    snapshot = build_dom_snapshot(spa_raw_html)
    cs = analyze_content_structure(snapshot)

    stub_parity = analyze_markdown_parity(
        "Loading",
        cs,
        snapshot.primary_headings,
        source="negotiated",
        source_url="https://example.com/app",
        html_snapshot=snapshot,
        html_text=spa_raw_html,
    )
    assert stub_parity.html_word_count == 0
    assert stub_parity.markdown_word_count == 1
    assert stub_parity.severely_truncated is True
    assert stub_parity.passed is False
    assert any("minimum" in issue.lower() for issue in stub_parity.issues)

    # Substantial Markdown still passes when zero-word baseline threshold is met
    valid_parity = analyze_markdown_parity(
        "# Documentation\n\nComplete guide for building reliable agent integrations.\n",
        cs,
        snapshot.primary_headings,
        source="negotiated",
        source_url="https://example.com/app",
        html_snapshot=snapshot,
        html_text=spa_raw_html,
    )
    assert valid_parity.passed is True
    assert valid_parity.severely_truncated is False


# ---------------------------------------------------------------------------
# Upper-bound bloat check
# ---------------------------------------------------------------------------


def test_analyze_markdown_parity_flags_upper_bound_bloat():
    html = """
    <html>
      <head><title>Short Article</title></head>
      <body>
        <main>
          <h1>Short Article</h1>
          <p>This concise article explains our API authentication flow in ten clear words.</p>
        </main>
      </body>
    </html>
    """
    snapshot = build_dom_snapshot(html)
    cs = analyze_content_structure(snapshot)

    bloated_md = "# Short Article\n\n" + " ".join(f"boilerplate{i}" for i in range(80))
    cfg = Settings(max_markdown_word_ratio=2.5)
    report = analyze_markdown_parity(
        bloated_md,
        cs,
        snapshot.primary_headings,
        source="negotiated",
        source_url="https://example.com/article",
        html_snapshot=snapshot,
        html_text=html,
        config=cfg,
    )
    assert report.is_bloated is True
    assert report.passed is False
    assert report.word_count_ratio is not None and report.word_count_ratio > 2.5
    assert any("bloated" in issue.lower() for issue in report.issues)


# ---------------------------------------------------------------------------
# Offline cl100k_base BPE token counting & x-markdown-tokens drift
# ---------------------------------------------------------------------------


def test_bpe_token_metrics_and_header_drift_detection(monkeypatch):
    async def allow_url(url: str) -> None:
        return None

    monkeypatch.setattr(auditor, "validate_public_url", allow_url)

    html = (
        "<!doctype html><html><head><title>Guide</title>"
        "<style>.nav{display:flex;gap:12px;}</style></head>"
        "<body><header><nav><a href='/a'>Home</a><a href='/b'>Pricing</a></nav></header>"
        "<main><h1>Guide</h1><p>Use clean Markdown for lower token usage.</p></main></body></html>"
    )
    md_body = "# Guide\n\nUse clean Markdown for lower token usage.\n"
    expected_md_tokens = count_bpe_tokens(md_body)
    expected_html_tokens = count_bpe_tokens(html)
    assert expected_md_tokens > 0
    assert expected_html_tokens > expected_md_tokens

    # Case 1: No x-markdown-tokens header -> still populates BPE metrics
    def no_header_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            text=md_body,
            headers={"Content-Type": "text/markdown; charset=utf-8", "Vary": "Accept"},
        )

    # Case 2: Drifting x-markdown-tokens header -> flags drift and emits issue
    def drifting_header_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            text=md_body,
            headers={
                "Content-Type": "text/markdown; charset=utf-8",
                "Vary": "Accept",
                "x-markdown-tokens": str(expected_md_tokens * 4),
            },
        )

    async def _run():
        async with _mock_client(no_header_handler) as c1:
            r1 = await check_markdown_delivery(
                c1,
                "https://example.com/guide",
                html,
                html_response_headers={"Vary": "Accept"},
            )
        async with _mock_client(drifting_header_handler) as c2:
            r2 = await check_markdown_delivery(
                c2,
                "https://example.com/guide",
                html,
                html_response_headers={"Vary": "Accept"},
            )
        return r1, r2

    no_hdr, drifting = asyncio.run(_run())

    assert no_hdr.markdown_tokens is None
    assert no_hdr.actual_markdown_tokens == expected_md_tokens
    assert no_hdr.html_tokens == expected_html_tokens
    assert no_hdr.token_encoding == BPE_ENCODING_NAME
    assert no_hdr.token_reduction_ratio is not None and no_hdr.token_reduction_ratio > 0
    assert no_hdr.token_header_drift is False
    assert no_hdr.token_header_drift_ratio is None
    assert no_hdr.passed is True
    assert no_hdr.parity is not None
    assert no_hdr.parity.actual_markdown_tokens == expected_md_tokens
    assert no_hdr.parity.html_tokens == expected_html_tokens
    assert no_hdr.parity.token_reduction_ratio == no_hdr.token_reduction_ratio

    assert drifting.markdown_tokens == expected_md_tokens * 4
    assert drifting.actual_markdown_tokens == expected_md_tokens
    assert drifting.token_header_drift is True
    assert drifting.token_header_drift_ratio is not None and drifting.token_header_drift_ratio > 0.25
    assert any("x-markdown-tokens" in issue and "diverges" in issue for issue in drifting.issues)

    # Custom tolerance check
    strict = compute_token_metrics(
        md_body,
        html,
        declared_tokens=expected_md_tokens + 2,
        config=Settings(markdown_token_header_drift_tolerance=0.05),
    )
    assert strict.token_header_drift is True


# ---------------------------------------------------------------------------
# Structural fidelity: tables, fenced/indented code blocks, and links
# ---------------------------------------------------------------------------


def test_structural_fidelity_compares_tables_code_blocks_and_links():
    html = """
    <html>
      <body>
        <main>
          <h1>SDK Reference</h1>
          <p>Read the <a href="https://docs.example.com/auth">Auth Guide</a> and <a href="https://docs.example.com/errors">Error Codes</a>.</p>
          <a href="#">Ignore anchor</a>
          <a href="javascript:void(0)">Ignore js</a>
          <table role="presentation"><tr><td>Layout</td></tr></table>
          <table>
            <thead><tr><th>Plan</th><th>Limit</th></tr></thead>
            <tbody><tr><td>Pro</td><td>1000/min</td></tr></tbody>
          </table>
          <pre><code class="language-python">client.fetch("https://example.com")</code></pre>
          <pre>curl https://example.com/api</pre>
        </main>
      </body>
    </html>
    """
    snapshot = build_dom_snapshot(html)
    cs = analyze_content_structure(snapshot, page_url="https://example.com/sdk")

    html_counts = extract_html_structural_counts(snapshot)
    assert html_counts.table_count == 1
    assert html_counts.code_block_count == 2
    assert html_counts.link_count == 2

    complete_md = (
        "# SDK Reference\n\n"
        "Read the [Auth Guide](https://docs.example.com/auth) and "
        "[Error Codes](https://docs.example.com/errors).\n\n"
        "| Plan | Limit |\n"
        "| ---- | ----- |\n"
        "| Pro  | 1000/min |\n\n"
        "```python\n"
        'client.fetch("https://example.com")\n'
        "```\n\n"
        "    curl https://example.com/api\n"
    )
    ast_stats = extract_markdown_ast_stats(complete_md)
    assert ast_stats.table_count == 1
    assert ast_stats.code_block_count == 2
    assert ast_stats.code_blocks_with_language_count == 1
    assert ast_stats.link_count == 2

    good = analyze_markdown_parity(
        complete_md,
        cs,
        snapshot.primary_headings,
        source="negotiated",
        source_url="https://example.com/sdk",
        html_snapshot=snapshot,
        html_text=html,
    )
    assert good.passed is True
    assert good.html_table_count == 1 and good.markdown_table_count == 1
    assert good.table_retention_ratio == 1.0
    assert good.html_code_block_count == 2 and good.markdown_code_block_count == 2
    assert good.code_block_retention_ratio == 1.0
    assert good.html_link_count == 2 and good.markdown_link_count == 2
    assert good.link_retention_ratio == 1.0
    assert good.issues == []

    lossy_md = (
        "# SDK Reference\n\n"
        "Read the Auth Guide and Error Codes. Plan Pro Limit 1000 per minute client fetch curl example.\n"
    )
    lossy = analyze_markdown_parity(
        lossy_md,
        cs,
        snapshot.primary_headings,
        source="negotiated",
        source_url="https://example.com/sdk",
        html_snapshot=snapshot,
        html_text=html,
    )
    assert lossy.markdown_table_count == 0
    assert lossy.table_retention_ratio == 0.0
    assert lossy.markdown_code_block_count == 0
    assert lossy.code_block_retention_ratio == 0.0
    assert lossy.markdown_link_count == 0
    assert lossy.link_retention_ratio == 0.0
    assert any("tables" in issue.lower() for issue in lossy.issues)
    assert any("code blocks" in issue.lower() for issue in lossy.issues)
    assert any("links" in issue.lower() for issue in lossy.issues)


# ---------------------------------------------------------------------------
# SPA post-render recomputation (negotiated + alternates) without extra fetches
# ---------------------------------------------------------------------------


def test_run_audit_spa_recomputes_parity_against_rendered_baseline_for_stub_and_full_md(monkeypatch):
    spa_raw_html = (
        '<!doctype html><html><head><title>SPA Docs</title>'
        '<link rel="alternate" type="text/markdown" href="/docs.md" /></head>'
        '<body><div id="root"></div><script src="/bundle.js"></script></body></html>'
    )
    spa_rendered_html = """
    <!doctype html>
    <html>
      <head><title>SPA Docs</title></head>
      <body>
        <main>
          <h1>SPA Documentation</h1>
          <p>This client-rendered documentation explains authentication, webhooks, rate limits, pagination, and SDK setup for engineering teams.</p>
          <h2>Authentication</h2>
          <p>Send a bearer token in the Authorization header over HTTPS.</p>
          <h2>Webhooks</h2>
          <p>Verify webhook signatures using your workspace signing secret.</p>
        </main>
      </body>
    </html>
    """
    matching_md = (
        "# SPA Documentation\n\n"
        "This client-rendered documentation explains authentication, webhooks, rate limits, pagination, and SDK setup for engineering teams.\n\n"
        "## Authentication\n\n"
        "Send a bearer token in the Authorization header over HTTPS.\n\n"
        "## Webhooks\n\n"
        "Verify webhook signatures using your workspace signing secret.\n"
    )

    async def allow_url(url: str) -> None:
        return None

    real_async_client = httpx.AsyncClient

    def _run_scenario(negotiated_md: str, alternate_md: str, include_deep: bool = False):
        render_calls = 0
        md_probe_calls = 0

        async def fake_render(url: str) -> str:
            nonlocal render_calls
            render_calls += 1
            return spa_rendered_html

        def handler(request: httpx.Request) -> httpx.Response:
            nonlocal md_probe_calls
            url = str(request.url)
            accept = request.headers.get("accept", "")
            if url == "https://spa.example.com/docs":
                if accept == "text/markdown":
                    md_probe_calls += 1
                    return httpx.Response(
                        200,
                        text=negotiated_md,
                        headers={"Content-Type": "text/markdown; charset=utf-8", "Vary": "Accept"},
                    )
                return httpx.Response(
                    200,
                    text=spa_raw_html,
                    headers={"Content-Type": "text/html; charset=utf-8", "Vary": "Accept"},
                )
            if url == "https://spa.example.com/docs.md":
                return httpx.Response(
                    200,
                    text=alternate_md,
                    headers={"Content-Type": "text/markdown; charset=utf-8"},
                )
            if url == "https://spa.example.com/robots.txt":
                return httpx.Response(200, text="User-agent: *\nAllow: /\n")
            return httpx.Response(404, text="Not Found")

        def patched_async_client(*args, **kwargs):
            kwargs["transport"] = httpx.MockTransport(handler)
            return real_async_client(*args, **kwargs)

        monkeypatch.setattr(auditor, "validate_public_url", allow_url)
        monkeypatch.setattr(auditor, "render_html", fake_render)
        monkeypatch.setattr(auditor.httpx, "AsyncClient", patched_async_client)

        report = asyncio.run(
            run_audit("https://spa.example.com/docs", include_deep_verification=include_deep)
        )
        return report, render_calls, md_probe_calls

    # Scenario A: 1-word stub negotiated & alternate Markdown on SPA -> MUST FAIL against rendered baseline
    stub_report, stub_renders, stub_probes = _run_scenario("Loading", "Loading", include_deep=True)
    assert stub_renders == 1
    assert stub_probes == 1
    assert stub_report.markdown_delivery.parity is not None
    assert stub_report.markdown_delivery.parity.html_word_count > 20
    assert stub_report.markdown_delivery.parity.html_heading_count == 3
    assert stub_report.markdown_delivery.parity.passed is False
    assert stub_report.markdown_delivery.passed is False
    assert len(stub_report.markdown_delivery.alternate_verifications) == 1
    alt_v = stub_report.markdown_delivery.alternate_verifications[0]
    assert alt_v.passed is False
    assert alt_v.parity is not None
    assert alt_v.parity.html_word_count > 20
    assert alt_v.parity.passed is False

    # Scenario B: Full matching Markdown on SPA -> PASSES and records rendered baseline metrics
    good_report, good_renders, good_probes = _run_scenario(matching_md, matching_md, include_deep=False)
    assert good_renders == 1
    assert good_probes == 1
    assert good_report.markdown_delivery.parity is not None
    assert good_report.markdown_delivery.parity.html_word_count > 20
    assert good_report.markdown_delivery.parity.html_heading_count == 3
    assert good_report.markdown_delivery.parity.heading_overlap_ratio == 1.0
    assert good_report.markdown_delivery.parity.passed is True
    assert good_report.markdown_delivery.passed is True
    assert good_report.markdown_delivery.actual_markdown_tokens == count_bpe_tokens(matching_md)
    assert good_report.markdown_delivery.html_tokens == count_bpe_tokens(spa_rendered_html)
    assert good_report.markdown_delivery.token_reduction_ratio is not None


# ---------------------------------------------------------------------------
# Direct text/markdown URL audit
# ---------------------------------------------------------------------------


def test_run_audit_handles_direct_markdown_url_valid_and_invalid(monkeypatch):
    valid_md = (
        "# API Changelog\n\n"
        "Summary of recent releases and breaking changes for developers.\n\n"
        "## Version 2.0\n\n"
        "- Added streaming endpoints\n"
        "- Improved rate limit headers\n\n"
        "| Endpoint | Status |\n"
        "| -------- | ------ |\n"
        "| /v2/audit | Stable |\n\n"
        "```bash\n"
        "curl https://docs.example.com/changelog.md\n"
        "```\n"
    )

    async def allow_url(url: str) -> None:
        return None

    async def fail_if_render_called(url: str) -> str:
        raise AssertionError("render_html must not be called for direct text/markdown URLs")

    def fail_if_snapshot_called(*args, **kwargs):
        raise AssertionError("build_dom_snapshot must not be called for direct text/markdown URLs")

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url == "https://docs.example.com/changelog.md":
            return httpx.Response(
                200,
                text=valid_md,
                headers={"Content-Type": "text/markdown; charset=utf-8"},
            )
        if url == "https://docs.example.com/empty.md":
            return httpx.Response(
                200,
                text="   \n",
                headers={"Content-Type": "text/markdown"},
            )
        if url == "https://docs.example.com/robots.txt":
            return httpx.Response(200, text="User-agent: *\nAllow: /\n")
        return httpx.Response(404, text="Not Found")

    real_async_client = httpx.AsyncClient

    def patched_async_client(*args, **kwargs):
        kwargs["transport"] = httpx.MockTransport(handler)
        return real_async_client(*args, **kwargs)

    monkeypatch.setattr(auditor, "validate_public_url", allow_url)
    monkeypatch.setattr(auditor, "render_html", fail_if_render_called)
    monkeypatch.setattr(auditor, "build_dom_snapshot", fail_if_snapshot_called)
    monkeypatch.setattr(auditor.httpx, "AsyncClient", patched_async_client)

    report = asyncio.run(run_audit("https://docs.example.com/changelog.md"))
    md = report.markdown_delivery
    cs = report.content_structure

    assert md.serves_markdown is True
    assert md.valid_markdown is True
    assert md.delivery_mode == "direct"
    assert md.passed is True
    assert md.actual_markdown_tokens == count_bpe_tokens(valid_md)
    assert md.actual_markdown_tokens is not None and md.actual_markdown_tokens > 0
    assert md.token_encoding == BPE_ENCODING_NAME

    assert cs.passed is True
    assert cs.total_word_count > 0
    assert cs.main_content_word_count == cs.total_word_count
    assert cs.h1_count == 1
    assert cs.heading_counts["h1"] == 1
    assert cs.heading_counts["h2"] == 1
    assert cs.list_count == 1
    assert cs.data_table_count == 1
    assert cs.code_block_count == 1
    assert cs.code_blocks_with_language_count == 1
    assert cs.chunkability_score > 0

    # Empty direct text/markdown URL fails
    empty_report = asyncio.run(run_audit("https://docs.example.com/empty.md"))
    assert empty_report.markdown_delivery.serves_markdown is True
    assert empty_report.markdown_delivery.valid_markdown is False
    assert empty_report.markdown_delivery.delivery_mode == "direct"
    assert empty_report.markdown_delivery.passed is False
    assert empty_report.content_structure.passed is False
    assert empty_report.content_structure.total_word_count == 0


def test_build_direct_markdown_reports_flags_header_drift_and_disguised_html():
    md_text = "# Direct Guide\n\nValid Markdown body with enough words to count tokens.\n"
    md_report, cs_report = build_direct_markdown_reports(
        md_text,
        final_url="https://example.com/guide.md",
        status_code=200,
        content_type="text/markdown",
        byte_length=len(md_text.encode("utf-8")),
        truncated=False,
        response_headers={"x-markdown-tokens": "500"},
    )
    assert md_report.delivery_mode == "direct"
    assert md_report.passed is True
    assert md_report.token_header_drift is True
    assert any("x-markdown-tokens" in i for i in md_report.issues)
    assert cs_report.passed is True

    disguised_md, disguised_cs = build_direct_markdown_reports(
        "<!doctype html><html><body><h1>Not Markdown</h1></body></html>",
        final_url="https://example.com/fake.md",
        status_code=200,
        content_type="text/markdown",
        byte_length=60,
        truncated=False,
    )
    assert disguised_md.serves_markdown is True
    assert disguised_md.valid_markdown is False
    assert disguised_md.passed is False
    assert disguised_cs.passed is False
