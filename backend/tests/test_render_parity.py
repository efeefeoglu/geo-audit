from app.config import Settings
from app.render_parity import analyze_render_parity


def test_clean_parity_ignores_benign_formatting_and_url_normalization():
    raw_html = """
    <html lang="en-US">
      <head>
        <title>  Acme   Docs  </title>
        <meta name="description" content="  Deterministic   parity   check.  " />
        <meta name="ROBOTS" content=" NOINDEX ,  NOAI " />
        <meta name="tdm-reservation" content="1" />
        <meta name="tdm-policy" content="https://example.com:443/tdm-policy/" />
        <link rel="canonical" href="https://example.com:443/docs/intro/?utm_source=newsletter" />
        <link rel="alternate" hreflang="EN-us" href="https://example.com/docs/intro/" />
        <meta property="og:title" content="Acme   Docs" />
        <meta property="og:url" content="https://example.com:443/docs/intro/?utm_campaign=x" />
        <meta name="twitter:card" content="summary_large_image" />
        <script type="application/ld+json">
          {
            "@context": "https://schema.org",
            "@type": "Article",
            "headline": "Acme Docs",
            "author": {"@type": "Person", "name": "Ada Lovelace"},
            "datePublished": "2026-01-10"
          }
        </script>
      </head>
      <body>
        <main>
          <h1>  Acme   Docs </h1>
          <p>Server-rendered documentation overview.</p>
          <ul><li>Item one</li></ul>
          <table><thead><tr><th>Plan</th></tr></thead><tbody><tr><td>Pro</td></tr></tbody></table>
          <details><summary>FAQ</summary><p>Answer.</p></details>
        </main>
      </body>
    </html>
    """
    rendered_html = """
    <html lang="en-us">
      <head>
        <title>Acme Docs</title>
        <meta name="description" content="Deterministic parity check." />
        <meta name="robots" content="noindex, noai" />
        <meta name="tdm-reservation" content="1" />
        <meta name="tdm-policy" content="https://example.com/tdm-policy" />
        <link rel="canonical" href="https://example.com/docs/intro" />
        <link rel="alternate" hreflang="en-us" href="https://example.com/docs/intro" />
        <meta property="og:title" content="Acme Docs" />
        <meta property="og:url" content="https://example.com/docs/intro" />
        <meta name="twitter:card" content="summary_large_image" />
        <script type="application/ld+json">
          {
            "@context": "https://schema.org",
            "@type": "Article",
            "headline": "Acme Docs",
            "author": {"@type": "Person", "name": "Ada Lovelace"},
            "datePublished": "2026-01-10"
          }
        </script>
      </head>
      <body>
        <main>
          <h1>Acme Docs</h1>
          <p>Server-rendered documentation overview.</p>
          <ul><li>Item one</li></ul>
          <table><thead><tr><th>Plan</th></tr></thead><tbody><tr><td>Pro</td></tr></tbody></table>
          <details><summary>FAQ</summary><p>Answer.</p></details>
        </main>
      </body>
    </html>
    """

    result = analyze_render_parity(
        raw_html,
        rendered_html,
        base_url="https://example.com/docs/intro",
    )

    assert result.parity_passed is True
    assert result.directive_parity is True
    assert result.metadata_parity is True
    assert result.schema_parity is True
    assert result.structure_parity is True
    assert result.findings == []


def test_detects_client_side_robots_meta_injection_and_removal():
    raw_html = """
    <html>
      <head>
        <meta name="GPTBot" content="noai" />
      </head>
      <body><main><h1>Policy Page</h1><p>Content.</p></main></body>
    </html>
    """
    rendered_html = """
    <html>
      <head>
        <meta name="robots" content="noindex" />
      </head>
      <body><main><h1>Policy Page</h1><p>Content.</p></main></body>
    </html>
    """

    result = analyze_render_parity(raw_html, rendered_html, base_url="https://example.com/policy")

    codes = {f.code for f in result.findings}
    assert result.directive_parity is False
    assert result.parity_passed is False
    assert "robots_meta_directive_added" in codes
    assert "robots_meta_directive_removed" in codes
    added = next(f for f in result.findings if f.code == "robots_meta_directive_added")
    removed = next(f for f in result.findings if f.code == "robots_meta_directive_removed")
    assert added.severity == "error"
    assert "noindex" in added.message
    assert removed.severity == "error"
    assert "GPTBot:noai" in removed.message


def test_detects_client_side_tdm_meta_changes():
    raw_html = "<html><head><title>TDM</title></head><body><main><h1>TDM</h1><p>Text.</p></main></body></html>"
    rendered_html = """
    <html>
      <head>
        <title>TDM</title>
        <meta name="tdm-reservation" content="1" />
        <meta name="tdm-policy" content="https://example.com/policy.json" />
      </head>
      <body><main><h1>TDM</h1><p>Text.</p></main></body>
    </html>
    """

    result = analyze_render_parity(raw_html, rendered_html, base_url="https://example.com/tdm")

    assert result.directive_parity is False
    assert result.parity_passed is False
    tdm_findings = [f for f in result.findings if f.code == "tdm_meta_parity_mismatch"]
    assert len(tdm_findings) == 1
    assert tdm_findings[0].severity == "error"
    assert tdm_findings[0].target == "tdm-reservation"


def test_detects_canonical_title_description_lang_and_hreflang_divergence():
    raw_html = """
    <html lang="en">
      <head>
        <title>Raw Title</title>
        <meta name="description" content="Raw description." />
        <link rel="canonical" href="https://example.com/raw-path" />
        <link rel="alternate" hreflang="en" href="https://example.com/en/page" />
      </head>
      <body><main><h1>Heading</h1><p>Body text.</p></main></body>
    </html>
    """
    rendered_html = """
    <html lang="fr">
      <head>
        <title>Hydrated Title</title>
        <meta name="description" content="Hydrated description." />
        <link rel="canonical" href="https://example.com/hydrated-path" />
        <link rel="alternate" hreflang="en" href="https://example.com/en/page" />
        <link rel="alternate" hreflang="fr" href="https://example.com/fr/page" />
      </head>
      <body><main><h1>Heading</h1><p>Body text.</p></main></body>
    </html>
    """

    result = analyze_render_parity(raw_html, rendered_html, base_url="https://example.com/raw-path")

    codes = {f.code for f in result.findings}
    assert result.metadata_parity is False
    assert result.parity_passed is False
    assert {
        "canonical_parity_mismatch",
        "title_parity_mismatch",
        "meta_description_parity_mismatch",
        "html_lang_parity_mismatch",
        "hreflang_parity_mismatch",
    }.issubset(codes)
    canonical_finding = next(f for f in result.findings if f.code == "canonical_parity_mismatch")
    assert canonical_finding.severity == "error"


def test_detects_hydrated_schema_properties_and_social_tags_when_types_match():
    raw_html = """
    <html>
      <head>
        <title>Article</title>
        <script type="application/ld+json">
          {
            "@context": "https://schema.org",
            "@type": "Article",
            "headline": "Stub Article"
          }
        </script>
      </head>
      <body><main><h1>Stub Article</h1><p>Body text.</p></main></body>
    </html>
    """
    rendered_html = """
    <html>
      <head>
        <title>Article</title>
        <meta property="og:title" content="Hydrated OG Title" />
        <meta name="twitter:card" content="summary_large_image" />
        <script type="application/ld+json">
          {
            "@context": "https://schema.org",
            "@type": "Article",
            "headline": "Stub Article",
            "author": {"@type": "Person", "name": "Grace Hopper"},
            "datePublished": "2026-02-01"
          }
        </script>
      </head>
      <body><main><h1>Stub Article</h1><p>Body text.</p></main></body>
    </html>
    """

    result = analyze_render_parity(raw_html, rendered_html, base_url="https://example.com/article")

    codes = {f.code for f in result.findings}
    assert result.schema_parity is False
    assert "schema_properties_hydrated" in codes
    assert "opengraph_parity_mismatch" in codes
    assert "twitter_cards_parity_mismatch" in codes
    hydrated = next(f for f in result.findings if f.code == "schema_properties_hydrated")
    assert "Article" in hydrated.message
    assert "author" in hydrated.message
    assert "datePublished" in hydrated.message


def test_detects_rendered_only_tables_lists_faqs_and_heading_text_changes_with_equal_heading_counts():
    raw_html = """
    <html>
      <head><title>Pricing</title></head>
      <body>
        <main>
          <h1>Loading...</h1>
          <p>Pricing overview.</p>
        </main>
      </body>
    </html>
    """
    rendered_html = """
    <html>
      <head><title>Pricing</title></head>
      <body>
        <main>
          <h1>Enterprise Pricing</h1>
          <p>Pricing overview.</p>
          <p>Client-hydrated plan notes.</p>
          <table>
            <thead><tr><th>Tier</th><th>Price</th></tr></thead>
            <tbody><tr><td>Pro</td><td>$49</td></tr></tbody>
          </table>
          <ul><li>Unlimited audits</li></ul>
          <details>
            <summary>Can I cancel anytime?</summary>
            <p>Yes.</p>
          </details>
        </main>
      </body>
    </html>
    """

    result = analyze_render_parity(raw_html, rendered_html, base_url="https://example.com/pricing")

    codes = {f.code for f in result.findings}
    assert result.structure_parity is False
    assert result.parity_passed is False
    assert {
        "rendered_only_data_tables",
        "rendered_only_lists",
        "rendered_only_faqs",
        "rendered_only_paragraphs",
        "heading_text_parity_mismatch",
    }.issubset(codes)


def test_clean_parity_with_matching_links_code_citations_iframes_rows_items_and_nosnippet():
    raw_html = """
    <html lang="en">
      <head><title>Reference Guide</title></head>
      <body>
        <header>
          <nav>
            <a href="/docs/?utm_source=nav">Docs</a>
            <a href="https://example.com:443/pricing/">Pricing</a>
          </nav>
        </header>
        <main>
          <h1>Reference Guide</h1>
          <p>
            Read the <a href="/guides/setup/?utm_medium=email">setup guide</a> and
            <a href="https://ietf.org/rfc/rfc9110.html">RFC 9110</a>.
          </p>
          <pre><code class="language-python">print("hello")</code></pre>
          <blockquote><p>Quoted specification text.</p><cite>IETF</cite></blockquote>
          <table>
            <thead><tr><th>Metric</th><th>Value</th></tr></thead>
            <tbody><tr><td>Latency</td><td>12ms</td></tr></tbody>
          </table>
          <ul><li>First item</li><li>Second item</li></ul>
          <iframe src="https://docs.example/embed"></iframe>
          <section data-nosnippet><p>Excluded legal boilerplate.</p></section>
        </main>
      </body>
    </html>
    """
    rendered_html = """
    <html lang="en">
      <head><title>Reference Guide</title></head>
      <body>
        <header>
          <nav>
            <a href="https://example.com/docs">Docs</a>
            <a href="/pricing">Pricing</a>
          </nav>
        </header>
        <main>
          <h1>Reference Guide</h1>
          <p>
            Read the <a href="https://example.com/guides/setup">setup guide</a> and
            <a href="https://ietf.org/rfc/rfc9110.html">RFC 9110</a>.
          </p>
          <pre><code class="language-python">print("hello")</code></pre>
          <blockquote><p>Quoted specification text.</p><cite>IETF</cite></blockquote>
          <table>
            <thead><tr><th>Metric</th><th>Value</th></tr></thead>
            <tbody><tr><td>Latency</td><td>12ms</td></tr></tbody>
          </table>
          <ul><li>First item</li><li>Second item</li></ul>
          <iframe src="https://docs.example/embed"></iframe>
          <section data-nosnippet><p>Excluded legal boilerplate.</p></section>
        </main>
      </body>
    </html>
    """

    result = analyze_render_parity(
        raw_html,
        rendered_html,
        base_url="https://example.com/reference",
    )

    assert result.parity_passed is True
    assert result.directive_parity is True
    assert result.metadata_parity is True
    assert result.schema_parity is True
    assert result.structure_parity is True
    assert result.findings == []


def test_detects_client_injected_and_removed_data_nosnippet_on_primary_content():
    base_html = """
    <html>
      <head><title>Snippet Policy</title></head>
      <body>
        <main>
          <h1>Snippet Policy</h1>
          <p>Important primary content for grounding.</p>
        </main>
      </body>
    </html>
    """
    nosnippet_html = """
    <html>
      <head><title>Snippet Policy</title></head>
      <body>
        <main>
          <h1>Snippet Policy</h1>
          <p data-nosnippet>Important primary content for grounding.</p>
        </main>
      </body>
    </html>
    """

    injected = analyze_render_parity(base_html, nosnippet_html, base_url="https://example.com/policy")
    assert injected.directive_parity is False
    assert injected.parity_passed is False
    added_finding = next(f for f in injected.findings if f.code == "data_nosnippet_added")
    assert added_finding.severity == "error"
    assert added_finding.target == "data-nosnippet"

    removed = analyze_render_parity(nosnippet_html, base_html, base_url="https://example.com/policy")
    assert removed.directive_parity is False
    assert removed.parity_passed is False
    removed_finding = next(f for f in removed.findings if f.code == "data_nosnippet_removed")
    assert removed_finding.severity == "error"
    assert removed_finding.target == "data-nosnippet"


def test_detects_client_injected_links_code_citations_landmark_iframe_rows_and_list_items():
    raw_html = """
    <html>
      <head><title>Docs</title></head>
      <body>
        <header><nav><a href="/home">Home</a></nav></header>
        <div>
          <h1>Docs</h1>
          <p>Intro text.</p>
          <table>
            <thead><tr><th>Plan</th><th>Price</th></tr></thead>
            <tbody></tbody>
          </table>
          <ul><li>Starter item</li></ul>
        </div>
      </body>
    </html>
    """
    rendered_html = """
    <html>
      <head><title>Docs</title></head>
      <body>
        <header>
          <nav>
            <a href="/home">Home</a>
            <a href="/api-reference">API</a>
          </nav>
        </header>
        <main>
          <h1>Docs</h1>
          <p>
            Intro text with <a href="/quickstart">quickstart</a> and
            <a href="https://w3.org/TR/html5/">W3C spec</a>.
          </p>
          <pre><code class="language-ts">const x = 1;</code></pre>
          <blockquote><p>Key quotation.</p><cite>W3C</cite></blockquote>
          <table>
            <thead><tr><th>Plan</th><th>Price</th></tr></thead>
            <tbody>
              <tr><td>Pro</td><td>$49</td></tr>
              <tr><td>Enterprise</td><td>Custom</td></tr>
            </tbody>
          </table>
          <ul>
            <li>Starter item</li>
            <li>Hydrated item</li>
          </ul>
          <iframe src="https://sandbox.example/demo"></iframe>
        </main>
      </body>
    </html>
    """

    result = analyze_render_parity(raw_html, rendered_html, base_url="https://example.com/docs")

    codes = {f.code for f in result.findings}
    assert result.structure_parity is False
    assert result.parity_passed is False
    assert {
        "rendered_only_primary_landmark",
        "rendered_only_table_rows",
        "rendered_only_list_items",
        "rendered_only_internal_links",
        "rendered_only_nav_links",
        "rendered_only_external_citation_links",
        "rendered_only_code_blocks",
        "rendered_only_blockquotes",
        "rendered_only_citations",
        "rendered_only_primary_iframes",
    }.issubset(codes)

    ext_finding = next(f for f in result.findings if f.code == "rendered_only_external_citation_links")
    assert "raw: 0, rendered: 1" in ext_finding.message
    assert ext_finding.severity == "error"


def test_detects_client_removed_links_code_citations_landmark_iframe_rows_and_list_items():
    raw_html = """
    <html>
      <head><title>Docs</title></head>
      <body>
        <header>
          <nav>
            <a href="/home">Home</a>
            <a href="/changelog">Changelog</a>
          </nav>
        </header>
        <main>
          <h1>Docs</h1>
          <p>
            Read <a href="/guides/deep">deep guide</a> and
            <a href="https://ietf.org/rfc/rfc9110.html">RFC 9110</a>.
          </p>
          <pre><code>curl https://example.com</code></pre>
          <blockquote><p>Quoted text.</p><cite>RFC 9110</cite></blockquote>
          <table>
            <thead><tr><th>Key</th></tr></thead>
            <tbody><tr><td>Val 1</td></tr><tr><td>Val 2</td></tr></tbody>
          </table>
          <ul><li>One</li><li>Two</li></ul>
          <iframe src="https://docs.example/widget"></iframe>
        </main>
      </body>
    </html>
    """
    rendered_html = """
    <html>
      <head><title>Docs</title></head>
      <body>
        <header><nav><a href="/home">Home</a></nav></header>
        <div>
          <h1>Docs</h1>
          <p>Read the summary.</p>
          <table>
            <thead><tr><th>Key</th></tr></thead>
            <tbody><tr><td>Val 1</td></tr></tbody>
          </table>
          <ul><li>One</li></ul>
        </div>
      </body>
    </html>
    """

    result = analyze_render_parity(raw_html, rendered_html, base_url="https://example.com/docs")

    codes = {f.code for f in result.findings}
    assert result.structure_parity is False
    assert result.parity_passed is False
    assert {
        "removed_primary_landmark",
        "removed_table_rows",
        "removed_list_items",
        "removed_internal_links",
        "removed_nav_links",
        "removed_external_citation_links",
        "removed_code_blocks",
        "removed_blockquotes",
        "removed_citations",
        "removed_primary_iframes",
    }.issubset(codes)


def test_parity_severity_thresholds_are_configurable_via_settings():
    raw_html = """
    <html>
      <head><title>Widget Page</title></head>
      <body>
        <main>
          <h1>Widget Page</h1>
          <p>Core content.</p>
          <ul><li>Item one</li></ul>
        </main>
      </body>
    </html>
    """
    rendered_html = """
    <html>
      <head><title>Widget Page</title></head>
      <body>
        <main>
          <h1>Widget Page</h1>
          <p>Core content.</p>
          <ul><li>Item one</li><li>Dynamic widget item</li></ul>
          <a href="/related">Related</a>
        </main>
      </body>
    </html>
    """

    default_result = analyze_render_parity(raw_html, rendered_html, base_url="https://example.com/page")
    assert default_result.parity_passed is False

    tolerant_settings = Settings(
        parity_list_item_error_delta=3,
        parity_internal_link_error_delta=3,
    )
    tolerant_result = analyze_render_parity(
        raw_html,
        rendered_html,
        base_url="https://example.com/page",
        config=tolerant_settings,
    )
    assert tolerant_result.structure_parity is False
    assert tolerant_result.parity_passed is True
    assert all(f.severity == "warning" for f in tolerant_result.findings)

