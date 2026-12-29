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
