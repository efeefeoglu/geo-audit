from bs4 import BeautifulSoup

from app import auditor
from app.auditor import KEY_ENTITIES, _analyze_page_metadata, extract_provenance, extract_schema
from app.metadata_extractor import extract_page_metadata


def test_incomplete_primary_article_not_masked_by_complete_nested_person():
    html = """
    <html>
      <head>
        <script type="application/ld+json">
        {
          "@context": "https://schema.org",
          "@type": "Article",
          "author": {
            "@type": "Person",
            "name": "Ada Lovelace"
          }
        }
        </script>
      </head>
    </html>
    """
    report = extract_schema(html)
    assert report.passed is False
    checks = {c.entity_type: c for c in report.entity_checks}
    assert checks["Article"].is_primary is True
    assert checks["Article"].complete is False
    assert checks["Article"].missing_properties == ["headline", "datePublished"]
    assert checks["Person"].is_primary is False
    assert checks["Person"].complete is True
    assert any("Primary Article" in issue and "headline" in issue for issue in report.issues)


def test_incomplete_primary_article_not_masked_by_referenced_graph_stubs():
    html = """
    <html>
      <head>
        <script type="application/ld+json">
        {
          "@context": "https://schema.org",
          "@graph": [
            {
              "@type": "Article",
              "@id": "https://example.com/post#article",
              "author": {"@id": "https://example.com/#author"},
              "isPartOf": {"@id": "https://example.com/#website"}
            },
            {
              "@type": "Person",
              "@id": "https://example.com/#author",
              "name": "Ada Lovelace"
            },
            {
              "@type": "WebSite",
              "@id": "https://example.com/#website",
              "name": "Example Site",
              "url": "https://example.com/"
            }
          ]
        }
        </script>
      </head>
    </html>
    """
    report = extract_schema(html, base_url="https://example.com/post")
    assert report.passed is False
    checks = {c.entity_type: c for c in report.entity_checks}
    assert checks["Article"].is_primary is True
    assert checks["Article"].complete is False
    assert checks["Person"].is_primary is False
    assert checks["Person"].complete is True
    assert checks["WebSite"].is_primary is False
    assert checks["WebSite"].complete is True


def test_main_entity_target_evaluated_as_primary():
    html = """
    <html>
      <head>
        <script type="application/ld+json">
        {
          "@context": "https://schema.org",
          "@type": "WebPage",
          "mainEntity": {
            "@type": "Article",
            "headline": "Incomplete Main Article",
            "author": {"@type": "Person", "name": "Grace Hopper"}
          }
        }
        </script>
      </head>
    </html>
    """
    report = extract_schema(html)
    assert report.passed is False
    checks = {c.entity_type: c for c in report.entity_checks}
    assert checks["Article"].is_primary is True
    assert checks["Article"].complete is False
    assert checks["Article"].missing_properties == ["datePublished"]
    assert checks["Person"].is_primary is False


def test_dangling_id_reference_fails_required_property_and_logs_issue():
    html = """
    <html>
      <head>
        <script type="application/ld+json">
        {
          "@context": "https://schema.org",
          "@graph": [
            {
              "@type": "Article",
              "@id": "https://example.com/post#article",
              "headline": "Dangling Reference Test",
              "author": {"@id": "https://example.com/#missing"},
              "datePublished": "2025-06-01",
              "publisher": {"@id": "https://example.com/#missing-pub"}
            }
          ]
        }
        </script>
      </head>
    </html>
    """
    report = extract_schema(html)
    assert report.passed is False
    checks = {c.entity_type: c for c in report.entity_checks}
    assert checks["Article"].complete is False
    assert checks["Article"].missing_properties == ["author"]
    assert any("https://example.com/#missing" in issue for issue in report.issues)
    assert any("https://example.com/#missing-pub" in issue for issue in report.issues)


def test_empty_id_target_fails_required_property_and_logs_issue():
    html = """
    <html>
      <head>
        <script type="application/ld+json">
        {
          "@context": "https://schema.org",
          "@graph": [
            {
              "@type": "Article",
              "headline": "Empty Target Test",
              "author": {"@id": "https://example.com/#empty-author"},
              "datePublished": "2025-06-01"
            },
            {
              "@id": "https://example.com/#empty-author",
              "name": "   "
            }
          ]
        }
        </script>
      </head>
    </html>
    """
    report = extract_schema(html)
    assert report.passed is False
    checks = {c.entity_type: c for c in report.entity_checks}
    assert checks["Article"].complete is False
    assert checks["Article"].missing_properties == ["author"]
    assert any("https://example.com/#empty-author" in issue for issue in report.issues)


def test_populated_id_reference_in_graph_and_across_script_blocks_passes():
    html = """
    <html>
      <head>
        <script type="application/ld+json">
        {
          "@context": "https://schema.org",
          "@type": "Article",
          "@id": "https://example.com/post#article",
          "headline": "Resolved Reference Test",
          "author": {"@id": "https://example.com/#author-1"},
          "datePublished": "2025-06-01"
        }
        </script>
        <script type="application/ld+json">
        {
          "@context": "https://schema.org",
          "@graph": [
            {
              "@id": "https://example.com/#author-1",
              "@type": "Person",
              "name": "Katherine Johnson"
            }
          ]
        }
        </script>
      </head>
    </html>
    """
    report = extract_schema(html)
    assert report.passed is True
    checks = {c.entity_type: c for c in report.entity_checks}
    assert checks["Article"].complete is True
    assert checks["Article"].missing_properties == []
    assert not any("unresolved @id" in issue for issue in report.issues)


def test_cyclic_id_references_handled_gracefully():
    # Pure cycle with no concrete properties
    pure_cycle_html = """
    <script type="application/ld+json">
    {
      "@context": "https://schema.org",
      "@graph": [
        {
          "@id": "https://example.com/#a",
          "@type": "Article",
          "headline": "Cycle Article",
          "datePublished": "2025-06-01",
          "author": {"@id": "https://example.com/#b"}
        },
        {
          "@id": "https://example.com/#b",
          "sameAs": {"@id": "https://example.com/#a"}
        }
      ]
    }
    </script>
    """
    pure_report = extract_schema(pure_cycle_html)
    assert pure_report.passed is False
    checks = {c.entity_type: c for c in pure_report.entity_checks}
    assert checks["Article"].complete is False
    assert checks["Article"].missing_properties == ["author"]
    assert any("cyclic @id" in issue or "https://example.com/#b" in issue for issue in pure_report.issues)

    # Mutual cycle where both nodes DO have concrete properties should resolve cleanly
    populated_cycle_html = """
    <script type="application/ld+json">
    {
      "@context": "https://schema.org",
      "@graph": [
        {
          "@id": "https://example.com/#article",
          "@type": "Article",
          "headline": "Populated Cycle",
          "datePublished": "2025-06-01",
          "author": {"@id": "https://example.com/#person"}
        },
        {
          "@id": "https://example.com/#person",
          "@type": "Person",
          "name": "Alan Turing",
          "mainEntityOfPage": {"@id": "https://example.com/#article"}
        }
      ]
    }
    </script>
    """
    pop_report = extract_schema(populated_cycle_html)
    assert pop_report.passed is True


def test_expanded_key_entities_scholarly_article_and_dataset():
    assert "ScholarlyArticle" in KEY_ENTITIES
    assert "Dataset" in KEY_ENTITIES

    html = """
    <script type="application/ld+json">
    {
      "@context": "https://schema.org",
      "@graph": [
        {
          "@type": "ScholarlyArticle",
          "headline": "Quantum Error Correction",
          "author": {"@type": "Person", "name": "Peter Shor"},
          "datePublished": "2025-04-01"
        },
        {
          "@type": "Dataset",
          "name": "Climate Observations 2025"
        }
      ]
    }
    </script>
    """
    report = extract_schema(html)
    assert report.key_entities["ScholarlyArticle"] is True
    assert report.key_entities["Dataset"] is True
    checks = {c.entity_type: c for c in report.entity_checks}
    assert checks["ScholarlyArticle"].complete is True
    assert checks["Dataset"].complete is False
    assert checks["Dataset"].missing_properties == ["description"]


def test_opengraph_and_twitter_cards_extracted_without_jsonld():
    html = """
    <html lang="en">
      <head>
        <title>OpenGraph Article</title>
        <link rel="canonical" href="https://example.com/og-article" />
        <meta property="og:title" content="OpenGraph Article" />
        <meta property="og:url" content="https://example.com/og-article" />
        <meta property="og:type" content="article" />
        <meta property="og:site_name" content="Example Press" />
        <meta property="og:locale" content="en_US" />
        <meta property="article:author" content="Maya Lin" />
        <meta property="article:published_time" content="2025-03-15T10:00:00Z" />
        <meta property="article:modified_time" content="2025-03-16T12:00:00Z" />
        <meta name="twitter:card" content="summary_large_image" />
        <meta name="twitter:title" content="OpenGraph Article" />
        <meta name="twitter:creator" content="@mayalin" />
        <meta name="twitter:site" content="@examplepress" />
      </head>
      <body><p>Hello world</p></body>
    </html>
    """
    schema, provenance = _analyze_page_metadata(html, base_url="https://example.com/og-article")
    assert schema.script_count == 0
    assert "opengraph" in schema.detected_formats
    assert "twitter-cards" in schema.detected_formats
    assert schema.opengraph["og:title"] == "OpenGraph Article"
    assert schema.opengraph["og:site_name"] == "Example Press"
    assert schema.twitter_cards["twitter:card"] == "summary_large_image"
    assert schema.twitter_cards["twitter:creator"] == "@mayalin"

    assert provenance.passed is True
    assert "Maya Lin" in provenance.authors
    assert "@mayalin" in provenance.authors
    assert "Example Press" in provenance.publishers
    assert provenance.published_date == "2025-03-15T10:00:00Z"
    assert provenance.modified_date == "2025-03-16T12:00:00Z"
    assert provenance.og_locale == "en_US"
    assert "opengraph" in provenance.detected_formats
    assert "twitter-cards" in provenance.detected_formats


def test_scholarly_citation_and_dublin_core_meta_tags_populate_provenance():
    html = """
    <html lang="en">
      <head>
        <title>Neural Retrieval Benchmarks</title>
        <link rel="canonical" href="https://journal.example/papers/123" />
        <meta name="citation_title" content="Neural Retrieval Benchmarks" />
        <meta name="citation_author" content="Dr. Alice Chen" />
        <meta name="citation_author" content="Prof. Bob Singh" />
        <meta name="citation_journal_title" content="Journal of AI Systems" />
        <meta name="citation_publication_date" content="2025/02/14" />
        <meta name="citation_doi" content="10.1000/jais.2025.123" />
        <meta name="DC.publisher" content="Academic Open Press" />
        <meta name="dcterms.modified" content="2025-03-01" />
      </head>
      <body><p>Abstract text</p></body>
    </html>
    """
    schema, provenance = _analyze_page_metadata(html, base_url="https://journal.example/papers/123")
    assert "citation" in schema.detected_formats
    assert schema.scholarly_citation["citation_author"] == ["Dr. Alice Chen", "Prof. Bob Singh"]
    assert schema.scholarly_citation["citation_doi"] == ["10.1000/jais.2025.123"]
    assert schema.scholarly_citation["dc.publisher"] == ["Academic Open Press"]

    assert provenance.passed is True
    assert provenance.authors == ["Dr. Alice Chen", "Prof. Bob Singh"]
    assert "Journal of AI Systems" in provenance.publishers
    assert "Academic Open Press" in provenance.publishers
    assert provenance.published_date == "2025-02-14"
    assert provenance.modified_date == "2025-03-01"
    assert "citation" in provenance.detected_formats


def test_microdata_extraction_validation_and_provenance():
    html = """
    <html lang="en">
      <head>
        <link rel="canonical" href="https://example.com/microdata-post" />
      </head>
      <body>
        <article itemscope itemtype="https://schema.org/Article" itemid="https://example.com/microdata-post#article">
          <h1 itemprop="headline">Microdata Guide</h1>
          <div itemprop="author" itemscope itemtype="https://schema.org/Person">
            <span itemprop="name">Clara Barton</span>
            <a itemprop="url" href="https://example.com/authors/clara">Profile</a>
          </div>
          <div itemprop="publisher" itemscope itemtype="https://schema.org/Organization">
            <span itemprop="name">Microdata Press</span>
            <link itemprop="url" href="https://example.com/" />
          </div>
          <time itemprop="datePublished" datetime="2025-01-20">Jan 20, 2025</time>
        </article>
      </body>
    </html>
    """
    schema, provenance = _analyze_page_metadata(html, base_url="https://example.com/microdata-post")
    assert schema.script_count == 0
    assert "microdata" in schema.detected_formats
    assert schema.passed is True
    assert schema.key_entities["Article"] is True
    assert schema.key_entities["Person"] is True
    assert schema.key_entities["Organization"] is True

    checks = {c.entity_type: c for c in schema.entity_checks}
    assert checks["Article"].source_format == "microdata"
    assert checks["Article"].is_primary is True
    assert checks["Article"].complete is True
    assert checks["Person"].is_primary is False
    assert checks["Person"].complete is True

    assert provenance.passed is True
    assert provenance.authors == ["Clara Barton"]
    assert provenance.grounded_authors == ["Clara Barton"]
    assert provenance.publishers == ["Microdata Press"]
    assert provenance.published_date == "2025-01-20"
    assert "https://example.com/microdata-post#article" in provenance.entity_ids

    # Incomplete primary Microdata Article with complete nested Person must fail
    incomplete_html = """
    <article itemscope itemtype="https://schema.org/Article">
      <div itemprop="author" itemscope itemtype="https://schema.org/Person">
        <span itemprop="name">Clara Barton</span>
      </div>
    </article>
    """
    incomplete_schema = extract_schema(incomplete_html)
    assert incomplete_schema.passed is False
    assert any("Primary Article (microdata)" in issue for issue in incomplete_schema.issues)


def test_rdfa_extraction_validation_and_provenance():
    html = """
    <html lang="en">
      <head>
        <link rel="canonical" href="https://example.com/rdfa-post" />
      </head>
      <body vocab="https://schema.org/">
        <article typeof="ScholarlyArticle" resource="https://example.com/rdfa-post#paper">
          <h1 property="headline">RDFa Semantic Extraction</h1>
          <span property="author" typeof="Person">
            <span property="name">Dr. Emmy Noether</span>
          </span>
          <span property="publisher" typeof="Organization">
            <span property="name">Open Science Society</span>
            <meta property="url" content="https://openscience.example/" />
          </span>
          <meta property="datePublished" content="2025-04-10" />
        </article>
      </body>
    </html>
    """
    schema, provenance = _analyze_page_metadata(html, base_url="https://example.com/rdfa-post")
    assert schema.script_count == 0
    assert "rdfa" in schema.detected_formats
    assert schema.passed is True
    assert schema.key_entities["ScholarlyArticle"] is True
    assert schema.key_entities["Person"] is True

    checks = {c.entity_type: c for c in schema.entity_checks}
    assert checks["ScholarlyArticle"].source_format == "rdfa"
    assert checks["ScholarlyArticle"].is_primary is True
    assert checks["ScholarlyArticle"].complete is True
    assert checks["Person"].is_primary is False

    assert provenance.passed is True
    assert provenance.authors == ["Dr. Emmy Noether"]
    assert provenance.publishers == ["Open Science Society"]
    assert provenance.published_date == "2025-04-10"
    assert "https://example.com/rdfa-post#paper" in provenance.entity_ids


def test_cross_format_url_and_headline_conflicts_reported():
    conflicting_html = """
    <html>
      <head>
        <title>Completely Different HTML Title</title>
        <link rel="canonical" href="https://example.com/canonical-article" />
        <meta property="og:url" content="https://example.com/different-og-url" />
        <meta property="og:title" content="Unrelated Social Headline" />
        <script type="application/ld+json">
        {
          "@context": "https://schema.org",
          "@type": "Article",
          "url": "https://example.com/jsonld-other-url",
          "headline": "Structured Data Article Heading",
          "author": {"@type": "Person", "name": "Ada"},
          "datePublished": "2025-06-01"
        }
        </script>
      </head>
    </html>
    """
    report = extract_schema(conflicting_html, base_url="https://example.com/canonical-article")
    assert any("og:url" in issue and "canonical URL" in issue for issue in report.issues)
    assert any("og:title" in issue and "<title>" in issue for issue in report.issues)
    assert any("Primary JSON-LD Article URL" in issue and "canonical URL" in issue for issue in report.issues)
    assert any("Primary JSON-LD Article URL" in issue and "og:url" in issue for issue in report.issues)
    assert any("Primary JSON-LD Article headline" in issue and "<title>" in issue for issue in report.issues)
    assert any("Primary JSON-LD Article headline" in issue and "og:title" in issue for issue in report.issues)

    # Consistent metadata (including brand suffix in <title>) should not report conflicts
    consistent_html = """
    <html>
      <head>
        <title>GEO Optimization Guide | Example Blog</title>
        <link rel="canonical" href="https://example.com/geo-guide/" />
        <meta property="og:url" content="https://example.com/geo-guide" />
        <meta property="og:title" content="GEO Optimization Guide" />
        <script type="application/ld+json">
        {
          "@context": "https://schema.org",
          "@type": "Article",
          "url": "https://example.com/geo-guide",
          "headline": "GEO Optimization Guide",
          "author": {"@type": "Person", "name": "Ada"},
          "datePublished": "2025-06-01"
        }
        </script>
      </head>
    </html>
    """
    clean_report = extract_schema(consistent_html, base_url="https://example.com/geo-guide")
    assert clean_report.passed is True
    assert not any("conflicts with" in issue for issue in clean_report.issues)


def test_malformed_jsonld_and_partial_html_attributes_handled_gracefully():
    html = """
    <html>
      <head>
        <meta property="og:title" />
        <meta name="twitter:card" content="" />
        <meta name="citation_author" />
        <script type="application/ld+json">{bad json</script>
        <script type="application/ld+json">null</script>
        <script type="application/ld+json">123</script>
      </head>
      <body>
        <div itemscope itemtype="">
          <span itemprop="">ignored</span>
        </div>
        <div vocab="not-a-url" typeof="">
          <span property="">ignored</span>
        </div>
      </body>
    </html>
    """
    schema, provenance = _analyze_page_metadata(html)
    assert schema.script_count == 3
    assert schema.invalid_script_count == 1
    assert schema.passed is False
    assert provenance.passed is False


def test_single_beautifulsoup_parse_per_page(monkeypatch):
    parse_calls = 0
    real_bs = BeautifulSoup

    def counting_bs(*args, **kwargs):
        nonlocal parse_calls
        parse_calls += 1
        return real_bs(*args, **kwargs)

    monkeypatch.setattr(auditor, "BeautifulSoup", counting_bs)

    html = """
    <html lang="en">
      <head>
        <title>Single Pass Test</title>
        <link rel="canonical" href="https://example.com/single-pass" />
        <meta property="og:title" content="Single Pass Test" />
        <meta name="citation_author" content="Jane Doe" />
        <script type="application/ld+json">
          {"@context": "https://schema.org", "@type": "Article", "headline": "Single Pass Test", "author": {"@type": "Person", "name": "Jane Doe"}, "datePublished": "2025-05-01"}
        </script>
      </head>
    </html>
    """
    schema, provenance = _analyze_page_metadata(html, base_url="https://example.com/single-pass")
    assert parse_calls == 1
    assert schema.passed is True
    assert provenance.passed is True

    # Also verify extract_page_metadata standalone parses once
    standalone = extract_page_metadata(html, base_url="https://example.com/single-pass")
    assert standalone.schema_report.passed is True

    # Also verify extract_provenance standalone picks up non-JSON-LD scholarly tags
    prov_only = extract_provenance(
        '<html lang="en"><head><link rel="canonical" href="https://example.com/p" />'
        '<meta name="citation_author" content="Dr. Sam" />'
        '<meta name="citation_publication_date" content="2025/05/01" /></head></html>',
        base_url="https://example.com/p",
    )
    assert prov_only.passed is True
    assert prov_only.authors == ["Dr. Sam"]
    assert prov_only.published_date == "2025-05-01"


def test_site_level_jsonld_entities_exempt_from_subpage_url_conflicts():
    subpage_html = """
    <html lang="en">
      <head>
        <title>Deep Dive Blog Post</title>
        <link rel="canonical" href="https://example.com/blog/deep-dive" />
        <meta property="og:url" content="https://example.com/blog/deep-dive" />
        <meta property="og:title" content="Deep Dive Blog Post" />
        <script type="application/ld+json">
          {
            "@context": "https://schema.org",
            "@graph": [
              {
                "@type": "WebSite",
                "name": "Example Site",
                "url": "https://example.com/"
              },
              {
                "@type": "Organization",
                "name": "Example Corp",
                "url": "https://example.com/"
              },
              {
                "@type": "Person",
                "name": "Jane Doe",
                "url": "https://example.com/authors/jane"
              },
              {
                "@type": "BreadcrumbList",
                "url": "https://example.com/blog",
                "itemListElement": [
                  {"@type": "ListItem", "position": 1, "name": "Blog", "item": "https://example.com/blog"}
                ]
              },
              {
                "@type": "Article",
                "headline": "Deep Dive Blog Post",
                "url": "https://example.com/blog/deep-dive",
                "author": {"@type": "Person", "name": "Jane Doe"},
                "datePublished": "2025-06-01"
              }
            ]
          }
        </script>
      </head>
    </html>
    """
    clean = extract_page_metadata(subpage_html, base_url="https://example.com/blog/deep-dive")
    assert clean.schema_report.passed is True
    assert not any("conflicts with" in issue for issue in clean.schema_report.issues)

    # A conflicting Article or Product URL on the same subpage MUST still emit a conflict
    conflicting_article_html = subpage_html.replace(
        '"url": "https://example.com/blog/deep-dive"',
        '"url": "https://example.com/blog/different-post"',
    )
    bad_article = extract_page_metadata(
        conflicting_article_html,
        base_url="https://example.com/blog/deep-dive",
    )
    assert any(
        "Primary JSON-LD Article URL" in issue and "conflicts with canonical URL" in issue
        for issue in bad_article.schema_report.issues
    )
    assert any(
        "Primary JSON-LD Article URL" in issue and "conflicts with og:url" in issue
        for issue in bad_article.schema_report.issues
    )

    conflicting_product_html = """
    <html lang="en">
      <head>
        <title>Widget Pro</title>
        <link rel="canonical" href="https://example.com/products/widget-pro" />
        <script type="application/ld+json">
          {
            "@context": "https://schema.org",
            "@type": "Product",
            "name": "Widget Pro",
            "url": "https://example.com/products/old-widget",
            "offers": {"@type": "Offer", "price": "19.99", "priceCurrency": "USD"}
          }
        </script>
      </head>
    </html>
    """
    bad_product = extract_page_metadata(
        conflicting_product_html,
        base_url="https://example.com/products/widget-pro",
    )
    assert any(
        "Primary JSON-LD Product URL" in issue and "conflicts with canonical URL" in issue
        for issue in bad_product.schema_report.issues
    )


def test_extract_page_metadata_http_link_canonical_and_duplicate_conflict():
    # Header-only canonical used for og:url conflict detection
    html_no_canonical = """
    <html lang="en">
      <head>
        <title>Header Canonical Page</title>
        <meta property="og:url" content="https://example.com/wrong-og-url" />
        <script type="application/ld+json">
          {
            "@context": "https://schema.org",
            "@type": "Article",
            "headline": "Header Canonical Page",
            "author": {"@type": "Person", "name": "Ada"},
            "datePublished": "2025-06-01"
          }
        </script>
      </head>
    </html>
    """
    extracted = extract_page_metadata(
        html_no_canonical,
        base_url="https://example.com/header-page",
        headers={"Link": '</header-page>; rel="canonical"'},
    )
    assert any(
        "og:url" in issue and "https://example.com/header-page" in issue
        for issue in extracted.schema_report.issues
    )

    # Duplicate conflicting HTML canonicals emit a conflict issue
    dup_html = """
    <html lang="en">
      <head>
        <link rel="canonical" href="https://example.com/a" />
        <link rel="canonical" href="https://example.com/b" />
      </head>
    </html>
    """
    dup_extracted = extract_page_metadata(dup_html, base_url="https://example.com/a")
    assert any("conflicting canonical" in issue.lower() for issue in dup_extracted.schema_report.issues)


def test_schema_report_validates_media_entities_in_jsonld_and_microdata():
    for media_type in ("ImageObject", "VideoObject", "AudioObject", "MediaObject"):
        assert media_type in KEY_ENTITIES

    complete_video_html = """
    <html>
      <head>
        <title>GEO Video Tutorial</title>
        <script type="application/ld+json">
        {
          "@context": "https://schema.org",
          "@type": "VideoObject",
          "name": "GEO Video Tutorial",
          "contentUrl": "https://cdn.example.com/geo-tutorial.mp4",
          "transcript": "Welcome to our GEO audit tutorial."
        }
        </script>
      </head>
    </html>
    """
    video_report = extract_schema(complete_video_html, base_url="https://example.com/tutorial")
    assert video_report.passed is True
    assert video_report.key_entities["VideoObject"] is True
    checks = {c.entity_type: c for c in video_report.entity_checks}
    assert checks["VideoObject"].complete is True
    assert checks["VideoObject"].missing_properties == []

    incomplete_media_html = """
    <html>
      <head>
        <script type="application/ld+json">
        {
          "@context": "https://schema.org",
          "@graph": [
            {"@type": "ImageObject", "caption": "Missing contentUrl"},
            {"@type": "AudioObject", "name": "Podcast Episode"},
            {"@type": "MediaObject", "name": "Raw Asset"}
          ]
        }
        </script>
      </head>
    </html>
    """
    incomplete_report = extract_schema(incomplete_media_html)
    assert incomplete_report.passed is False
    assert incomplete_report.key_entities["ImageObject"] is True
    assert incomplete_report.key_entities["AudioObject"] is True
    assert incomplete_report.key_entities["MediaObject"] is True
    inc_checks = {c.entity_type: c for c in incomplete_report.entity_checks}
    assert inc_checks["ImageObject"].complete is False
    assert inc_checks["ImageObject"].missing_properties == ["contentUrl"]
    assert inc_checks["AudioObject"].complete is False
    assert inc_checks["AudioObject"].missing_properties == ["contentUrl"]
    assert inc_checks["MediaObject"].complete is False
    assert inc_checks["MediaObject"].missing_properties == ["contentUrl"]

    microdata_image_html = """
    <html>
      <body>
        <div itemscope itemtype="https://schema.org/ImageObject">
          <meta itemprop="contentUrl" content="https://cdn.example.com/diagram.png" />
          <span itemprop="caption">System architecture diagram</span>
        </div>
      </body>
    </html>
    """
    microdata_report = extract_schema(microdata_image_html, base_url="https://example.com/diagram")
    assert microdata_report.passed is True
    assert microdata_report.key_entities["ImageObject"] is True
    md_checks = {c.entity_type: c for c in microdata_report.entity_checks}
    assert md_checks["ImageObject"].source_format == "microdata"
    assert md_checks["ImageObject"].complete is True


def test_boilerplate_entities_do_not_mask_incomplete_primary_article_and_plain_string_author():
    html = """
    <html>
      <head>
        <script type="application/ld+json">
        {
          "@context": "https://schema.org",
          "@graph": [
            {
              "@type": "WebSite",
              "name": "Example Site",
              "url": "https://example.com/"
            },
            {
              "@type": "Article",
              "headline": "Incomplete Post",
              "author": "Jane Doe"
            }
          ]
        }
        </script>
      </head>
    </html>
    """
    report = extract_schema(html, base_url="https://example.com/post")
    assert report.passed is False
    assert report.has_entity_links is False

    # Unresolved local @id stub also evaluates to has_entity_links == False
    unresolved_stub_html = """
    <html>
      <head>
        <script type="application/ld+json">
        {
          "@context": "https://schema.org",
          "@type": "Article",
          "headline": "Stub Author",
          "author": {"@id": "#author"},
          "datePublished": "2025-05-01"
        }
        </script>
      </head>
    </html>
    """
    stub_report = extract_schema(unresolved_stub_html, base_url="https://example.com/stub")
    assert stub_report.passed is False
    assert stub_report.has_entity_links is False

    # Homepage legitimately containing only complete WebSite + Organization still passes
    homepage_html = """
    <html>
      <head>
        <script type="application/ld+json">
        {
          "@context": "https://schema.org",
          "@graph": [
            {
              "@type": "WebSite",
              "name": "Example Site",
              "url": "https://example.com/"
            },
            {
              "@type": "Organization",
              "name": "Example Inc",
              "url": "https://example.com/"
            }
          ]
        }
        </script>
      </head>
    </html>
    """
    homepage_report = extract_schema(homepage_html, base_url="https://example.com/")
    assert homepage_report.passed is True


def test_same_as_authority_classification_and_malformed_or_self_referential():
    html = """
    <html lang="en">
      <head>
        <link rel="canonical" href="https://example.com/about" />
        <script type="application/ld+json">
        {
          "@context": "https://schema.org",
          "@type": "Organization",
          "name": "Acme Research",
          "url": "https://example.com/",
          "sameAs": [
            "https://www.wikidata.org/wiki/Q42",
            "https://en.wikipedia.org/wiki/Acme_Research",
            "https://dbpedia.org/resource/Acme_Research",
            "https://orcid.org/0000-0002-1825-0097",
            "https://isni.org/isni/000000012146438X",
            "https://viaf.org/viaf/123456",
            "https://www.linkedin.com/company/acme-research",
            "https://github.com/acme-research",
            "https://www.crunchbase.com/organization/acme-research",
            "https://example.com/about",
            "not-a-valid-url",
            "#fragment-only"
          ]
        }
        </script>
      </head>
    </html>
    """
    schema, provenance = _analyze_page_metadata(html, base_url="https://example.com/about")
    assert schema.passed is True
    expected_authorities = [
        "wikidata",
        "wikipedia",
        "dbpedia",
        "orcid",
        "isni",
        "viaf",
        "linkedin",
        "github",
        "crunchbase",
    ]
    assert schema.same_as_authorities == expected_authorities
    assert provenance.same_as_authorities == expected_authorities
    assert len(schema.authoritative_same_as) == 9
    assert len(provenance.authoritative_same_as) == 9
    assert "https://example.com/about" not in schema.authoritative_same_as

    self_links = [link for link in provenance.same_as_links if link.is_self_referential]
    assert len(self_links) == 1
    assert self_links[0].url == "https://example.com/about"
    assert any(f.code == "same_as_self_referential" for f in provenance.findings)

    malformed_links = [link for link in provenance.same_as_links if not link.valid]
    assert {link.url for link in malformed_links} == {"not-a-valid-url", "#fragment-only"}
    assert sum(1 for f in provenance.findings if f.code == "same_as_malformed") == 2


def test_primary_entity_topics_and_identifiers_extraction():
    html = """
    <html lang="en">
      <head>
        <link rel="canonical" href="https://example.com/ai-paper" />
        <script type="application/ld+json">
        {
          "@context": "https://schema.org",
          "@type": "ScholarlyArticle",
          "headline": "Knowledge Graph Grounding",
          "author": {
            "@type": "Person",
            "name": "Ada Lovelace",
            "url": "https://example.com/authors/ada"
          },
          "datePublished": "2025-05-01",
          "identifier": [
            "https://doi.org/10.1000/kg-grounding",
            {"@type": "PropertyValue", "propertyID": "arXiv", "value": "2505.00001"}
          ],
          "about": {"@id": "https://example.com/#topic-kg"},
          "mentions": [
            {
              "@type": "Thing",
              "name": "JSON-LD",
              "sameAs": "https://en.wikipedia.org/wiki/JSON-LD"
            }
          ],
          "knowsAbout": ["Semantic Web", "https://www.wikidata.org/wiki/Q54837"]
        }
        </script>
        <script type="application/ld+json">
        {
          "@context": "https://schema.org",
          "@type": "Thing",
          "@id": "https://example.com/#topic-kg",
          "name": "Knowledge Graph",
          "sameAs": "https://www.wikidata.org/wiki/Q33002955"
        }
        </script>
      </head>
    </html>
    """
    schema, provenance = _analyze_page_metadata(html, base_url="https://example.com/ai-paper")
    assert schema.passed is True
    assert schema.entity_identifiers == [
        "https://doi.org/10.1000/kg-grounding",
        "arXiv:2505.00001",
    ]
    assert provenance.entity_identifiers == schema.entity_identifiers

    topics_by_rel = {(t.relation, t.name or t.url): t for t in schema.topic_entities}
    assert ("about", "Knowledge Graph") in topics_by_rel
    assert topics_by_rel[("about", "Knowledge Graph")].grounded is True
    assert topics_by_rel[("about", "Knowledge Graph")].same_as == [
        "https://www.wikidata.org/wiki/Q33002955"
    ]
    assert ("mentions", "JSON-LD") in topics_by_rel
    assert topics_by_rel[("mentions", "JSON-LD")].grounded is True
    assert ("knowsAbout", "Semantic Web") in topics_by_rel
    assert topics_by_rel[("knowsAbout", "Semantic Web")].grounded is False
    assert ("knowsAbout", "https://www.wikidata.org/wiki/Q54837") in topics_by_rel
    assert topics_by_rel[("knowsAbout", "https://www.wikidata.org/wiki/Q54837")].grounded is True
    assert provenance.topic_entities == schema.topic_entities



