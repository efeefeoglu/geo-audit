from app.content_structure import analyze_content_structure


def test_semantic_page_passes_with_landmarks_headings_and_patterns():
    html = """
    <!doctype html>
    <html>
      <head>
        <title>Ignored head title</title>
        <meta name="description" content="Geo Audit technical documentation for AI retrievers.">
      </head>
      <body>
        <header><nav><a href="/">Home</a></nav></header>
        <main>
          <article>
            <h1>Geo Audit Documentation</h1>
            <p>
              Clear documentation helps AI systems parse and cite technical content reliably.
              Providing structured landmarks, semantic lists, tabular comparisons, and concise
              explanatory text ensures deterministic chunking without boilerplate noise.
            </p>
            <section>
              <h2 id="key-checks">Key Checks</h2>
              <ul>
                <li>Crawler rules</li>
                <li>LLM guidance</li>
              </ul>
              <ol>
                <li>Fetch raw HTML</li>
                <li>Parse landmarks</li>
              </ol>
              <dl>
                <dt>GEO</dt>
                <dd>Generative Engine Optimization</dd>
              </dl>
              <table>
                <thead><tr><th>Metric</th><th>Target</th></tr></thead>
                <tbody><tr><td>Density</td><td>High</td></tr></tbody>
              </table>
              <details>
                <summary>Does this need a browser?</summary>
                <p>No, it parses raw HTML deterministically.</p>
              </details>
            </section>
          </article>
        </main>
        <aside>Related links</aside>
        <footer>Copyright</footer>
      </body>
    </html>
    """
    report = analyze_content_structure(html)

    assert report.passed is True
    assert report.issues == []
    assert report.has_primary_landmark is True
    assert report.landmarks == {
        "main": 1,
        "article": 1,
        "section": 1,
        "header": 1,
        "nav": 1,
        "footer": 1,
        "aside": 1,
    }
    assert report.h1_count == 1
    assert report.heading_counts["h1"] == 1
    assert report.heading_counts["h2"] == 1
    assert report.skipped_heading_levels == []
    assert report.heading_hierarchy_valid is True
    assert report.list_count == 3
    assert report.data_table_count == 1
    assert report.faq_count == 1
    assert report.content_density > 0.7
    assert report.main_content_word_count <= report.total_word_count
    assert report.has_title is True
    assert report.has_meta_description is True
    assert report.oversized_paragraph_count == 0
    assert report.blockquote_count == 0
    assert report.cite_count == 0


def test_unsemantic_div_only_page_fails():
    html = """
    <html>
      <body>
        <div class="wrapper">
          <div class="title">Welcome to our site</div>
          <div class="body">Lots of plain text inside generic div containers without semantic tags.</div>
        </div>
      </body>
    </html>
    """
    report = analyze_content_structure(html)

    assert report.passed is False
    assert report.has_primary_landmark is False
    assert report.h1_count == 0
    assert report.heading_hierarchy_valid is False
    assert any("landmark" in issue.lower() for issue in report.issues)
    assert any("<h1>" in issue for issue in report.issues)


def test_skipped_heading_levels_and_multiple_h1s_are_flagged():
    html = """
    <body>
      <main>
        <h1>Primary Title</h1>
        <h3>Skipped H2</h3>
        <h2>Back to H2</h2>
        <h4>Skipped H3</h4>
        <h1>Second H1</h1>
        <p>Enough main content words so density is not the failure reason here.</p>
      </main>
    </body>
    """
    report = analyze_content_structure(html)

    assert report.passed is False
    assert report.h1_count == 2
    assert report.skipped_heading_levels == ["h1 -> h3", "h2 -> h4"]
    assert report.heading_hierarchy_valid is False
    assert any("2 <h1>" in issue for issue in report.issues)
    assert any("h1 -> h3" in issue and "h2 -> h4" in issue for issue in report.issues)


def test_citation_patterns_distinguish_layout_tables_and_summaryless_details():
    filler = " ".join(f"detail{i}" for i in range(45))
    html = f"""
    <html>
      <head>
        <title>Patterns</title>
        <meta name="description" content="Structured table and FAQ patterns.">
      </head>
      <body>
        <main>
          <h1>Patterns</h1>
          <p>{filler}</p>
          <table><tr><td>Layout cell</td></tr></table>
          <table><tr><th>Header cell</th></tr><tr><td>Value</td></tr></table>
          <details><p>Missing summary</p></details>
          <details><summary>Question?</summary><p>Answer.</p></details>
        </main>
      </body>
    </html>
    """
    report = analyze_content_structure(html)

    assert report.total_table_count == 2
    assert report.data_table_count == 1
    assert report.headerless_table_count == 1
    assert report.faq_count == 1
    assert any(f.code == "headerless_table" and f.severity == "warning" for f in report.findings)
    assert report.passed is True


def test_content_density_flags_boilerplate_heavy_page_and_ignores_scripts():
    boilerplate = " ".join(f"menu{i}" for i in range(40))
    html = f"""
    <body>
      <header><nav>{boilerplate}</nav></header>
      <main>
        <h1>Title</h1>
        <p>Short body.</p>
        <script>var ignored = "one two three four five six seven eight nine ten";</script>
        <style>.ignored {{ content: "one two three four"; }}</style>
      </main>
      <footer>{boilerplate}</footer>
    </body>
    """
    report = analyze_content_structure(html)

    assert report.main_content_word_count == 3
    assert report.total_word_count == 83
    assert report.content_density == round(3 / 83, 3)
    assert report.passed is False
    assert any("density" in issue.lower() for issue in report.issues)


def test_content_density_fallback_without_main_or_article_excludes_boilerplate():
    html = """
    <body>
      <header>Site Header Navigation Links</header>
      <div>
        <h1>Article Title</h1>
        <p>Main body paragraph with meaningful words.</p>
      </div>
      <footer>Footer copyright text</footer>
    </body>
    """
    report = analyze_content_structure(html)

    assert report.has_primary_landmark is False
    assert report.main_content_word_count == 8
    assert report.total_word_count == 15
    assert report.content_density == round(8 / 15, 3)


def test_empty_and_malformed_html_handled_safely():
    empty_report = analyze_content_structure("")
    assert empty_report.passed is False
    assert empty_report.total_word_count == 0
    assert empty_report.content_density == 0.0
    assert any("no readable body text" in issue.lower() for issue in empty_report.issues)

    head_only_report = analyze_content_structure("<html><head><title>Only Head</title></head></html>")
    assert head_only_report.total_word_count == 0
    assert head_only_report.passed is False

    malformed_body = " ".join(f"word{i}" for i in range(55))
    malformed_report = analyze_content_structure(
        "<head><title>Malformed</title><meta name='description' content='Still parses'></head>"
        f"<body><main><h1>Unclosed heading<p>{malformed_body}<div>broken"
    )
    assert malformed_report.has_primary_landmark is True
    assert malformed_report.h1_count == 1
    assert malformed_report.total_word_count > 0
    assert malformed_report.passed is True


def test_svg_hidden_and_aria_hidden_elements_excluded_from_structure_and_words():
    html = """
    <html>
      <head>
        <title>Clean Page</title>
        <meta name="description" content="Valid page with decorative SVG and hidden modal.">
      </head>
      <body>
        <main>
          <h1>Visible Title <svg><title>Icon Title</title><text>SVG Words</text></svg></h1>
          <p>
            Visible paragraph text.
            <span hidden>Hidden modal text with many extra words</span>
            <span aria-hidden="true">Decorative aria hidden words</span>
          </p>
          <div hidden>
            <h2>Hidden Heading</h2>
            <h4>Skipped Hidden Heading</h4>
            <ul><li>Hidden list item</li></ul>
            <img src="hidden.png">
          </div>
          <div aria-hidden="true">
            <ul><li>Aria hidden list item</li></ul>
            <img src="aria-hidden.png">
          </div>
        </main>
      </body>
    </html>
    """
    report = analyze_content_structure(html)

    assert report.passed is False
    assert [f.code for f in report.findings] == ["thin_primary_content"]
    assert report.h1_count == 1
    assert report.heading_counts["h2"] == 0
    assert report.heading_counts["h4"] == 0
    assert report.skipped_heading_levels == []
    assert report.list_count == 0
    assert report.image_count == 0
    assert report.total_word_count == 5
    assert report.main_content_word_count == 5
    assert report.max_paragraph_word_count == 3


def test_boilerplate_lists_and_footer_headings_do_not_distort_primary_checks():
    html = """
    <html>
      <head>
        <title>Docs Guide</title>
        <meta name="description" content="Primary content scoped checks.">
      </head>
      <body>
        <header>
          <nav>
            <ul><li><a href="/">Home</a></li><li><a href="/docs">Docs</a></li></ul>
          </nav>
        </header>
        <main>
          <h1>Guide Title</h1>
          <h2 id="section-one">Section One</h2>
          <p>
            Clear primary content explaining how retrieval chunking works across semantic
            documents, ensuring that boilerplate navigation lists and footer headings outside
            the primary landmark never distort primary word counts, heading hierarchies, or
            structural diagnostics for AI answer engines and deterministic crawlers when
            evaluating real documentation pages.
          </p>
          <ul><li>Primary list item</li></ul>
        </main>
        <footer>
          <h5>Footer Heading That Would Skip Levels</h5>
          <ul><li>Footer link</li></ul>
        </footer>
      </body>
    </html>
    """
    report = analyze_content_structure(html)

    assert report.passed is True
    assert report.issues == []
    assert report.list_count == 1
    assert report.h1_count == 1
    assert report.heading_counts["h5"] == 0
    assert report.skipped_heading_levels == []
    assert report.heading_hierarchy_valid is True


def test_empty_headings_do_not_satisfy_h1_requirement():
    html = """
    <html>
      <head>
        <title>Empty Heading Test</title>
        <meta name="description" content="Testing empty heading filtering.">
      </head>
      <body>
        <main>
          <h1>   </h1>
          <h1><svg><title>Logo</title></svg><span aria-hidden="true">Brand</span></h1>
          <h1><span hidden>Secret</span></h1>
          <p>Body text with no visible main heading.</p>
        </main>
      </body>
    </html>
    """
    report = analyze_content_structure(html)

    assert report.passed is False
    assert report.h1_count == 0
    assert report.heading_hierarchy_valid is False
    assert any("<h1>" in issue for issue in report.issues)


def test_chunkability_flags_oversized_paragraphs_and_high_words_per_heading():
    long_paragraph = " ".join(f"word{i}" for i in range(170))
    medium_paragraph = " ".join(f"term{i}" for i in range(140))
    html = f"""
    <html>
      <head>
        <title>Long Wall of Text</title>
        <meta name="description" content="Testing RAG chunkability checks.">
      </head>
      <body>
        <main>
          <h1>Long Article</h1>
          <p>{long_paragraph}</p>
          <p>{medium_paragraph}</p>
        </main>
      </body>
    </html>
    """
    report = analyze_content_structure(html)

    assert report.passed is False
    assert report.paragraph_count == 2
    assert report.max_paragraph_word_count == 170
    assert report.oversized_paragraph_count == 1
    assert report.words_per_heading == 312.0
    assert any("oversized paragraph" in issue.lower() for issue in report.issues)
    assert any("words-per-heading" in issue.lower() for issue in report.issues)


def test_short_pages_skip_words_per_heading_failure_check():
    body_text = " ".join(f"word{i}" for i in range(120))
    html = f"""
    <html>
      <head>
        <title>Concise Landing Page</title>
        <meta name="description" content="Short landing page under 300 words.">
      </head>
      <body>
        <main>
          <h1>Concise Product</h1>
          <p>{body_text}</p>
        </main>
      </body>
    </html>
    """
    report = analyze_content_structure(html)

    assert report.passed is True
    assert report.issues == []
    assert report.main_content_word_count == 122
    assert report.words_per_heading == 122.0


def test_metadata_image_alt_coverage_and_citation_metrics():
    html = """
    <html>
      <head>
        <title>   </title>
        <meta name="description" content="   ">
      </head>
      <body>
        <header><img src="logo-without-alt.png"></header>
        <main>
          <h1>Research Summary</h1>
          <p>Findings from our benchmark study.</p>
          <img src="chart.png" alt="Benchmark latency chart">
          <img src="diagram.png">
          <img src="empty-alt.png" alt="   ">
          <img src="divider.png" role="presentation">
          <img src="spacer.png" role="none">
          <blockquote>
            <p>Deterministic chunking improves citation accuracy.</p>
            <cite>GEO Research Paper</cite>
          </blockquote>
        </main>
      </body>
    </html>
    """
    report = analyze_content_structure(html)

    assert report.passed is False
    assert report.has_title is False
    assert report.has_meta_description is False
    assert report.image_count == 3
    assert report.images_with_alt_count == 1
    assert report.image_alt_coverage == round(1 / 3, 3)
    assert report.blockquote_count == 1
    assert report.cite_count == 1
    assert any("<title>" in issue for issue in report.issues)
    assert any('meta name="description"' in issue for issue in report.issues)
    assert any("2 of 3 primary-content image(s)" in issue for issue in report.issues)


def test_weighted_rag_scorecard_reaches_100_with_full_signals():
    from app.content_structure import SCORECARD_WEIGHTS

    assert sum(SCORECARD_WEIGHTS.values()) == 100

    body_words = " ".join(f"chunk{i}" for i in range(50))
    html = f"""
    <html>
      <head>
        <title>Complete RAG Article</title>
        <meta name="description" content="Complete semantic article with citations and alt text.">
      </head>
      <body>
        <main>
          <h1>Complete RAG Article</h1>
          <p>Well-structured primary text designed for clean deterministic retrieval chunks. {body_words}</p>
          <ul><li>Semantic landmarks</li><li>Structured tables</li></ul>
          <table>
            <caption>Benchmark Metrics</caption>
            <thead><tr><th>Metric</th><th>Value</th></tr></thead>
            <tbody><tr><td>Recall</td><td>99%</td></tr></tbody>
          </table>
          <img src="architecture.png" alt="Unified DOM pipeline diagram">
          <blockquote>
            <p>Normalized DOM snapshots keep retrieval diagnostics consistent.</p>
            <cite>Geo Audit Specification</cite>
          </blockquote>
        </main>
      </body>
    </html>
    """
    report = analyze_content_structure(html)

    assert report.passed is True
    assert report.chunkability_score == 100
    assert report.score_breakdown == {
        "semantic_structure": 40,
        "chunkability": 30,
        "page_metadata": 15,
        "citation_media": 15,
    }
    assert report.findings == []
    assert report.issues == []


def test_borderline_single_oversized_paragraph_warns_without_failing_strong_article():
    borderline_paragraph = " ".join(f"word{i}" for i in range(170))
    short_paragraph = " ".join(f"summary{i}" for i in range(40))
    html = f"""
    <html>
      <head>
        <title>Long-Form Technical Article</title>
        <meta name="description" content="Technical deep dive with good section headings.">
      </head>
      <body>
        <main>
          <h1>Technical Deep Dive</h1>
          <p>{borderline_paragraph}</p>
          <h2 id="key-takeaways">Key Takeaways</h2>
          <p>{short_paragraph}</p>
        </main>
      </body>
    </html>
    """
    report = analyze_content_structure(html)

    assert report.passed is True
    assert report.chunkability_score == 85
    assert len(report.findings) == 1
    assert report.findings[0].code == "oversized_paragraphs"
    assert report.findings[0].severity == "warning"


def test_missing_title_and_empty_raw_main_are_classified_as_errors():
    html = """
    <html>
      <body>
        <header><nav>Home Docs Pricing About Contact</nav></header>
        <main></main>
        <footer>Copyright 2026</footer>
      </body>
    </html>
    """
    report = analyze_content_structure(html)

    assert report.passed is False
    by_code = {finding.code: finding for finding in report.findings}
    assert by_code["missing_title"].severity == "error"
    assert by_code["empty_primary_content"].severity == "error"
    assert by_code["missing_h1"].severity == "error"
    assert by_code["missing_meta_description"].severity == "warning"


def test_settings_env_vars_override_chunkability_thresholds(monkeypatch):
    from app.config import Settings

    monkeypatch.setenv("GEO_AUDIT_MAX_PARAGRAPH_WORDS", "50")
    monkeypatch.setenv("GEO_AUDIT_MIN_CONTENT_STRUCTURE_SCORE", "95")
    custom_settings = Settings()

    paragraph = " ".join(f"word{i}" for i in range(60))
    html = f"""
    <html>
      <head>
        <title>Custom Threshold Page</title>
        <meta name="description" content="Testing GEO_AUDIT_* threshold overrides.">
      </head>
      <body>
        <main>
          <h1>Custom Threshold Page</h1>
          <p>{paragraph}</p>
        </main>
      </body>
    </html>
    """
    default_report = analyze_content_structure(html)
    strict_report = analyze_content_structure(html, config=custom_settings)

    assert default_report.passed is True
    assert default_report.oversized_paragraph_count == 0
    assert strict_report.oversized_paragraph_count == 1
    assert strict_report.passed is False
    assert any(f.code == "oversized_paragraphs" and f.severity == "warning" for f in strict_report.findings)


def test_decorative_empty_alt_excluded_while_missing_alt_flagged():
    html = """
    <html>
      <head>
        <title>Decorative Images Test</title>
        <meta name="description" content="Tests WHATWG alt='' decorative handling.">
      </head>
      <body>
        <main>
          <h1>Decorative Images</h1>
          <p>Purely decorative icons use empty alt attributes.</p>
          <img src="icon.png" alt="">
          <img src="divider.png" alt="">
        </main>
      </body>
    </html>
    """
    decorative_only = analyze_content_structure(html)
    assert decorative_only.image_count == 0
    assert decorative_only.images_with_alt_count == 0
    assert decorative_only.image_alt_coverage is None
    assert not any(f.code == "missing_image_alt" for f in decorative_only.findings)
    assert decorative_only.score_breakdown["citation_media"] == 10

    missing_alt_html = html.replace(
        '<img src="divider.png" alt="">',
        '<img src="chart.png">',
    )
    with_missing = analyze_content_structure(missing_alt_html)
    assert with_missing.image_count == 1
    assert with_missing.images_with_alt_count == 0
    assert with_missing.image_alt_coverage == 0.0
    assert any(f.code == "missing_image_alt" for f in with_missing.findings)
    assert with_missing.score_breakdown["citation_media"] == 0


def test_unlabeled_svg_uncaptioned_media_and_fallback_free_canvas_reduce_score():
    for media_markup, expected_code in (
        ('<svg viewBox="0 0 100 100"><rect width="100" height="100" /></svg>', "unlabeled_svg"),
        ('<video src="demo.mp4" controls></video>', "uncaptioned_video"),
        ('<audio src="podcast.mp3" controls></audio>', "uncaptioned_audio"),
        ('<canvas id="revenue-chart" width="400" height="200"></canvas>', "missing_canvas_fallback"),
    ):
        html = f"""
        <html>
          <head>
            <title>Media Gap Test</title>
            <meta name="description" content="Verifies non-image media parseability scoring.">
          </head>
          <body>
            <main>
              <h1>Media Gap</h1>
              <p>Zero img tags on this page, only rich non-text media.</p>
              {media_markup}
            </main>
          </body>
        </html>
        """
        report = analyze_content_structure(html)
        assert report.image_count == 0
        assert report.score_breakdown["citation_media"] == 0
        codes = {f.code for f in report.findings}
        assert expected_code in codes


def test_accessible_multimodal_elements_figures_lazy_images_and_code_blocks():
    html = """
    <html>
      <head>
        <title>Technical Docs</title>
        <meta name="description" content="Docs with accessible SVG, captioned media, canvas, figures, and code.">
      </head>
      <body>
        <main>
          <h1>Technical Documentation</h1>
          <p>
            All diagrams and media include machine-readable alternatives so retrieval systems
            and assistive technologies can ground claims accurately from inline vector graphics,
            captioned audio and video tracks, canvas fallbacks, and annotated code examples.
          </p>
          <figure>
            <svg><title>System Architecture</title><rect width="10" height="10" /></svg>
            <figcaption>Figure 1: System architecture overview.</figcaption>
          </figure>
          <figure>
            <svg aria-label="Sequence flow"><path d="M0 0" /></svg>
          </figure>
          <svg role="img"><path d="M0 0" /></svg>
          <svg role="presentation"><path d="M0 0" /></svg>
          <video src="tutorial.mp4">
            <track kind="captions" src="tutorial-en.vtt" srclang="en">
          </video>
          <audio src="episode.mp3">
            <track kind="subtitles" src="episode-en.vtt" srclang="en">
          </audio>
          <canvas aria-label="Latency histogram">Fallback latency table text</canvas>
          <pre><code class="language-python">print("hello")</code></pre>
          <pre><code>plain snippet without language class</code></pre>
          <blockquote>
            <p>Accessible media improves AI citation fidelity.</p>
            <cite>GEO Spec</cite>
          </blockquote>
        </main>
      </body>
    </html>
    """
    report = analyze_content_structure(html)
    assert report.passed is True
    assert report.svg_count == 3
    assert report.accessible_svg_count == 3
    assert report.svg_accessibility_coverage == 1.0
    assert report.video_count == 1
    assert report.captioned_video_count == 1
    assert report.audio_count == 1
    assert report.captioned_audio_count == 1
    assert report.canvas_count == 1
    assert report.accessible_canvas_count == 1
    assert report.figure_count == 2
    assert report.figures_with_caption_count == 1
    assert report.lazy_image_placeholder_count == 0
    assert report.code_block_count == 2
    assert report.code_blocks_with_language_count == 1
    assert report.score_breakdown["citation_media"] == 15
    assert report.findings == []


def test_lazy_image_placeholder_without_src_or_srcset_flagged_and_withholds_full_credit():
    html = """
    <html>
      <head>
        <title>Dashboard</title>
        <meta name="description" content="Dashboard with lazy-loaded image placeholder.">
      </head>
      <body>
        <main>
          <h1>Metrics Dashboard</h1>
          <p>Client-side lazy images without src are invisible to non-rendering fetchers.</p>
          <img data-src="/charts/q4.png" alt="Q4 revenue chart">
          <img src="/charts/q3.png" data-src="/charts/q3-hd.png" alt="Q3 revenue chart">
        </main>
      </body>
    </html>
    """
    report = analyze_content_structure(html)
    assert report.image_count == 2
    assert report.images_with_alt_count == 2
    assert report.lazy_image_placeholder_count == 1
    assert any(f.code == "lazy_image_placeholder" for f in report.findings)
    assert report.score_breakdown["citation_media"] == 5


def test_data_nosnippet_emits_warning_or_error_for_primary_content_and_ignores_boilerplate():
    substantive_body = " ".join(f"quotable{i}" for i in range(50))
    boilerplate_only_html = f"""
    <html>
      <head>
        <title>Article Title</title>
        <meta name="description" content="Clean article with boilerplate data-nosnippet.">
      </head>
      <body>
        <main>
          <h1>Article Title</h1>
          <p>Primary content words remain fully quotable for AI answer engines. {substantive_body}</p>
        </main>
        <footer data-nosnippet>Cookie notice and legal links</footer>
      </body>
    </html>
    """
    boilerplate_report = analyze_content_structure(boilerplate_only_html)
    assert boilerplate_report.passed is True
    assert boilerplate_report.data_nosnippet_count == 1
    assert boilerplate_report.data_nosnippet_word_count == 0
    assert boilerplate_report.data_nosnippet_word_ratio == 0.0
    assert not any("nosnippet" in f.code for f in boilerplate_report.findings)

    partial_html = f"""
    <html>
      <head>
        <title>Article Title</title>
        <meta name="description" content="Article with partial primary data-nosnippet.">
      </head>
      <body>
        <main>
          <h1>Article Title</h1>
          <p>This primary paragraph has plenty of visible quotable words for search engines. {substantive_body}</p>
          <div data-nosnippet><p>Four hidden snippet words.</p></div>
        </main>
      </body>
    </html>
    """
    partial_report = analyze_content_structure(partial_html)
    assert partial_report.passed is True
    assert partial_report.data_nosnippet_count == 1
    assert partial_report.data_nosnippet_word_count == 4
    assert 0.0 < partial_report.data_nosnippet_word_ratio < 0.5
    warning_findings = [f for f in partial_report.findings if f.code == "data_nosnippet_hides_primary_content"]
    assert len(warning_findings) == 1
    assert warning_findings[0].severity == "warning"

    blocked_html = """
    <html>
      <head>
        <title>Article Title</title>
        <meta name="description" content="Article with majority primary data-nosnippet.">
      </head>
      <body>
        <main>
          <h1>Article Title</h1>
          <section data-nosnippet>
            <p>Most of the primary article content is wrapped in data-nosnippet so answer engines cannot quote it.</p>
          </section>
        </main>
      </body>
    </html>
    """
    blocked_report = analyze_content_structure(blocked_html)
    assert blocked_report.passed is False
    assert blocked_report.data_nosnippet_count == 1
    assert blocked_report.data_nosnippet_word_count == 16
    assert blocked_report.data_nosnippet_word_ratio >= 0.5
    error_findings = [f for f in blocked_report.findings if f.code == "data_nosnippet_blocks_primary_content"]
    assert len(error_findings) == 1
    assert error_findings[0].severity == "error"


def test_iframe_counts_and_warning_when_primary_content_is_missing_or_sparse():
    empty_primary_html = """
    <html>
      <head>
        <title>Embedded App</title>
        <meta name="description" content="Page wrapping main document in an iframe.">
      </head>
      <body>
        <main>
          <iframe src="https://embed.example/article"></iframe>
        </main>
      </body>
    </html>
    """
    empty_report = analyze_content_structure(empty_primary_html)
    assert empty_report.iframe_count == 1
    assert empty_report.primary_iframe_count == 1
    iframe_findings = [f for f in empty_report.findings if f.code == "iframe_content_trap"]
    assert len(iframe_findings) == 1
    assert iframe_findings[0].severity == "warning"
    assert "no readable primary text" in iframe_findings[0].message.lower()

    sparse_primary_html = """
    <html>
      <head>
        <title>Embedded Report</title>
        <meta name="description" content="Short intro followed by embedded iframe.">
      </head>
      <body>
        <main>
          <h1>Quarterly Report</h1>
          <p>See embedded document below.</p>
          <iframe src="https://embed.example/q4"></iframe>
        </main>
      </body>
    </html>
    """
    sparse_report = analyze_content_structure(sparse_primary_html)
    assert sparse_report.iframe_count == 1
    assert sparse_report.primary_iframe_count == 1
    sparse_findings = [f for f in sparse_report.findings if f.code == "iframe_content_trap"]
    assert len(sparse_findings) == 1
    assert sparse_findings[0].severity == "warning"
    assert "sparse primary text" in sparse_findings[0].message.lower()

    rich_body = " ".join(f"word{i}" for i in range(60))
    rich_primary_html = f"""
    <html>
      <head>
        <title>Full Article</title>
        <meta name="description" content="Full article with an embedded demo iframe.">
      </head>
      <body>
        <main>
          <h1>Full Article</h1>
          <p>{rich_body}</p>
          <iframe src="https://embed.example/demo"></iframe>
          <iframe hidden src="https://embed.example/hidden"></iframe>
        </main>
      </body>
    </html>
    """
    rich_report = analyze_content_structure(rich_primary_html)
    assert rich_report.iframe_count == 1
    assert rich_report.primary_iframe_count == 1
    assert not any(f.code == "iframe_content_trap" for f in rich_report.findings)


def test_two_word_stub_page_fails_thin_content_gating():
    stub_html = """
    <html>
      <head>
        <title>Stub</title>
        <meta name="description" content="Two-word placeholder page.">
      </head>
      <body>
        <main>
          <h1>Hello</h1>
          <p>World</p>
        </main>
      </body>
    </html>
    """
    report = analyze_content_structure(stub_html)

    assert report.main_content_word_count == 2
    assert report.chunkability_score < 75
    assert report.passed is False
    assert report.score_breakdown["chunkability"] < 5
    thin_findings = [f for f in report.findings if f.code == "thin_primary_content"]
    assert len(thin_findings) == 1
    assert thin_findings[0].severity == "warning"


def test_table_semantics_audit_headerless_vs_decorative_vs_captioned_data_tables():
    body = " ".join(f"metric{i}" for i in range(60))
    base_html = f"""
    <html>
      <head>
        <title>Data Tables</title>
        <meta name="description" content="Table semantics evaluation.">
      </head>
      <body>
        <main>
          <h1>Data Tables</h1>
          <p>{body}</p>
          {{table_markup}}
        </main>
      </body>
    </html>
    """

    baseline = analyze_content_structure(base_html.format(table_markup=""))
    headerless = analyze_content_structure(
        base_html.format(
            table_markup="<table><tbody><tr><td>Cell A</td><td>Cell B</td></tr></tbody></table>"
        )
    )
    decorative_presentation = analyze_content_structure(
        base_html.format(
            table_markup='<table role="presentation"><tr><td>Layout A</td></tr></table>'
        )
    )
    decorative_none = analyze_content_structure(
        base_html.format(
            table_markup='<table role="none"><tr><td>Layout B</td></tr></table>'
        )
    )
    captioned_data = analyze_content_structure(
        base_html.format(
            table_markup=(
                "<table><caption>Quarterly Results</caption>"
                "<thead><tr><th>Quarter</th><th>Revenue</th></tr></thead>"
                "<tbody><tr><td>Q1</td><td>100</td></tr></tbody></table>"
            )
        )
    )

    assert headerless.total_table_count == 1
    assert headerless.data_table_count == 0
    assert headerless.headerless_table_count == 1
    assert headerless.tables_with_caption_count == 0
    assert any(f.code == "headerless_table" and f.severity == "warning" for f in headerless.findings)
    assert headerless.score_breakdown["semantic_structure"] < baseline.score_breakdown["semantic_structure"]

    for decorative in (decorative_presentation, decorative_none):
        assert decorative.total_table_count == 0
        assert decorative.data_table_count == 0
        assert decorative.headerless_table_count == 0
        assert not any(f.code == "headerless_table" for f in decorative.findings)
        assert decorative.score_breakdown["semantic_structure"] == baseline.score_breakdown["semantic_structure"]

    assert captioned_data.total_table_count == 1
    assert captioned_data.data_table_count == 1
    assert captioned_data.headerless_table_count == 0
    assert captioned_data.tables_with_caption_count == 1
    assert not any(f.code == "headerless_table" for f in captioned_data.findings)
    assert captioned_data.score_breakdown["semantic_structure"] > baseline.score_breakdown["semantic_structure"]


def test_external_editorial_links_and_code_blocks_earn_citation_points():
    body = " ".join(f"analysis{i}" for i in range(60))
    links_html = f"""
    <html>
      <head>
        <title>Cited Research</title>
        <meta name="description" content="Article citing external primary sources.">
      </head>
      <body>
        <main>
          <h1>Cited Research</h1>
          <p>
            {body}
            <a href="/internal-guide">Internal relative link</a>
            <a href="https://example.com/same-host">Same host link</a>
            <a href="mailto:editor@other.org">Mailto link</a>
            <a href="javascript:void(0)">JS link</a>
            <a href="https://arxiv.org/abs/2501.00001">Primary paper</a>
            <a href="https://w3.org/TR/html/" rel="noopener noreferrer">W3C spec</a>
            <a href="https://ads.example.net/offer" rel="sponsored">Sponsored</a>
            <a href="https://forum.example.org/post" rel="ugc">User post</a>
            <a href="https://untrusted.example.org/ref" rel="noopener nofollow">Nofollow ref</a>
          </p>
        </main>
      </body>
    </html>
    """

    with_url = analyze_content_structure(links_html, page_url="https://example.com/articles/research")
    assert with_url.blockquote_count == 0
    assert with_url.cite_count == 0
    assert with_url.code_block_count == 0
    assert with_url.external_citation_link_count == 2
    assert with_url.score_breakdown["citation_media"] == 15

    without_url = analyze_content_structure(links_html)
    assert without_url.external_citation_link_count == 0
    assert without_url.score_breakdown["citation_media"] == 10

    code_only_html = f"""
    <html>
      <head>
        <title>Code Tutorial</title>
        <meta name="description" content="Technical guide with code blocks only.">
      </head>
      <body>
        <main>
          <h1>Code Tutorial</h1>
          <p>{body}</p>
          <pre><code class="language-python">def greet(): return "hi"</code></pre>
        </main>
      </body>
    </html>
    """
    code_report = analyze_content_structure(code_only_html)
    assert code_report.blockquote_count == 0
    assert code_report.cite_count == 0
    assert code_report.external_citation_link_count == 0
    assert code_report.code_block_count == 1
    assert code_report.score_breakdown["citation_media"] == 13


def test_min_primary_words_env_override_controls_thin_content_gating(monkeypatch):
    from app.config import Settings

    monkeypatch.setenv("GEO_AUDIT_MIN_PRIMARY_WORDS", "100")
    strict_settings = Settings()

    body = " ".join(f"term{i}" for i in range(60))
    html = f"""
    <html>
      <head>
        <title>Medium Length Page</title>
        <meta name="description" content="Testing GEO_AUDIT_MIN_PRIMARY_WORDS override.">
      </head>
      <body>
        <main>
          <h1>Medium Length Page</h1>
          <p>{body}</p>
        </main>
      </body>
    </html>
    """

    default_report = analyze_content_structure(html)
    strict_report = analyze_content_structure(html, config=strict_settings)

    assert default_report.passed is True
    assert not any(f.code == "thin_primary_content" for f in default_report.findings)
    assert default_report.score_breakdown["chunkability"] == 30

    assert any(f.code == "thin_primary_content" and f.severity == "warning" for f in strict_report.findings)
    assert strict_report.score_breakdown["chunkability"] < 30


def test_monolithic_oversized_section_with_short_headings_lowers_chunkability_score():
    short_para = " ".join(f"alpha{i}" for i in range(60))
    monolith_paras = "\n".join(
        f"<p>{' '.join(f'token{p}_{i}' for i in range(80))}</p>" for p in range(4)
    )
    html = f"""
    <html>
      <head>
        <title>Monolithic Section Guide</title>
        <meta name="description" content="Tests per-section BPE token detection despite low global words per heading.">
      </head>
      <body>
        <main>
          <h1 id="top">Monolithic Section Guide</h1>
          <h2 id="s1">Short One</h2>
          <p>{short_para}</p>
          <h2 id="s2">Short Two</h2>
          <p>Brief summary note.</p>
          <h2 id="s3">Short Three</h2>
          <p>Another short note.</p>
          <h2 id="monolith">Giant Monolithic Section</h2>
          {monolith_paras}
        </main>
      </body>
    </html>
    """
    report = analyze_content_structure(html)

    assert report.oversized_paragraph_count == 0
    assert report.words_per_heading is not None and report.words_per_heading <= 300
    assert report.section_count == 5
    assert report.primary_bpe_token_count > 512
    assert report.max_section_bpe_tokens > 512
    assert report.avg_section_bpe_tokens is not None
    assert report.oversized_section_count == 1
    assert len(report.oversized_sections) == 1
    assert report.oversized_sections[0].heading == "Giant Monolithic Section"
    assert report.oversized_sections[0].level == 2
    assert report.oversized_sections[0].heading_id == "monolith"
    assert report.oversized_sections[0].token_count == report.max_section_bpe_tokens
    assert report.score_breakdown["chunkability"] < 30
    assert any(f.code == "oversized_section_tokens" and f.severity == "warning" for f in report.findings)


def test_code_blocks_lists_and_tables_trigger_oversized_section_tokens_with_short_paragraphs():
    code_lines = "\n".join(
        f"def compute_metric_{i}(payload, threshold={i}): return payload.get('key_{i}', 0) * threshold"
        for i in range(25)
    )
    list_items = "\n".join(
        f"<li>Structured requirement item number {i} with detailed configuration parameters.</li>"
        for i in range(25)
    )
    table_rows = "\n".join(
        f"<tr><td>field_{i}</td><td>string</td><td>Deterministic value {i}</td></tr>"
        for i in range(20)
    )
    html = f"""
    <html>
      <head>
        <title>API Reference</title>
        <meta name="description" content="Reference page with code, lists, and tables.">
      </head>
      <body>
        <main>
          <h1 id="api">API Reference</h1>
          <p>All paragraphs stay concise and well under 150 words.</p>
          <h2 id="reference">Full Payload Reference</h2>
          <p>See code, parameters, and table below.</p>
          <pre><code class="language-python">{code_lines}</code></pre>
          <ul>{list_items}</ul>
          <table>
            <thead><tr><th>Field</th><th>Type</th><th>Description</th></tr></thead>
            <tbody>{table_rows}</tbody>
          </table>
        </main>
      </body>
    </html>
    """
    report = analyze_content_structure(html)

    assert report.oversized_paragraph_count == 0
    assert report.max_paragraph_word_count < 150
    assert report.oversized_section_count == 1
    assert report.max_section_bpe_tokens > 512
    assert report.score_breakdown["chunkability"] < 30
    assert any(f.code == "oversized_section_tokens" for f in report.findings)


def test_oversized_sections_preview_list_is_capped():
    from app.config import Settings
    from app.content_structure import MAX_OVERSIZED_SECTIONS_REPORTED

    cfg = Settings(max_section_bpe_tokens=20)
    sections_html = "\n".join(
        f'<h2 id="sec-{i}">Section {i}</h2><p>' + " ".join(f"item{i}_{j}" for j in range(30)) + "</p>"
        for i in range(8)
    )
    html = f"""
    <html>
      <head>
        <title>Many Oversized Sections</title>
        <meta name="description" content="Verifies preview cap.">
      </head>
      <body>
        <main>
          <h1 id="top">Many Oversized Sections</h1>
          {sections_html}
        </main>
      </body>
    </html>
    """
    report = analyze_content_structure(html, config=cfg)

    assert report.oversized_section_count == 8
    assert len(report.oversized_sections) == MAX_OVERSIZED_SECTIONS_REPORTED


def test_heading_anchor_validation_flags_missing_empty_and_duplicate_ids():
    body = " ".join(f"guide{i}" for i in range(60))
    anchored_html = f"""
    <html>
      <head>
        <title>Anchored Guide</title>
        <meta name="description" content="All subheadings have unique fragment anchors.">
      </head>
      <body>
        <main>
          <h1 id="top">Anchored Guide</h1>
          <p>{body}</p>
          <h2 id="setup">Setup</h2>
          <p>Install dependencies.</p>
          <section id="usage">
            <h2>Usage</h2>
            <p>Run the command.</p>
          </section>
          <h3><a href="#advanced">#</a> Advanced</h3>
          <p>Configure options.</p>
          <blockquote><p>Citations need deep links.</p><cite>GEO Spec</cite></blockquote>
        </main>
      </body>
    </html>
    """
    anchored_report = analyze_content_structure(anchored_html)
    assert anchored_report.subheading_count == 3
    assert anchored_report.anchored_subheading_count == 3
    assert anchored_report.heading_anchor_coverage == 1.0
    assert anchored_report.empty_heading_id_count == 0
    assert anchored_report.duplicate_heading_ids == []
    assert anchored_report.score_breakdown["citation_media"] == 15
    assert anchored_report.findings == []

    unanchored_html = f"""
    <html>
      <head>
        <title>Unanchored Guide</title>
        <meta name="description" content="Missing, empty, and duplicate heading IDs.">
      </head>
      <body>
        <main>
          <h1 id="dup">Unanchored Guide</h1>
          <p>{body}</p>
          <h2 id="dup">Duplicate Section</h2>
          <p>Conflicts with h1 id.</p>
          <h2 id="">Empty ID Section</h2>
          <p>Has an empty id attribute.</p>
          <h2>Missing Anchor Section</h2>
          <p>Has no id at all.</p>
          <blockquote><p>Citations need deep links.</p><cite>GEO Spec</cite></blockquote>
        </main>
      </body>
    </html>
    """
    unanchored_report = analyze_content_structure(unanchored_html)
    codes = {f.code for f in unanchored_report.findings}
    assert "missing_heading_anchors" in codes
    assert "empty_heading_id" in codes
    assert "duplicate_heading_ids" in codes
    assert unanchored_report.subheading_count == 3
    assert unanchored_report.anchored_subheading_count == 1
    assert unanchored_report.heading_anchor_coverage == round(1 / 3, 3)
    assert unanchored_report.empty_heading_id_count == 1
    assert unanchored_report.duplicate_heading_ids == ["dup"]
    assert unanchored_report.score_breakdown["citation_media"] < anchored_report.score_breakdown["citation_media"]


def test_env_overrides_for_section_bpe_tokens_and_heading_anchor_coverage(monkeypatch):
    from app.config import Settings

    monkeypatch.setenv("GEO_AUDIT_MAX_SECTION_BPE_TOKENS", "40")
    monkeypatch.setenv("GEO_AUDIT_MIN_HEADING_ANCHOR_COVERAGE", "0.5")
    custom_settings = Settings()

    body = " ".join(f"sectionword{i}" for i in range(45))
    html = f"""
    <html>
      <head>
        <title>Env Threshold Test</title>
        <meta name="description" content="Testing GEO_AUDIT_MAX_SECTION_BPE_TOKENS and anchor coverage.">
      </head>
      <body>
        <main>
          <h1 id="top">Env Threshold Test</h1>
          <h2 id="first">First Section</h2>
          <p>{body}</p>
          <h2>Second Unanchored Section</h2>
          <p>Short text.</p>
        </main>
      </body>
    </html>
    """
    default_report = analyze_content_structure(html)
    custom_report = analyze_content_structure(html, config=custom_settings)

    # Under default (512 tokens, 0.8 coverage): no oversized section, but missing_heading_anchors fires (0.5 < 0.8)
    assert default_report.oversized_section_count == 0
    assert any(f.code == "missing_heading_anchors" for f in default_report.findings)

    # Under custom (40 tokens, 0.5 coverage): oversized_section_tokens fires, missing_heading_anchors does not (0.5 >= 0.5)
    assert custom_report.oversized_section_count == 1
    assert any(f.code == "oversized_section_tokens" for f in custom_report.findings)
    assert not any(f.code == "missing_heading_anchors" for f in custom_report.findings)


def test_hidden_primary_content_telemetry_and_threshold_warning():
    visible_body = " ".join(f"visible{i}" for i in range(60))
    hidden_tab = " ".join(f"tabword{i}" for i in range(55))
    html = f"""
    <html>
      <head>
        <title>Tabbed Docs</title>
        <meta name="description" content="Documentation with CSS-hidden tab panels.">
      </head>
      <body>
        <main>
          <h1>Tabbed Documentation</h1>
          <p>{visible_body}</p>
          <div style="display: none;"><p>{hidden_tab}</p></div>
        </main>
      </body>
    </html>
    """
    report = analyze_content_structure(html)

    assert report.hidden_element_count == 1
    assert report.hidden_primary_element_count == 1
    assert report.hidden_primary_word_count == 55
    assert report.main_content_word_count == 62  # h1 (2) + visible_body (60)
    hidden_findings = [f for f in report.findings if f.code == "hidden_primary_content"]
    assert len(hidden_findings) == 1
    assert hidden_findings[0].severity == "warning"
    assert "55" in hidden_findings[0].message


def test_collapsed_vs_open_details_disclosures_and_modal_overlay_pollution():
    visible_body = " ".join(f"guide{i}" for i in range(55))
    collapsed_answer = " ".join(f"answer{i}" for i in range(15))
    html = f"""
    <html>
      <head>
        <title>FAQ With Overlay</title>
        <meta name="description" content="FAQ page with collapsed disclosures and cookie modal.">
      </head>
      <body>
        <main>
          <h1>Frequently Asked Questions</h1>
          <p>{visible_body}</p>
          <details open>
            <summary>Open question?</summary>
            <p>Immediately visible answer.</p>
          </details>
          <details>
            <summary>Collapsed one?</summary>
            <p>{collapsed_answer}</p>
          </details>
          <details>
            <summary>Collapsed two?</summary>
            <p>{collapsed_answer}</p>
          </details>
          <details>
            <summary>Collapsed three?</summary>
            <p>{collapsed_answer}</p>
          </details>
          <dialog open>
            <h2>Cookie Consent</h2>
            <p>We use cookies to personalize content and analyze traffic.</p>
          </dialog>
        </main>
      </body>
    </html>
    """
    report = analyze_content_structure(html)

    assert report.faq_count == 4
    assert report.open_details_count == 1
    assert report.collapsed_details_count == 3
    assert report.collapsed_details_word_count == 45
    assert report.modal_overlay_count == 1
    assert report.modal_overlay_word_count == 11
    # Cookie Consent heading must not pollute primary headings
    assert report.heading_counts["h2"] == 0
    codes = {f.code: f for f in report.findings}
    assert "collapsed_disclosures" in codes
    assert codes["collapsed_disclosures"].severity == "warning"
    assert "3 collapsed" in codes["collapsed_disclosures"].message
    assert "modal_overlay_pollution" in codes
    assert codes["modal_overlay_pollution"].severity == "warning"
    assert "11 boilerplate word(s)" in codes["modal_overlay_pollution"].message






