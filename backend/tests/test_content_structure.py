from app.content_structure import analyze_content_structure


def test_semantic_page_passes_with_landmarks_headings_and_patterns():
    html = """
    <!doctype html>
    <html>
      <head><title>Ignored head title</title></head>
      <body>
        <header><nav><a href="/">Home</a></nav></header>
        <main>
          <article>
            <h1>Geo Audit Documentation</h1>
            <p>Clear documentation helps AI systems parse and cite technical content reliably.</p>
            <section>
              <h2>Key Checks</h2>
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
    html = """
    <body>
      <main>
        <h1>Patterns</h1>
        <table><tr><td>Layout cell</td></tr></table>
        <table><tr><th>Header cell</th></tr><tr><td>Value</td></tr></table>
        <details><p>Missing summary</p></details>
        <details><summary>Question?</summary><p>Answer.</p></details>
      </main>
    </body>
    """
    report = analyze_content_structure(html)

    assert report.data_table_count == 1
    assert report.faq_count == 1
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

    malformed_report = analyze_content_structure("<body><main><h1>Unclosed heading<p>Some text<div>broken")
    assert malformed_report.has_primary_landmark is True
    assert malformed_report.h1_count == 1
    assert malformed_report.total_word_count > 0
    assert malformed_report.passed is True
