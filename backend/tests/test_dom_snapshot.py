from app.dom_snapshot import build_dom_snapshot


def test_dom_snapshot_extracts_head_metadata_and_strips_non_content_and_hidden_nodes():
    html = """
    <!doctype html>
    <html>
      <head>
        <title>Unified Snapshot Guide</title>
        <meta name="description" content="Deterministic DOM parsing for RAG diagnostics.">
        <script>console.log("head script words");</script>
      </head>
      <body>
        <header><nav><a href="/">Home</a> <a href="/docs">Docs</a></nav></header>
        <main>
          <h1>Main Heading <svg><title>Icon</title><text>SVG Noise</text></svg></h1>
          <h2>   </h2>
          <h2><span aria-hidden="true">Decorative Heading</span></h2>
          <h2>Visible Section</h2>
          <p>Primary body text here.</p>
          <div hidden><p>Hidden words should disappear</p><h3>Hidden Heading</h3></div>
          <div aria-hidden="true"><p>Aria hidden words should disappear</p></div>
          <script>const x = "script words";</script>
          <style>.hidden { content: "style words"; }</style>
          <noscript>Enable JavaScript</noscript>
          <template><p>Template words</p></template>
        </main>
        <footer>Footer copyright text</footer>
      </body>
    </html>
    """
    snapshot = build_dom_snapshot(html)

    assert snapshot.head_metadata.has_title is True
    assert snapshot.head_metadata.title == "Unified Snapshot Guide"
    assert snapshot.head_metadata.has_meta_description is True
    assert snapshot.head_metadata.meta_description == "Deterministic DOM parsing for RAG diagnostics."

    assert snapshot.uses_primary_landmarks is True
    assert len(snapshot.primary_nodes) == 1
    assert len(snapshot.boilerplate_nodes) == 2
    assert snapshot.primary_word_count == 8  # Main Heading + Visible Section + Primary body text here
    assert snapshot.boilerplate_word_count == 5  # Home Docs + Footer copyright text
    assert snapshot.total_word_count == 13
    assert snapshot.primary_headings == ((1, "Main Heading"), (2, "Visible Section"))
    assert snapshot.primary_heading_count == 2
    assert snapshot.primary_h1_count == 1


def test_dom_snapshot_fallback_without_primary_landmarks_excludes_boilerplate():
    html = """
    <html>
      <body>
        <header>Site Header</header>
        <nav>Nav Link</nav>
        <div>
          <h1>Fallback Title</h1>
          <p>Fallback primary text.</p>
        </div>
        <aside>Sidebar note</aside>
        <footer>Footer text</footer>
      </body>
    </html>
    """
    snapshot = build_dom_snapshot(html)

    assert snapshot.uses_primary_landmarks is False
    assert snapshot.primary_nodes == ()
    assert len(snapshot.boilerplate_nodes) == 4
    assert snapshot.primary_word_count == 5
    assert snapshot.boilerplate_word_count == 8
    assert snapshot.total_word_count == 13
    assert snapshot.primary_headings == ((1, "Fallback Title"),)


def test_dom_snapshot_preserves_visible_inline_svg_without_word_count_leakage():
    baseline_html = """
    <html>
      <body>
        <header><svg><title>Header Logo</title></svg>Site Nav</header>
        <main>
          <h1>Architecture Overview</h1>
          <p>Deterministic parsing keeps metrics stable.</p>
        </main>
      </body>
    </html>
    """
    svg_html = """
    <html>
      <body>
        <header><svg><title>Header Logo</title></svg>Site Nav</header>
        <main>
          <h1>Architecture Overview</h1>
          <p>Deterministic parsing keeps metrics stable.</p>
          <svg aria-label="Pipeline diagram">
            <title>Pipeline Diagram</title>
            <desc>Shows HTML ingestion to structured reports.</desc>
            <text>Ingest Validate Score</text>
          </svg>
          <svg aria-hidden="true"><title>Decorative Icon</title></svg>
          <svg hidden><title>Hidden Diagram</title></svg>
        </main>
      </body>
    </html>
    """
    baseline = build_dom_snapshot(baseline_html)
    with_svg = build_dom_snapshot(svg_html)

    assert with_svg.total_word_count == baseline.total_word_count
    assert with_svg.primary_word_count == baseline.primary_word_count
    assert with_svg.boilerplate_word_count == baseline.boilerplate_word_count
    assert with_svg.primary_headings == baseline.primary_headings

    primary_svgs = with_svg.iter_primary_elements("svg")
    assert len(primary_svgs) == 1
    assert primary_svgs[0].get("aria-label") == "Pipeline diagram"
    assert primary_svgs[0].find("title").get_text(strip=True) == "Pipeline Diagram"


def test_dom_snapshot_measures_data_nosnippet_without_changing_visible_word_counts():
    baseline_html = """
    <html>
      <body>
        <header>Site Header Nav</header>
        <main>
          <h1>Guide Title</h1>
          <p>Visible intro paragraph.</p>
          <section>
            <p>Excluded main body text <span>with nested words</span>.</p>
          </section>
        </main>
        <footer>Footer boilerplate text</footer>
      </body>
    </html>
    """
    nosnippet_html = """
    <html>
      <body>
        <header>Site Header Nav</header>
        <main>
          <h1>Guide Title</h1>
          <p>Visible intro paragraph.</p>
          <section data-nosnippet>
            <p>Excluded main body text <span data-nosnippet>with nested words</span>.</p>
          </section>
          <div hidden data-nosnippet><p>Hidden excluded text</p></div>
        </main>
        <footer data-nosnippet>Footer boilerplate text</footer>
      </body>
    </html>
    """
    baseline = build_dom_snapshot(baseline_html)
    with_nosnippet = build_dom_snapshot(nosnippet_html)

    assert with_nosnippet.total_word_count == baseline.total_word_count
    assert with_nosnippet.primary_word_count == baseline.primary_word_count
    assert with_nosnippet.boilerplate_word_count == baseline.boilerplate_word_count
    assert with_nosnippet.primary_headings == baseline.primary_headings

    # 3 visible data-nosnippet elements (section, nested span, footer); hidden div is stripped.
    assert with_nosnippet.data_nosnippet_element_count == 3
    # Primary words excluded: "Excluded main body text with nested words" = 7 (no double count, footer excluded).
    assert with_nosnippet.data_nosnippet_primary_word_count == 7

