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


def test_dom_snapshot_unwraps_open_declarative_shadow_dom_and_excludes_closed_or_inert_templates():
    html = """
    <!doctype html>
    <html>
      <head><title>Shadow DOM Guide</title></head>
      <body>
        <my-app>
          <template shadowrootmode="open">
            <main>
              <h1>Shadow Component Title</h1>
              <p>Declarative shadow body text.</p>
              <my-nested>
                <template shadowrootmode="OPEN">
                  <h2>Nested Open Section</h2>
                  <p>Nested shadow words.</p>
                </template>
              </my-nested>
              <template><p>Inert template words must stay excluded</p><h3>Inert Heading</h3></template>
              <template shadowrootmode="closed"><p>Closed shadow words must stay excluded</p><h3>Closed Heading</h3></template>
            </main>
          </template>
        </my-app>
        <div hidden>
          <my-hidden>
            <template shadowrootmode="open"><p>Hidden host shadow words</p></template>
          </my-hidden>
        </div>
        <template shadowrootmode="closed">
          <article><h1>Closed Root</h1><p>Should not count</p></article>
        </template>
      </body>
    </html>
    """
    snapshot = build_dom_snapshot(html)

    assert snapshot.uses_primary_landmarks is True
    assert snapshot.landmarks["main"] == 1
    assert snapshot.landmarks["article"] == 0
    assert snapshot.primary_headings == (
        (1, "Shadow Component Title"),
        (2, "Nested Open Section"),
    )
    assert snapshot.primary_heading_count == 2
    assert snapshot.primary_h1_count == 1
    # Shadow Component Title(3) + Declarative shadow body text(4) + Nested Open Section(3) + Nested shadow words(3) = 13
    assert snapshot.primary_word_count == 13
    assert snapshot.total_word_count == 13


def test_dom_snapshot_counts_visible_iframes_and_excludes_hidden_ones():
    html = """
    <html>
      <body>
        <header><iframe src="https://ads.example/banner"></iframe></header>
        <main>
          <h1>Embedded Docs</h1>
          <iframe src="https://docs.example/frame1"></iframe>
          <my-frame>
            <template shadowrootmode="open">
              <iframe src="https://docs.example/shadow-frame"></iframe>
            </template>
          </my-frame>
          <iframe hidden src="https://docs.example/hidden"></iframe>
          <iframe aria-hidden="true" src="https://docs.example/aria-hidden"></iframe>
          <template><iframe src="https://docs.example/inert"></iframe></template>
        </main>
      </body>
    </html>
    """
    snapshot = build_dom_snapshot(html)

    assert snapshot.iframe_count == 3
    assert snapshot.primary_iframe_count == 2


def test_dom_snapshot_detects_framework_hydration_payloads_before_stripping_scripts():
    html = """
    <html>
      <head><title>Framework Markers</title></head>
      <body>
        <div id="__next"></div>
        <astro-island uid="abc"></astro-island>
        <div data-sveltekit-hydrate="xyz"></div>
        <div q:container="paused"></div>
        <script id="__NEXT_DATA__" type="application/json">{"props":{"pageProps":{"title":"hidden"}}}</script>
        <script>self.__next_f.push([1,"payload"])</script>
        <script>window.__NUXT__ = { data: [] };</script>
        <script>window.__remixContext = { state: {} };</script>
        <script>__sveltekit_1a2b3c = { env: {} };</script>
        <script type="qwik/json">{"refs":{}}</script>
      </body>
    </html>
    """
    snapshot = build_dom_snapshot(html)

    assert snapshot.total_word_count == 0
    assert snapshot.primary_word_count == 0
    assert set(snapshot.hydration_frameworks) == {
        "nextjs",
        "nuxt",
        "remix",
        "sveltekit",
        "astro",
        "qwik",
    }
    assert {
        "__NEXT_DATA__",
        "self.__next_f",
        "__NUXT__",
        "__remixContext",
        "__sveltekit",
        "data-sveltekit-hydrate",
        "astro-island",
        "qwik/json",
        "q:container",
    }.issubset(set(snapshot.hydration_markers))
    assert snapshot.empty_spa_shell_ids == ("__next",)


def test_dom_snapshot_distinguishes_empty_and_populated_spa_shells():
    empty_html = """
    <html>
      <body>
        <div id="root"><noscript>Enable JavaScript</noscript></div>
        <div id="app">   </div>
      </body>
    </html>
    """
    populated_html = """
    <html>
      <body>
        <div id="root">
          <main><h1>Server Rendered App</h1><p>Visible content inside mount root.</p></main>
        </div>
      </body>
    </html>
    """
    empty_snapshot = build_dom_snapshot(empty_html)
    populated_snapshot = build_dom_snapshot(populated_html)

    assert empty_snapshot.empty_spa_shell_ids == ("root", "app")
    assert populated_snapshot.empty_spa_shell_ids == ()


def test_dom_snapshot_extracts_heading_anchor_metadata_and_preserves_primary_headings():
    html = """
    <html>
      <body>
        <main>
          <h1 id="page-title">Page Title</h1>
          <h2 id="direct-id">Direct ID</h2>
          <section id="section-anchor">
            <h2>Section Anchored</h2>
            <h3>Unanchored Nested Subheading</h3>
          </section>
          <h2><a id="nested-a-id"></a>Nested Anchor ID</h2>
          <h2><a name="nested-a-name"></a>Nested Anchor Name</h2>
          <h2><a href="#nested-fragment">#</a> Nested Fragment</h2>
          <h2 id="   ">Empty Whitespace ID</h2>
          <h2>No Anchor At All</h2>
        </main>
      </body>
    </html>
    """
    snapshot = build_dom_snapshot(html)

    assert snapshot.primary_headings == (
        (1, "Page Title"),
        (2, "Direct ID"),
        (2, "Section Anchored"),
        (3, "Unanchored Nested Subheading"),
        (2, "Nested Anchor ID"),
        (2, "Nested Anchor Name"),
        (2, "# Nested Fragment"),
        (2, "Empty Whitespace ID"),
        (2, "No Anchor At All"),
    )
    details = snapshot.primary_heading_details
    assert len(details) == 9

    assert details[0].heading_id == "page-title"
    assert details[0].has_empty_id is False
    assert details[0].has_anchor is True

    assert details[1].heading_id == "direct-id"
    assert details[1].effective_anchor_id == "direct-id"

    assert details[2].heading_id is None
    assert details[2].section_id == "section-anchor"
    assert details[2].effective_anchor_id == "section-anchor"
    assert details[2].has_anchor is True

    # Enclosing section id is claimed only by the first heading in that <section>
    assert details[3].section_id is None
    assert details[3].has_anchor is False

    assert details[4].nested_anchor_id == "nested-a-id"
    assert details[4].has_anchor is True

    assert details[5].nested_anchor_id == "nested-a-name"
    assert details[5].has_anchor is True

    assert details[6].nested_anchor_id == "nested-fragment"
    assert details[6].has_anchor is True

    assert details[7].heading_id is None
    assert details[7].has_empty_id is True
    assert details[7].has_anchor is False

    assert details[8].heading_id is None
    assert details[8].has_empty_id is False
    assert details[8].has_anchor is False


def test_dom_snapshot_partitions_primary_sections_without_double_counting_nested_elements():
    html = """
    <html>
      <body>
        <header><nav>Boilerplate Nav</nav></header>
        <main>
          <p>Lead-in preamble text.</p>
          <h1 id="intro">Introduction</h1>
          <div>
            <p>Nested <strong>bold <em>italic</em></strong> text.</p>
            <ul>
              <li><span>Item alpha</span></li>
              <li>Item beta</li>
            </ul>
          </div>
          <section id="specs">
            <h2>Specifications</h2>
            <table>
              <thead><tr><th>Key</th><th>Value</th></tr></thead>
              <tbody><tr><td>Tokens</td><td>512</td></tr></tbody>
            </table>
            <pre><code>def chunk(text): return text.split()</code></pre>
            <div hidden><p>Hidden should not appear</p></div>
          </section>
        </main>
        <footer>Footer boilerplate</footer>
      </body>
    </html>
    """
    snapshot = build_dom_snapshot(html)

    assert len(snapshot.primary_sections) == 3

    preamble, intro, specs = snapshot.primary_sections
    assert preamble.heading is None
    assert preamble.text == "Lead-in preamble text."

    assert intro.heading is not None
    assert intro.heading.level == 1
    assert intro.heading.effective_anchor_id == "intro"
    assert intro.text == "Introduction Nested bold italic text. Item alpha Item beta"
    # Verify no double-counting of nested words
    assert intro.text.count("italic") == 1
    assert intro.text.count("alpha") == 1

    assert specs.heading is not None
    assert specs.heading.level == 2
    assert specs.heading.effective_anchor_id == "specs"
    assert "Key Value Tokens 512" in specs.text
    assert "def chunk(text): return text.split()" in specs.text
    assert "Hidden should not appear" not in specs.text
    assert "Boilerplate Nav" not in snapshot.primary_text
    assert "Footer boilerplate" not in snapshot.primary_text




