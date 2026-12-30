const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");

const {
  RENDER_ERROR_MESSAGE,
  AUDIT_PILLARS,
  AUDIT_CATEGORY_REGISTRY,
  escapeHtml,
  buildRobotsCard,
  buildLlmsCard,
  buildJavaScriptCard,
  buildSchemaCard,
  buildContentStructureCard,
  buildProvenanceCard,
  buildDiscoveryCard,
  applyFilter,
  renderReport,
  initApp,
} = require("./app.js");

function createFakeElement(tagName = "div") {
  const attributes = new Map();
  const classes = new Set();
  const listeners = new Map();
  const styleProps = new Map();
  return {
    tagName,
    textContent: "",
    innerHTML: "",
    hidden: false,
    disabled: false,
    open: false,
    value: "",
    content: "",
    className: "",
    style: {
      setProperty(key, val) {
        styleProps.set(key, val);
      },
      getPropertyValue(key) {
        return styleProps.get(key) || "";
      },
    },
    classList: {
      add(...names) {
        names.forEach((n) => classes.add(n));
      },
      remove(...names) {
        names.forEach((n) => classes.delete(n));
      },
      toggle(name, force) {
        if (force === undefined) {
          if (classes.has(name)) classes.delete(name);
          else classes.add(name);
        } else if (force) {
          classes.add(name);
        } else {
          classes.delete(name);
        }
      },
      contains(name) {
        return classes.has(name);
      },
    },
    setAttribute(name, value) {
      attributes.set(name, String(value));
    },
    getAttribute(name) {
      return attributes.has(name) ? attributes.get(name) : null;
    },
    removeAttribute(name) {
      attributes.delete(name);
    },
    addEventListener(event, handler) {
      listeners.set(event, handler);
    },
    getListener(event) {
      return listeners.get(event);
    },
    querySelector(selector) {
      if (selector === ".button-label") return this._buttonLabel;
      return null;
    },
    reportValidity() {
      return true;
    },
    scrollIntoView() {},
    focused: false,
    focus() {
      this.focused = true;
      if (typeof this._onFocus === "function") {
        this._onFocus(this);
      }
    },
  };
}

function createFakeDom(apiUrl = "/") {
  const submitButton = createFakeElement("button");
  submitButton._buttonLabel = createFakeElement("span");
  const apiMeta = createFakeElement("meta");
  apiMeta.content = apiUrl;

  const filterPillAll = createFakeElement("button");
  filterPillAll.setAttribute("data-filter", "all");
  filterPillAll.setAttribute("aria-pressed", "true");
  const filterPillAttention = createFakeElement("button");
  filterPillAttention.setAttribute("data-filter", "attention");
  filterPillAttention.setAttribute("aria-pressed", "false");
  const filterPillPassed = createFakeElement("button");
  filterPillPassed.setAttribute("data-filter", "passed");
  filterPillPassed.setAttribute("aria-pressed", "false");
  const filterPills = [filterPillAll, filterPillAttention, filterPillPassed];

  const checkGrid = createFakeElement("div");
  let parsedSections = [];
  let parsedCards = [];
  let emptyStateEl = null;

  function syncGridChildren(html) {
    parsedSections = [];
    parsedCards = [];
    emptyStateEl = html.includes('id="filter-empty-state"') ? createFakeElement("p") : null;
    if (emptyStateEl) emptyStateEl.hidden = true;

    const sectionRegex = /<section class="pillar-section" data-pillar="([^"]+)"[^>]*>([\s\S]*?)<\/section>/g;
    let sectionMatch;
    while ((sectionMatch = sectionRegex.exec(html)) !== null) {
      const sectionEl = createFakeElement("section");
      sectionEl.setAttribute("data-pillar", sectionMatch[1]);
      const sectionCards = [];
      const cardRegex = /<article class="check-card[^"]*"(?: data-category="([^"]*)")? data-filter-status="([^"]*)"/g;
      let cardMatch;
      while ((cardMatch = cardRegex.exec(sectionMatch[2])) !== null) {
        const cardEl = createFakeElement("article");
        cardEl.setAttribute("data-category", cardMatch[1] || "");
        cardEl.setAttribute("data-filter-status", cardMatch[2] || "");
        sectionCards.push(cardEl);
        parsedCards.push(cardEl);
      }
      sectionEl.querySelectorAll = (sel) => (sel === ".check-card" ? sectionCards : []);
      parsedSections.push(sectionEl);
    }
  }

  let rawGridHtml = "";
  Object.defineProperty(checkGrid, "innerHTML", {
    get() {
      return rawGridHtml;
    },
    set(val) {
      rawGridHtml = String(val);
      syncGridChildren(rawGridHtml);
    },
  });

  const responseOutput = createFakeElement("pre");
  const urlInput = createFakeElement("input");
  urlInput.setAttribute("aria-describedby", "website-url-hint");
  const urlError = createFakeElement("p");
  urlError.hidden = true;
  const resultTitle = createFakeElement("h2");
  resultTitle.setAttribute("tabindex", "-1");
  const errorAlert = createFakeElement("p");
  errorAlert.setAttribute("role", "alert");
  errorAlert.setAttribute("aria-live", "assertive");
  errorAlert.setAttribute("tabindex", "-1");
  errorAlert.hidden = true;
  const filterStatus = createFakeElement("p");
  filterStatus.setAttribute("role", "status");
  filterStatus.setAttribute("aria-live", "polite");

  const elements = {
    "#audit-form": createFakeElement("form"),
    "#website-url": urlInput,
    "#website-url-error": urlError,
    "#submit-button": submitButton,
    "#result-panel": createFakeElement("section"),
    "#result-title": resultTitle,
    "#response-output": responseOutput,
    "#status-message": createFakeElement("p"),
    "#error-alert": errorAlert,
    "#copy-button": createFakeElement("button"),
    "#report-content": createFakeElement("div"),
    "#score-card": createFakeElement("section"),
    "#filter-bar": createFakeElement("div"),
    "#filter-status": filterStatus,
    "#filter-count-all": createFakeElement("span"),
    "#filter-count-attention": createFakeElement("span"),
    "#filter-count-passed": createFakeElement("span"),
    "#result-url": createFakeElement("p"),
    "#check-grid": checkGrid,
    "#technical-details": createFakeElement("details"),
    "#score-value": createFakeElement("strong"),
    "#score-ring": createFakeElement("div"),
    "#passed-count": createFakeElement("strong"),
    "#attention-count": createFakeElement("strong"),
    "#score-title": createFakeElement("h3"),
    "#score-description": createFakeElement("p"),
    'meta[name="geo-audit-api-url"]': apiMeta,
  };

  const dom = {
    activeElement: null,
    elements,
    filterPills,
    getParsedSections: () => parsedSections,
    getParsedCards: () => parsedCards,
    getEmptyState: () => emptyStateEl,
    querySelector(selector) {
      if (selector === "#filter-empty-state") return emptyStateEl;
      return elements[selector] || null;
    },
    querySelectorAll(selector) {
      if (selector === "#filter-bar .filter-pill") return filterPills;
      if (selector === "#check-grid .check-card") return parsedCards;
      if (selector === "#check-grid .pillar-section") return parsedSections;
      return [];
    },
  };

  for (const el of Object.values(elements)) {
    el._onFocus = (focusedEl) => {
      dom.activeElement = focusedEl;
    };
  }

  elements["#result-panel"].hidden = true;
  elements["#report-content"].hidden = true;
  elements["#copy-button"].hidden = true;

  return dom;
}

function createFakeWindow(fetchImpl) {
  const copied = [];
  return {
    copied,
    fetch: fetchImpl,
    setTimeout(fn) {
      return 1;
    },
    clearTimeout() {},
    navigator: {
      clipboard: {
        async writeText(text) {
          copied.push(text);
        },
      },
    },
  };
}

function createBaseAuditFixture() {
  return {
    requested_url: "https://example.com",
    final_url: "https://example.com/",
    robots: {
      url: "https://example.com/robots.txt",
      found: true,
      passed: true,
      evaluated_url: "https://example.com/",
      search_passed: true,
      training_passed: false,
      page_directives: [],
      error: null,
      agents: [
        { agent: "GPTBot", status: "allowed", category: "search" },
        { agent: "PerplexityBot", status: "allowed", category: "search" },
        { agent: "CCBot", status: "blocked", category: "training" },
      ],
    },
    llms: {
      passed: false,
      files: [
        {
          url: "https://example.com/llms.txt",
          found: true,
          valid_markdown: false,
          has_h1: true,
          content_type: "text/markdown",
          byte_length: 120,
          truncated: false,
          has_blockquote_summary: false,
          section_count: 0,
          link_count: 0,
          issues: ["Missing blockquote summary or H2 section headings", "Missing Markdown links"],
          error: null,
        },
        {
          url: "https://example.com/llms-full.txt",
          found: false,
          valid_markdown: false,
          has_h1: false,
          content_type: null,
          byte_length: null,
          truncated: false,
          has_blockquote_summary: false,
          section_count: 0,
          link_count: 0,
          issues: [],
          error: "HTTP 404",
        },
      ],
    },
    javascript: {
      raw_word_count: 470,
      rendered_word_count: 500,
      raw_to_rendered_ratio: 0.94,
      js_reliant: false,
      rendering_available: true,
      error: null,
    },
    schema: {
      script_count: 1,
      types: ["Organization"],
      key_entities: { Organization: true, Article: false },
      invalid_script_count: 0,
      passed: false,
      valid_context_count: 1,
      entity_checks: [
        {
          entity_type: "Organization",
          complete: false,
          missing_properties: ["url"],
          has_entity_links: true,
        },
      ],
      has_entity_links: true,
      rendered_only_types: [],
      issues: ["Organization is missing required properties: url."],
    },
    content_structure: {
      landmarks: { main: 1, article: 1, section: 2, header: 1, nav: 1, footer: 1, aside: 0 },
      has_primary_landmark: true,
      heading_counts: { h1: 1, h2: 3, h3: 2, h4: 0, h5: 0, h6: 0 },
      h1_count: 1,
      skipped_heading_levels: [],
      heading_hierarchy_valid: true,
      list_count: 4,
      data_table_count: 1,
      faq_count: 0,
      total_word_count: 600,
      main_content_word_count: 468,
      content_density: 0.78,
      passed: true,
      issues: [],
    },
    provenance: {
      passed: true,
      canonical_url: "https://example.com/",
      authors: ["Jane Doe"],
      publishers: ["Example Press"],
      published_date: "2026-11-01",
      modified_date: "2026-12-10",
      last_modified: null,
      same_as: ["https://wikidata.org/wiki/Q42"],
      entity_ids: ["https://example.com/#org"],
    },
    discovery: {
      sitemap_url: "https://example.com/sitemap.xml",
      sitemap_source: "robots",
      sitemap_found: true,
      sitemap_valid: true,
      sitemap_type: "urlset",
      url_count: 42,
      latest_lastmod: "2026-12-10",
      feeds: [
        { url: "https://example.com/feed.xml", type: "application/rss+xml", title: "RSS Feed" },
      ],
      passed: true,
      error: null,
    },
  };
}

test("renderReport renders all 7 category cards and calculates 71/100 score (5 passed, 2 need attention)", () => {
  const dom = createFakeDom();
  const fixture = createBaseAuditFixture();

  renderReport(fixture, dom);

  assert.equal(dom.elements["#score-value"].textContent, 71);
  assert.equal(dom.elements["#passed-count"].textContent, 5);
  assert.equal(dom.elements["#attention-count"].textContent, 2);
  assert.equal(dom.elements["#score-ring"].getAttribute("aria-valuenow"), "71");
  assert.equal(dom.elements["#score-ring"].getAttribute("aria-valuetext"), "71 out of 100");
  assert.equal(dom.elements["#score-ring"].style.getPropertyValue("--score"), "71%");

  const gridHtml = dom.elements["#check-grid"].innerHTML;
  assert.ok(gridHtml.includes("Access &amp; discovery"), "Expected Access & discovery pillar heading");
  assert.ok(gridHtml.includes("Content &amp; trust"), "Expected Content & trust pillar heading");

  const expectedTitles = [
    "AI crawler access",
    "Sitemap &amp; feeds",
    "JavaScript reliance",
    "LLM guidance",
    "Structured data",
    "Content structure",
    "Provenance &amp; freshness",
  ];
  for (const title of expectedTitles) {
    assert.ok(gridHtml.includes(`<h4>${title}</h4>`), `Expected card title ${title} in check-grid`);
  }
  assert.equal((gridHtml.match(/<article class="check-card/g) || []).length, 7);
  assert.equal((gridHtml.match(/<details class="card-diagnostics">/g) || []).length, 7);
  assert.equal(dom.elements["#filter-count-all"].textContent, "7");
  assert.equal(dom.elements["#filter-count-attention"].textContent, "2");
  assert.equal(dom.elements["#filter-count-passed"].textContent, "5");
});

test("renderReport evaluates 6 categories when JavaScript rendering is unavailable", () => {
  const dom = createFakeDom();
  const fixture = createBaseAuditFixture();
  fixture.javascript = {
    raw_word_count: 350,
    rendered_word_count: null,
    raw_to_rendered_ratio: null,
    js_reliant: null,
    rendering_available: false,
    error: "Playwright browser unavailable",
  };

  renderReport(fixture, dom);

  // 4 passed out of 6 evaluated -> Math.round(4/6 * 100) = 67
  assert.equal(dom.elements["#passed-count"].textContent, 4);
  assert.equal(dom.elements["#attention-count"].textContent, 2);
  assert.equal(dom.elements["#score-value"].textContent, 67);
  assert.ok(dom.elements["#check-grid"].innerHTML.includes("Not tested"));
});

test("buildRobotsCard surfaces blocking page directives when crawlers are allowed", () => {
  const card = buildRobotsCard({
    url: "https://example.com/robots.txt",
    found: true,
    passed: false,
    search_passed: false,
    training_passed: false,
    agents: [
      { agent: "GPTBot", status: "allowed", category: "search" },
      { agent: "CCBot", status: "allowed", category: "training" },
    ],
    page_directives: [
      { source: "meta", directive: "noindex", target: null },
      { source: "x-robots-tag", directive: "noai", target: "GPTBot" },
    ],
    error: null,
  });

  assert.equal(card.state, "fail");
  assert.equal(card.label, "Blocked");
  assert.match(card.summary, /page-level directives/i);
  assert.match(card.detail, /noindex/);
  assert.match(card.detail, /noai/);
  assert.ok(card.items.some((i) => i.tone === "fail" && i.text.includes("2 page directives")));
  assert.ok(card.diagnostics.some((d) => d.tone === "fail" && d.label.includes("noindex")));
  assert.ok(card.diagnostics.some((d) => d.tone === "fail" && d.label.includes("noai")));
});

test("buildRobotsCard distinguishes search and training crawlers without red chips on a passed card", () => {
  const card = buildRobotsCard({
    url: "https://example.com/robots.txt",
    found: true,
    passed: true,
    search_passed: true,
    training_passed: false,
    agents: [
      { agent: "GPTBot", status: "allowed", category: "search" },
      { agent: "CCBot", status: "blocked", category: "training" },
    ],
    page_directives: [],
    error: null,
  });

  assert.equal(card.state, "pass");
  assert.ok(card.items.some((i) => i.text === "Search crawlers · Allowed" && i.tone === "pass"));
  assert.ok(card.items.some((i) => i.text === "Training · 1 blocked" && i.tone === "neutral"));
  assert.equal(card.items.filter((i) => i.tone === "fail").length, 0);
  assert.ok(card.diagnostics.some((d) => d.label === "Search · GPTBot" && d.value === "Allowed" && d.tone === "pass"));
  assert.ok(card.diagnostics.some((d) => d.label === "Training · CCBot" && d.value === "Blocked" && d.tone === "neutral"));
  assert.equal(card.diagnostics.filter((d) => d.tone === "fail").length, 0);
});

test("buildLlmsCard evaluates valid_markdown, surfaces issues and truncation, and avoids missing-file copy", () => {
  const card = buildLlmsCard({
    passed: false,
    files: [
      {
        url: "https://example.com/llms.txt",
        found: true,
        valid_markdown: false,
        has_h1: true,
        truncated: true,
        section_count: 1,
        link_count: 0,
        issues: ["Missing Markdown links"],
        error: null,
      },
      {
        url: "https://example.com/llms-full.txt",
        found: false,
        valid_markdown: false,
        has_h1: false,
        truncated: false,
        section_count: 0,
        link_count: 0,
        issues: [],
        error: "HTTP 404",
      },
    ],
  });

  assert.equal(card.state, "warn");
  assert.doesNotMatch(card.detail, /No llms\.txt or llms-full\.txt file was found/i);
  assert.match(card.detail, /Missing Markdown links/);
  assert.match(card.detail, /truncated/i);
  assert.ok(card.items.some((i) => i.text.includes("Invalid Markdown") && i.tone === "fail"));
  assert.ok(card.items.some((i) => i.text.includes("Truncated") && i.tone === "warn"));
  assert.ok(card.diagnostics.some((d) => d.text === "Missing Markdown links" && d.tone === "fail"));
  assert.ok(card.diagnostics.some((d) => d.text && d.text.includes("truncated") && d.tone === "warn"));
  assert.ok(!card.items.some((i) => i.text.includes("· Valid") && i.tone === "pass"));
});

function validLlmsFile(overrides = {}) {
  return {
    url: "https://example.com/llms.txt",
    found: true,
    valid_markdown: true,
    section_count: 1,
    link_count: 5,
    invalid_link_count: 0,
    checked_link_count: 3,
    broken_link_count: 0,
    issues: [],
    ...overrides,
  };
}

test("buildLlmsCard identifies a found file with broken links instead of recommending a missing file", () => {
  const file = validLlmsFile({
    broken_link_count: 1,
    issues: ["Found 1 broken or unreachable link(s) out of 3 checked"],
  });
  const card = buildLlmsCard({ passed: false, files: [file] });
  assert.equal(card.state, "warn");
  assert.match(card.summary, /fix.*links/i);
  assert.match(card.detail, /\/llms\.txt.*1 broken or unreachable link.*3 checked/i);
  assert.ok(card.items.some((i) => i.text.includes("1 broken") && i.tone === "fail"));
  assert.ok(card.diagnostics.some((d) => d.text === file.issues[0]));
  assert.ok(!card.items.some((i) => i.text === "/llms.txt · Valid" && i.tone === "pass"));
});

test("buildLlmsCard distinguishes invalid link syntax from unreachable links in multiple found files", () => {
  const card = buildLlmsCard({
    passed: false,
    files: [
      validLlmsFile({ invalid_link_count: 2, checked_link_count: 0 }),
      validLlmsFile({ url: "https://example.com/llms-full.txt", broken_link_count: 1 }),
    ],
  });
  assert.equal(card.state, "warn");
  assert.match(card.detail, /\/llms\.txt.*2 invalid Markdown links/);
  assert.match(card.detail, /\/llms-full\.txt.*1 broken or unreachable link.*3 checked/);
});

test("buildLlmsCard preserves true missing, fetch failure, and unknown validation states", () => {
  const file = { url: "https://example.com/llms.txt", found: false, error: "HTTP 404" };
  const missing = buildLlmsCard({ passed: false, files: [file] });
  assert.equal(missing.summary, "Add an llms.txt file");
  const error = buildLlmsCard({ passed: false, files: [{ ...file, error: "HTTP 503" }] });
  assert.equal(error.state, "fail");
  assert.match(error.detail, /HTTP 503/);
  const unexplained = buildLlmsCard({ passed: false, files: [validLlmsFile()] });
  assert.match(unexplained.detail, /found/i);
  assert.doesNotMatch(unexplained.summary, /add an llms/i);
});

test("buildLlmsCard communicates checked and unchecked reachability without claiming every link was verified", () => {
  const sampled = buildLlmsCard({ passed: true, files: [validLlmsFile()] });
  assert.equal(sampled.state, "pass");
  assert.ok(sampled.diagnostics.some((d) => d.label === "/llms.txt link reachability" && /3 checked/.test(d.value)));
  const skipped = buildLlmsCard({ passed: true, files: [validLlmsFile({ checked_link_count: 0 })] });
  assert.equal(skipped.state, "pass");
  assert.ok(skipped.diagnostics.some((d) => d.label === "/llms.txt link reachability" && /not checked/i.test(d.value)));
});

test("buildLlmsCard does not let a valid full file hide invalid short-file Markdown", () => {
  const card = buildLlmsCard({
    passed: false,
    files: [
      validLlmsFile({ valid_markdown: false, issues: ["Missing H1 title heading"] }),
      validLlmsFile({ url: "https://example.com/llms-full.txt" }),
    ],
  });
  assert.equal(card.state, "warn");
  assert.match(card.summary, /^llms\.txt needs valid Markdown/);
  assert.match(card.detail, /Missing H1 title heading/);
});

test("renderReport shows the corrected link recommendation and attention filter in the audit UI", () => {
  const dom = createFakeDom();
  const fixture = createBaseAuditFixture();
  fixture.llms = { passed: false, files: [validLlmsFile({ broken_link_count: 1 })] };
  renderReport(fixture, dom);
  const html = dom.elements["#check-grid"].innerHTML;
  assert.match(html, /data-category="llms" data-filter-status="attention"/);
  assert.match(html, /Fix.*links/i);
  assert.match(html, /1 broken or unreachable link/);
  assert.doesNotMatch(html, /Add an llms\.txt file/);
});

test("buildSchemaCard reports missing context, incomplete entities, and rendered-only types without false missing JSON-LD copy", () => {
  const incompleteCard = buildSchemaCard(
    {
      script_count: 1,
      types: ["Article"],
      key_entities: { Organization: false, Article: true },
      invalid_script_count: 0,
      passed: false,
      valid_context_count: 0,
      entity_checks: [
        { entity_type: "Article", complete: false, missing_properties: ["headline", "author"], has_entity_links: false },
      ],
      has_entity_links: false,
      rendered_only_types: [],
      issues: ["JSON-LD block #1 is missing a valid schema.org @context."],
    },
    false,
  );

  assert.doesNotMatch(incompleteCard.detail, /No JSON-LD structured data was detected/i);
  assert.match(incompleteCard.detail, /@context/);
  assert.ok(incompleteCard.items.some((i) => i.text === "0/1 valid @context" && i.tone === "fail"));
  assert.ok(incompleteCard.items.some((i) => i.text === "Article · Missing headline, author" && i.tone === "fail"));
  assert.ok(incompleteCard.diagnostics.some((d) => d.label === "Entity links" && d.value === "None detected" && d.tone === "warn"));
  assert.ok(incompleteCard.diagnostics.some((d) => d.label === "Article" && d.value === "Missing headline, author" && d.tone === "fail"));

  const renderedOnlyCard = buildSchemaCard(
    {
      script_count: 0,
      types: [],
      key_entities: { Organization: false, Article: false },
      invalid_script_count: 0,
      passed: false,
      valid_context_count: 0,
      entity_checks: [],
      has_entity_links: false,
      rendered_only_types: ["Article", "BreadcrumbList"],
      issues: ["Rendered-only JSON-LD types detected after JavaScript execution: Article, BreadcrumbList."],
    },
    false,
  );

  assert.doesNotMatch(renderedOnlyCard.detail, /No JSON-LD structured data was detected/i);
  assert.match(renderedOnlyCard.summary, /JavaScript rendering/i);
  assert.ok(renderedOnlyCard.items.some((i) => i.text.includes("Rendered-only · Article, BreadcrumbList") && i.tone === "warn"));
  assert.ok(renderedOnlyCard.diagnostics.some((d) => d.label === "Rendered-only types" && d.value === "Article, BreadcrumbList"));
});

test("buildContentStructureCard, buildProvenanceCard, and buildDiscoveryCard surface failing states accurately", () => {
  const structureCard = buildContentStructureCard({
    landmarks: { main: 0, article: 0 },
    has_primary_landmark: false,
    heading_counts: { h1: 2, h3: 1 },
    h1_count: 2,
    skipped_heading_levels: ["h1 -> h3"],
    heading_hierarchy_valid: false,
    list_count: 0,
    data_table_count: 0,
    faq_count: 1,
    total_word_count: 200,
    main_content_word_count: 40,
    content_density: 0.2,
    passed: false,
    issues: ["Missing primary semantic landmark (<main> or <article>)."],
  });
  assert.equal(structureCard.state, "warn");
  assert.ok(structureCard.items.some((i) => i.text.includes("Missing <main>/<article>") && i.tone === "fail"));
  assert.ok(structureCard.diagnostics.some((d) => d.label === "Skipped headings" && d.value.includes("h1 -> h3") && d.tone === "warn"));
  assert.ok(structureCard.items.some((i) => i.text === "1 FAQ" && i.tone === "pass"));

  const provenanceCard = buildProvenanceCard({
    passed: false,
    canonical_url: null,
    authors: [],
    publishers: [],
    published_date: null,
    modified_date: null,
    last_modified: null,
    same_as: [],
    entity_ids: [],
  });
  assert.equal(provenanceCard.state, "warn");
  assert.match(provenanceCard.detail, /canonical URL/);
  assert.match(provenanceCard.detail, /author or publisher/);
  assert.match(provenanceCard.detail, /date/);

  const discoveryCard = buildDiscoveryCard({
    sitemap_url: "https://example.com/sitemap.xml",
    sitemap_source: "default",
    sitemap_found: true,
    sitemap_valid: false,
    sitemap_type: null,
    url_count: 0,
    latest_lastmod: null,
    feeds: [],
    passed: false,
    error: "Malformed XML root element",
  });
  assert.equal(discoveryCard.state, "fail");
  assert.equal(discoveryCard.label, "Invalid");
  assert.match(discoveryCard.detail, /Malformed XML root element/);
  assert.ok(discoveryCard.items.some((i) => i.text.includes("Invalid XML") && i.tone === "fail"));
});

test("escapeHtml neutralizes HTML injection in backend payloads", () => {
  const dom = createFakeDom();
  const fixture = createBaseAuditFixture();
  fixture.robots.agents[0].agent = '<img src=x onerror="alert(1)">';
  fixture.provenance.authors = ["<script>alert('xss')</script>"];

  renderReport(fixture, dom);

  const html = dom.elements["#check-grid"].innerHTML;
  assert.ok(!html.includes("<script>"));
  assert.ok(!html.includes("<img "));
  assert.ok(html.includes("&lt;script&gt;alert(&#39;xss&#39;)&lt;/script&gt;"));
});

test("render error boundary catches renderReport exceptions, preserves raw JSON and Copy JSON, and does not show API connection error", async () => {
  const dom = createFakeDom("https://api.example.test");
  const malformedPayload = { requested_url: "https://example.com", unexpected: true };
  const win = createFakeWindow(async () => ({
    ok: true,
    status: 200,
    async json() {
      return malformedPayload;
    },
  }));

  const loggedErrors = [];
  const origConsoleError = console.error;
  console.error = (...args) => loggedErrors.push(args);

  try {
    const app = initApp(dom, win, renderReport);
    dom.elements["#website-url"].value = "https://example.com";
    await app.handleSubmit({ preventDefault() {} });

    assert.equal(loggedErrors.length, 1);
    assert.equal(dom.elements["#error-alert"].hidden, false);
    assert.equal(dom.elements["#error-alert"].textContent, RENDER_ERROR_MESSAGE);
    assert.doesNotMatch(dom.elements["#error-alert"].textContent, /Could not connect to the API/i);
    assert.equal(dom.elements["#status-message"].textContent, "");
    assert.equal(dom.activeElement, dom.elements["#error-alert"]);

    // Raw JSON panel and Copy JSON button remain visible and functional
    assert.equal(dom.elements["#report-content"].hidden, false);
    assert.equal(dom.elements["#score-card"].hidden, true);
    assert.equal(dom.elements["#check-grid"].hidden, true);
    assert.equal(dom.elements["#technical-details"].open, true);
    assert.equal(dom.elements["#response-output"].textContent, JSON.stringify(malformedPayload, null, 2));
    assert.equal(dom.elements["#copy-button"].hidden, false);
    assert.equal(dom.elements["#copy-button"].disabled, false);

    // Clicking Copy JSON copies the raw response
    await dom.elements["#copy-button"].getListener("click")();
    assert.equal(win.copied.length, 1);
    assert.equal(win.copied[0], JSON.stringify(malformedPayload, null, 2));
  } finally {
    console.error = origConsoleError;
  }
});

test("network fetch failure still displays API connection error", async () => {
  const dom = createFakeDom("https://api.example.test");
  const win = createFakeWindow(async () => {
    throw new Error("ECONNREFUSED");
  });

  const app = initApp(dom, win, renderReport);
  dom.elements["#website-url"].value = "https://example.com";
  await app.handleSubmit({ preventDefault() {} });

  assert.equal(dom.elements["#error-alert"].hidden, false);
  assert.match(dom.elements["#error-alert"].textContent, /Could not connect to the API/i);
  assert.equal(dom.elements["#status-message"].textContent, "");
  assert.equal(dom.activeElement, dom.elements["#error-alert"]);
  assert.equal(dom.elements["#copy-button"].hidden, true);
});

test("frontend/index.html hero .lede mentions all seven audit categories including sitemap and feed discovery", () => {
  const html = fs.readFileSync(path.join(__dirname, "index.html"), "utf8");
  const ledeMatch = html.match(/<p class="lede">([\s\S]*?)<\/p>/);
  assert.ok(ledeMatch, "Expected .lede paragraph in frontend/index.html");
  const ledeText = ledeMatch[1].replace(/\s+/g, " ").trim().toLowerCase();
  for (const term of [
    "robots",
    "llm guidance",
    "javascript",
    "structured data",
    "content structure",
    "provenance",
    "sitemap",
    "feed",
  ]) {
    assert.ok(ledeText.includes(term), `Expected hero .lede to mention "${term}"`);
  }
});

test("AUDIT_CATEGORY_REGISTRY matches all 7 AuditResponse report sections in backend/app/models.py", () => {
  const modelsPath = path.join(__dirname, "..", "backend", "app", "models.py");
  const modelsSource = fs.readFileSync(modelsPath, "utf8");
  const auditResponseMatch = modelsSource.match(/class AuditResponse\(BaseModel\):([\s\S]*?)(?:\nclass |\n*$)/);
  assert.ok(auditResponseMatch, "Expected AuditResponse class in backend/app/models.py");

  const nonCategoryReportFields = new Set(["crawl_access"]);
  const sectionFields = [];
  for (const line of auditResponseMatch[1].split("\n")) {
    const fieldMatch = line.match(/^\s+([a-z_]+):\s+\w+Report(?:\s*=\s*Field\(alias="([^"]+)"\))?/);
    if (fieldMatch) {
      const fieldKey = fieldMatch[2] || fieldMatch[1];
      if (!nonCategoryReportFields.has(fieldKey)) {
        sectionFields.push(fieldKey);
      }
    }
  }

  assert.equal(sectionFields.length, 7, "Expected 7 scored category report fields in backend AuditResponse");
  const registeredKeys = AUDIT_CATEGORY_REGISTRY.map((entry) => entry.key);
  assert.deepEqual([...registeredKeys].sort(), [...sectionFields].sort());

  const validPillarIds = new Set(AUDIT_PILLARS.map((pillar) => pillar.id));
  for (const entry of AUDIT_CATEGORY_REGISTRY) {
    assert.ok(validPillarIds.has(entry.pillar), `Expected valid pillar for ${entry.key}`);
    assert.equal(typeof entry.evaluate, "function");
    assert.equal(typeof entry.build, "function");
  }
});

test("cards are grouped into Access & discovery (3) and Content & trust (4) pillar sections", () => {
  const dom = createFakeDom();
  const fixture = createBaseAuditFixture();
  renderReport(fixture, dom);

  const sections = dom.getParsedSections();
  assert.equal(sections.length, 2);
  assert.equal(sections[0].getAttribute("data-pillar"), "access");
  assert.equal(sections[1].getAttribute("data-pillar"), "content");

  const accessCategories = sections[0].querySelectorAll(".check-card").map((c) => c.getAttribute("data-category"));
  const contentCategories = sections[1].querySelectorAll(".check-card").map((c) => c.getAttribute("data-category"));
  assert.deepEqual(accessCategories, ["robots", "discovery", "javascript"]);
  assert.deepEqual(contentCategories, ["llms", "schema", "content_structure", "provenance"]);
});

test("filter bar transitions update aria-pressed, hide non-matching cards and empty pillars, and reset to All on new audit", () => {
  const dom = createFakeDom();
  const fixture = createBaseAuditFixture();
  renderReport(fixture, dom);

  // Initial state: All active, all 7 cards visible, both pillars visible
  assert.equal(dom.filterPills[0].getAttribute("aria-pressed"), "true");
  assert.equal(dom.filterPills[1].getAttribute("aria-pressed"), "false");
  assert.equal(dom.filterPills[2].getAttribute("aria-pressed"), "false");
  assert.equal(dom.getParsedCards().filter((c) => !c.hidden).length, 7);
  assert.equal(dom.getParsedSections().filter((s) => !s.hidden).length, 2);

  // Filter by Needs attention -> only llms and schema visible, Access & discovery pillar hidden
  applyFilter("attention", dom);
  assert.equal(dom.filterPills[0].getAttribute("aria-pressed"), "false");
  assert.equal(dom.filterPills[1].getAttribute("aria-pressed"), "true");
  assert.equal(dom.filterPills[2].getAttribute("aria-pressed"), "false");
  const attentionVisible = dom.getParsedCards().filter((c) => !c.hidden).map((c) => c.getAttribute("data-category"));
  assert.deepEqual(attentionVisible, ["llms", "schema"]);
  assert.equal(dom.getParsedSections()[0].hidden, true);
  assert.equal(dom.getParsedSections()[1].hidden, false);
  assert.equal(dom.getEmptyState().hidden, true);

  // Filter by Passed -> 5 passing cards visible, both pillars visible
  applyFilter("passed", dom);
  assert.equal(dom.filterPills[2].getAttribute("aria-pressed"), "true");
  assert.equal(dom.getParsedCards().filter((c) => !c.hidden).length, 5);
  assert.equal(dom.getParsedSections()[0].hidden, false);
  assert.equal(dom.getParsedSections()[1].hidden, false);

  // New audit resets filter to All
  renderReport(fixture, dom);
  assert.equal(dom.filterPills[0].getAttribute("aria-pressed"), "true");
  assert.equal(dom.filterPills[1].getAttribute("aria-pressed"), "false");
  assert.equal(dom.filterPills[2].getAttribute("aria-pressed"), "false");
  assert.equal(dom.getParsedCards().filter((c) => !c.hidden).length, 7);
});

test("per-card error isolation renders an inline fallback error card with raw JSON link while other 6 cards render normally", async () => {
  const dom = createFakeDom("https://api.example.test");
  const fixture = createBaseAuditFixture();
  const brokenRegistry = AUDIT_CATEGORY_REGISTRY.map((entry) =>
    entry.key === "schema"
      ? {
          ...entry,
          build() {
            throw new Error("Simulated schema adapter crash");
          },
        }
      : entry,
  );

  const win = createFakeWindow(async () => ({
    ok: true,
    status: 200,
    async json() {
      return fixture;
    },
  }));

  const loggedErrors = [];
  const origConsoleError = console.error;
  console.error = (...args) => loggedErrors.push(args);

  try {
    const app = initApp(dom, win, (data, doc) => renderReport(data, doc, brokenRegistry));
    dom.elements["#website-url"].value = "https://example.com";
    await app.handleSubmit({ preventDefault() {} });

    assert.equal(loggedErrors.length, 1);
    assert.equal(dom.elements["#status-message"].className, "status-message success");
    assert.equal(dom.elements["#score-card"].hidden, false);
    assert.equal(dom.elements["#filter-bar"].hidden, false);
    assert.equal(dom.elements["#check-grid"].hidden, false);

    const gridHtml = dom.elements["#check-grid"].innerHTML;
    assert.equal((gridHtml.match(/<article class="check-card/g) || []).length, 7);
    assert.ok(gridHtml.includes("check-card--error"), "Expected fallback error card class");
    assert.ok(gridHtml.includes("Render error"), "Expected Render error badge");
    assert.ok(gridHtml.includes("Simulated schema adapter crash"), "Expected error message in diagnostics");
    assert.ok(gridHtml.includes('data-action="inspect-json"'), "Expected Inspect raw JSON button");

    // Raw JSON panel and Copy JSON remain functional
    assert.equal(dom.elements["#copy-button"].hidden, false);
    assert.equal(dom.elements["#copy-button"].disabled, false);

    // Clicking Inspect raw JSON opens technical details and focuses response output
    const gridClickListener = dom.elements["#check-grid"].getListener("click");
    const fakeActionBtn = { closest: (sel) => (sel === '[data-action="inspect-json"]' ? fakeActionBtn : null) };
    gridClickListener({ target: fakeActionBtn });
    assert.equal(dom.elements["#technical-details"].open, true);
    assert.equal(dom.elements["#response-output"].focused, true);
  } finally {
    console.error = origConsoleError;
  }
});

test("single malformed null sub-report degrades only that card instead of failing the whole report", () => {
  const dom = createFakeDom();
  const fixture = createBaseAuditFixture();
  fixture.provenance = null;

  const loggedErrors = [];
  const origConsoleError = console.error;
  console.error = (...args) => loggedErrors.push(args);

  try {
    renderReport(fixture, dom);
    assert.equal(loggedErrors.length, 1);
    const gridHtml = dom.elements["#check-grid"].innerHTML;
    assert.equal((gridHtml.match(/<article class="check-card/g) || []).length, 7);
    assert.equal((gridHtml.match(/check-card--error/g) || []).length, 1);
    // 4 passed out of 7 (provenance failed to render) -> 57/100
    assert.equal(dom.elements["#passed-count"].textContent, 4);
    assert.equal(dom.elements["#attention-count"].textContent, 3);
    assert.equal(dom.elements["#score-value"].textContent, 57);
  } finally {
    console.error = origConsoleError;
  }
});

test("buildJavaScriptCard displays primary-content metrics and heading parity", () => {
  const card = buildJavaScriptCard(
    {
      raw_word_count: 150,
      rendered_word_count: 180,
      raw_to_rendered_ratio: 0.833,
      js_reliant: true,
      rendering_available: true,
      error: null,
      raw_primary_word_count: 60,
      rendered_primary_word_count: 90,
      primary_raw_to_rendered_ratio: 0.667,
      raw_primary_heading_count: 0,
      rendered_primary_heading_count: 3,
      primary_heading_parity: false,
    },
    true,
    false,
  );

  assert.equal(card.state, "fail");
  assert.match(card.detail, /60 primary words in raw HTML/);
  assert.ok(card.items.some((i) => i.text === "67% primary ratio" && i.tone === "neutral"));
  assert.ok(card.items.some((i) => i.text === "0/3 headings" && i.tone === "fail"));
  assert.ok(
    card.diagnostics.some(
      (d) => d.label === "Primary headings" && d.value === "0/3 · Missing in raw HTML" && d.tone === "fail",
    ),
  );
  assert.ok(
    card.diagnostics.some((d) => d.label === "Primary content (raw)" && d.value === "60 words"),
  );
});

test("buildContentStructureCard renders chunkability score and error/warning severity chips", () => {
  const failingCard = buildContentStructureCard({
    landmarks: { main: 1, article: 0 },
    has_primary_landmark: true,
    heading_counts: { h1: 0, h2: 0 },
    h1_count: 0,
    skipped_heading_levels: [],
    heading_hierarchy_valid: false,
    list_count: 0,
    data_table_count: 0,
    faq_count: 0,
    total_word_count: 50,
    main_content_word_count: 0,
    content_density: 0.0,
    passed: false,
    chunkability_score: 25,
    findings: [
      { code: "missing_title", severity: "error", message: "Missing a non-empty <title> element in <head>." },
      { code: "empty_primary_content", severity: "error", message: "Primary content scope (<main>/<article>) contains no readable text." },
      { code: "missing_meta_description", severity: "warning", message: 'Missing a non-empty <meta name="description"> tag in <head>.' },
    ],
    issues: [
      "Missing a non-empty <title> element in <head>.",
      "Primary content scope (<main>/<article>) contains no readable text.",
      'Missing a non-empty <meta name="description"> tag in <head>.',
    ],
    has_title: false,
    has_meta_description: false,
  });

  assert.equal(failingCard.state, "fail");
  assert.equal(failingCard.label, "Needs fixes");
  assert.ok(failingCard.items.some((i) => i.text === "Score 25/100" && i.tone === "fail"));
  assert.ok(failingCard.items.some((i) => i.text === "2 errors" && i.tone === "fail"));
  assert.ok(failingCard.items.some((i) => i.text === "1 warning" && i.tone === "warn"));
  assert.ok(
    failingCard.diagnostics.some(
      (d) => d.text === "[Error] Missing a non-empty <title> element in <head>." && d.tone === "fail",
    ),
  );
  assert.ok(
    failingCard.diagnostics.some(
      (d) => d.text === '[Warning] Missing a non-empty <meta name="description"> tag in <head>.' && d.tone === "warn",
    ),
  );

  const passingWithWarningCard = buildContentStructureCard({
    landmarks: { main: 1 },
    has_primary_landmark: true,
    heading_counts: { h1: 1, h2: 1 },
    h1_count: 1,
    skipped_heading_levels: [],
    heading_hierarchy_valid: true,
    list_count: 1,
    data_table_count: 0,
    faq_count: 0,
    total_word_count: 250,
    main_content_word_count: 220,
    content_density: 0.88,
    passed: true,
    chunkability_score: 87,
    findings: [
      {
        code: "oversized_paragraphs",
        severity: "warning",
        message: "Found 1 oversized paragraph(s) exceeding 150 words (max 170 words).",
      },
    ],
    issues: ["Found 1 oversized paragraph(s) exceeding 150 words (max 170 words)."],
    paragraph_count: 2,
    max_paragraph_word_count: 170,
    oversized_paragraph_count: 1,
    has_title: true,
    has_meta_description: true,
  });

  assert.equal(passingWithWarningCard.state, "pass");
  assert.equal(passingWithWarningCard.label, "Passed");
  assert.match(passingWithWarningCard.summary, /passed with 1 warning/i);
  assert.ok(passingWithWarningCard.items.some((i) => i.text === "Score 87/100" && i.tone === "pass"));
  assert.ok(passingWithWarningCard.items.some((i) => i.text === "1 warning" && i.tone === "warn"));
});

test("frontend/index.html declares inline URL error, assertive error alert, focusable result title, and polite filter status", () => {
  const html = fs.readFileSync(path.join(__dirname, "index.html"), "utf8");
  assert.match(html, /<form id="audit-form"[^>]*novalidate/);
  assert.match(html, /<p id="website-url-error"[^>]*role="alert"[^>]*hidden/);
  assert.match(html, /<h2 id="result-title"[^>]*tabindex="-1"/);
  assert.match(html, /<p id="status-message"[^>]*role="status"[^>]*aria-live="polite"/);
  assert.match(html, /<p id="error-alert"[^>]*role="alert"[^>]*aria-live="assertive"[^>]*tabindex="-1"[^>]*hidden/);
  assert.match(html, /<p id="filter-status"[^>]*role="status"[^>]*aria-live="polite"/);
});

test("inline URL validation keeps #result-panel hidden, links aria-invalid and aria-describedby, focuses #website-url, and clears on input", async () => {
  const dom = createFakeDom("https://api.example.test");
  let fetchCalled = false;
  const win = createFakeWindow(async () => {
    fetchCalled = true;
    return { ok: true, status: 200, async json() { return createBaseAuditFixture(); } };
  });

  const app = initApp(dom, win, renderReport);
  dom.elements["#website-url"].value = "ftp://example.com";
  await app.handleSubmit({ preventDefault() {} });

  assert.equal(fetchCalled, false);
  assert.equal(dom.elements["#result-panel"].hidden, true);
  assert.equal(dom.elements["#website-url"].getAttribute("aria-invalid"), "true");
  assert.equal(dom.elements["#website-url"].getAttribute("aria-describedby"), "website-url-error website-url-hint");
  assert.equal(dom.elements["#website-url-error"].hidden, false);
  assert.match(dom.elements["#website-url-error"].textContent, /Only http:\/\/ and https:\/\/ URLs are supported/i);
  assert.equal(dom.activeElement, dom.elements["#website-url"]);

  // Editing #website-url clears aria-invalid, restores aria-describedby, and hides #website-url-error
  dom.elements["#website-url"].value = "https://example.com";
  dom.elements["#website-url"].getListener("input")();
  assert.equal(dom.elements["#website-url"].getAttribute("aria-invalid"), null);
  assert.equal(dom.elements["#website-url"].getAttribute("aria-describedby"), "website-url-hint");
  assert.equal(dom.elements["#website-url-error"].hidden, true);
  assert.equal(dom.elements["#website-url-error"].textContent, "");
});

test("setLoading uses aria-disabled instead of disabled to retain focus and guards duplicate submissions", async () => {
  const dom = createFakeDom("https://api.example.test");
  const fixture = createBaseAuditFixture();
  let resolveFetch;
  let fetchCalls = 0;
  const win = createFakeWindow(
    () =>
      new Promise((resolve) => {
        fetchCalls += 1;
        resolveFetch = resolve;
      }),
  );

  const app = initApp(dom, win, renderReport);
  dom.elements["#website-url"].value = "https://example.com";
  dom.elements["#submit-button"].focus();

  const firstSubmit = app.handleSubmit({ preventDefault() {} });

  // While loading: button is NOT natively disabled, uses aria-disabled="true", keeps focus
  assert.equal(dom.elements["#submit-button"].disabled, false);
  assert.equal(dom.elements["#submit-button"].getAttribute("aria-disabled"), "true");
  assert.equal(dom.elements["#submit-button"].getAttribute("aria-busy"), "true");
  assert.equal(dom.activeElement, dom.elements["#submit-button"]);
  assert.equal(dom.elements["#status-message"].className, "status-message loading");
  assert.equal(dom.elements["#error-alert"].hidden, true);

  // Second submit while loading is ignored
  await app.handleSubmit({ preventDefault() {} });
  assert.equal(fetchCalls, 1);

  resolveFetch({
    ok: true,
    status: 200,
    async json() {
      return fixture;
    },
  });
  await firstSubmit;

  // After completion: aria-disabled cleared, polite status updated, focus moved to #result-title
  assert.equal(dom.elements["#submit-button"].disabled, false);
  assert.equal(dom.elements["#submit-button"].getAttribute("aria-disabled"), null);
  assert.equal(dom.elements["#submit-button"].getAttribute("aria-busy"), "false");
  assert.equal(dom.elements["#status-message"].className, "status-message success");
  assert.equal(dom.elements["#error-alert"].hidden, true);
  assert.equal(dom.activeElement, dom.elements["#result-title"]);
});

test("HTTP 502 error announces assertively in #error-alert and moves focus to #error-alert", async () => {
  const dom = createFakeDom("https://api.example.test");
  const win = createFakeWindow(async () => ({
    ok: false,
    status: 502,
    async json() {
      return { detail: "Upstream gateway timeout." };
    },
  }));

  const app = initApp(dom, win, renderReport);
  dom.elements["#website-url"].value = "https://example.com";
  await app.handleSubmit({ preventDefault() {} });

  assert.equal(dom.elements["#result-panel"].hidden, false);
  assert.equal(dom.elements["#error-alert"].hidden, false);
  assert.equal(dom.elements["#error-alert"].textContent, "Upstream gateway timeout.");
  assert.equal(dom.elements["#status-message"].textContent, "");
  assert.equal(dom.activeElement, dom.elements["#error-alert"]);
});

test("clipboard failure announces in #error-alert without stealing focus and clipboard success restores polite status", async () => {
  const dom = createFakeDom("https://api.example.test");
  const fixture = createBaseAuditFixture();
  let failCopy = true;
  const win = createFakeWindow(async () => ({
    ok: true,
    status: 200,
    async json() {
      return fixture;
    },
  }));
  win.navigator.clipboard.writeText = async (text) => {
    if (failCopy) throw new Error("Clipboard denied");
    win.copied.push(text);
  };

  const app = initApp(dom, win, renderReport);
  dom.elements["#website-url"].value = "https://example.com";
  await app.handleSubmit({ preventDefault() {} });

  dom.elements["#copy-button"].focus();
  await dom.elements["#copy-button"].getListener("click")();
  assert.equal(dom.elements["#error-alert"].hidden, false);
  assert.equal(dom.elements["#error-alert"].textContent, "Could not copy audit JSON to clipboard.");
  assert.equal(dom.activeElement, dom.elements["#copy-button"]);

  failCopy = false;
  await dom.elements["#copy-button"].getListener("click")();
  assert.equal(dom.elements["#error-alert"].hidden, true);
  assert.equal(dom.elements["#status-message"].className, "status-message success");
  assert.equal(dom.elements["#status-message"].textContent, "Audit JSON copied to clipboard.");
});

test("applyFilter updates #filter-status polite live region with visible counts and empty state", () => {
  const dom = createFakeDom();
  const fixture = createBaseAuditFixture();
  renderReport(fixture, dom);

  assert.equal(dom.elements["#filter-status"].textContent, "Showing all 7 checks.");

  applyFilter("attention", dom);
  assert.equal(dom.elements["#filter-status"].textContent, "Showing 2 checks needing attention.");

  applyFilter("passed", dom);
  assert.equal(dom.elements["#filter-status"].textContent, "Showing 5 passed checks.");

  // All checks passing -> Needs attention filter yields empty state announcement
  const allPassing = createBaseAuditFixture();
  allPassing.llms.passed = true;
  allPassing.llms.files[0].valid_markdown = true;
  allPassing.schema.passed = true;
  allPassing.schema.invalid_script_count = 0;
  allPassing.schema.script_count = 1;
  allPassing.schema.valid_context_count = 1;
  allPassing.schema.entity_checks = [{ entity_type: "Organization", complete: true, missing_properties: [] }];
  allPassing.schema.issues = [];
  renderReport(allPassing, dom);

  applyFilter("attention", dom);
  assert.equal(dom.getEmptyState().hidden, false);
  assert.equal(dom.elements["#filter-status"].textContent, "No checks match this filter.");
});

