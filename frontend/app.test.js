const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");

const {
  RENDER_ERROR_MESSAGE,
  escapeHtml,
  buildRobotsCard,
  buildLlmsCard,
  buildJavaScriptCard,
  buildSchemaCard,
  buildContentStructureCard,
  buildProvenanceCard,
  buildDiscoveryCard,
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
  };
}

function createFakeDom(apiUrl = "/") {
  const submitButton = createFakeElement("button");
  submitButton._buttonLabel = createFakeElement("span");
  const apiMeta = createFakeElement("meta");
  apiMeta.content = apiUrl;

  const elements = {
    "#audit-form": createFakeElement("form"),
    "#website-url": createFakeElement("input"),
    "#submit-button": submitButton,
    "#result-panel": createFakeElement("section"),
    "#response-output": createFakeElement("pre"),
    "#status-message": createFakeElement("p"),
    "#copy-button": createFakeElement("button"),
    "#report-content": createFakeElement("div"),
    "#score-card": createFakeElement("section"),
    "#result-url": createFakeElement("p"),
    "#check-grid": createFakeElement("div"),
    "#technical-details": createFakeElement("details"),
    "#score-value": createFakeElement("strong"),
    "#score-ring": createFakeElement("div"),
    "#passed-count": createFakeElement("strong"),
    "#attention-count": createFakeElement("strong"),
    "#score-title": createFakeElement("h3"),
    "#score-description": createFakeElement("p"),
    'meta[name="geo-audit-api-url"]': apiMeta,
  };

  elements["#result-panel"].hidden = true;
  elements["#report-content"].hidden = true;
  elements["#copy-button"].hidden = true;

  return {
    elements,
    querySelector(selector) {
      return elements[selector] || null;
    },
  };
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
  const expectedTitles = [
    "AI crawler access",
    "LLM guidance",
    "JavaScript reliance",
    "Structured data",
    "Content structure",
    "Provenance &amp; freshness",
    "Sitemap &amp; feeds",
  ];
  for (const title of expectedTitles) {
    assert.ok(gridHtml.includes(`<h3>${title}</h3>`), `Expected card title ${title} in check-grid`);
  }
  assert.equal((gridHtml.match(/<article class="check-card">/g) || []).length, 7);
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
  assert.ok(card.items.some((i) => i.tone === "fail" && i.text.includes("noindex")));
  assert.ok(card.items.some((i) => i.tone === "fail" && i.text.includes("noai")));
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
  assert.ok(card.items.some((i) => i.text === "Search · GPTBot Allowed" && i.tone === "pass"));
  assert.ok(card.items.some((i) => i.text === "Training · CCBot Blocked" && i.tone === "neutral"));
  assert.equal(card.items.filter((i) => i.tone === "fail").length, 0);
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
  assert.ok(card.items.some((i) => i.text === "Missing Markdown links" && i.tone === "fail"));
  assert.ok(!card.items.some((i) => i.text.includes("· Valid") && i.tone === "pass"));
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
  assert.ok(incompleteCard.items.some((i) => i.text === "Article missing headline, author" && i.tone === "fail"));
  assert.ok(incompleteCard.items.some((i) => i.text === "No entity links" && i.tone === "warn"));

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
  assert.ok(structureCard.items.some((i) => i.text.includes("Skipped headings · h1 -> h3") && i.tone === "warn"));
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
    assert.equal(dom.elements["#status-message"].className, "status-message error");
    assert.equal(dom.elements["#status-message"].textContent, RENDER_ERROR_MESSAGE);
    assert.doesNotMatch(dom.elements["#status-message"].textContent, /Could not connect to the API/i);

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

  assert.equal(dom.elements["#status-message"].className, "status-message error");
  assert.match(dom.elements["#status-message"].textContent, /Could not connect to the API/i);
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
