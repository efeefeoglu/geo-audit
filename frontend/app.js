const form = document.querySelector("#audit-form");
const urlInput = document.querySelector("#website-url");
const submitButton = document.querySelector("#submit-button");
const resultPanel = document.querySelector("#result-panel");
const responseOutput = document.querySelector("#response-output");
const statusMessage = document.querySelector("#status-message");
const copyButton = document.querySelector("#copy-button");
const reportContent = document.querySelector("#report-content");
const resultUrl = document.querySelector("#result-url");
const checkGrid = document.querySelector("#check-grid");
const apiBaseUrl = document
  .querySelector('meta[name="geo-audit-api-url"]')
  .content.replace(/\/$/, "");

let displayedResponse = "";

function setLoading(isLoading) {
  submitButton.disabled = isLoading;
  submitButton.classList.toggle("loading", isLoading);
  submitButton.setAttribute("aria-busy", String(isLoading));
}

function escapeHtml(value) {
  const element = document.createElement("span");
  element.textContent = String(value);
  return element.innerHTML;
}

function renderCard({ icon, title, state, label, summary, detail, items = [], bodyHtml = "" }) {
  const itemList = items.length
    ? `<ul class="agent-list">${items.map((item) => `<li>${escapeHtml(item)}</li>`).join("")}</ul>`
    : "";
  return `<article class="check-card">
    <div class="check-card-top">
      <div class="check-card-title"><span class="check-icon" aria-hidden="true">${icon}</span><h3>${escapeHtml(title)}</h3></div>
      <span class="badge ${state}">${escapeHtml(label)}</span>
    </div>
    <p class="check-summary">${escapeHtml(summary)}</p>
    <p class="check-detail">${escapeHtml(detail)}</p>${bodyHtml}${itemList}
  </article>`;
}

const STATUS_META = {
  allowed: { symbol: "✓", label: "Allowed", order: 2 },
  blocked: { symbol: "✕", label: "Blocked", order: 0 },
  unknown: { symbol: "?", label: "Unknown", order: 1 },
};

function formatDirective(item) {
  const sourceLabel = item.source === "x-robots-tag" ? "X-Robots-Tag" : "<meta>";
  const targetPrefix = item.target ? `${item.target}: ` : "";
  return `${targetPrefix}${item.directive} (${sourceLabel})`;
}

function renderAgentPills(agents) {
  const sorted = [...agents].sort((a, b) => {
    const aOrder = (STATUS_META[a.status] || STATUS_META.unknown).order;
    const bOrder = (STATUS_META[b.status] || STATUS_META.unknown).order;
    return aOrder - bOrder;
  });
  return `<ul class="agent-list">${sorted.map((agent) => {
    const status = STATUS_META[agent.status] ? agent.status : "unknown";
    const meta = STATUS_META[status];
    return `<li class="agent-pill status-${status}" title="${escapeHtml(`${agent.agent}: ${meta.label}`)}"><span class="status-symbol" aria-hidden="true">${meta.symbol}</span><span>${escapeHtml(agent.agent)}</span><span class="sr-only"> (${escapeHtml(meta.label)})</span></li>`;
  }).join("")}</ul>`;
}

function renderRobotsBody(robots) {
  const sections = [];
  const directives = Array.isArray(robots.page_directives) ? robots.page_directives : [];
  if (directives.length) {
    const directiveItems = directives
      .map((item) => `<li class="directive-pill">${escapeHtml(formatDirective(item))}</li>`)
      .join("");
    sections.push(
      `<div class="directive-notice" role="note"><p class="crawler-group-label">Page directives detected</p><ul class="agent-list">${directiveItems}</ul></div>`
    );
  }

  const agents = Array.isArray(robots.agents) ? robots.agents : [];
  const hasCategories = agents.some((agent) => agent.category === "search" || agent.category === "training");
  if (hasCategories) {
    const groups = [
      { key: "search", title: "AI search" },
      { key: "training", title: "AI training" },
    ];
    for (const group of groups) {
      const groupAgents = agents.filter((agent) => agent.category === group.key);
      if (!groupAgents.length) continue;
      const blockedCount = groupAgents.filter((agent) => agent.status === "blocked").length;
      const unknownCount = groupAgents.filter((agent) => agent.status === "unknown").length;
      const allowedCount = groupAgents.filter((agent) => agent.status === "allowed").length;
      const statusSummary = unknownCount
        ? `${unknownCount} unknown`
        : blockedCount
          ? `${blockedCount} blocked · ${allowedCount} allowed`
          : `${allowedCount}/${groupAgents.length} allowed`;
      sections.push(
        `<div class="crawler-group"><p class="crawler-group-label">${escapeHtml(group.title)} <span>${escapeHtml(statusSummary)}</span></p>${renderAgentPills(groupAgents)}</div>`
      );
    }
  } else if (agents.length) {
    sections.push(renderAgentPills(agents));
  }

  return sections.join("");
}

function describeEvaluatedTarget(evaluatedUrl) {
  if (!evaluatedUrl) return "this page";
  try {
    const parsed = new URL(evaluatedUrl);
    return parsed.pathname && parsed.pathname !== "/" ? parsed.pathname : "the site root";
  } catch {
    return evaluatedUrl;
  }
}

function renderReport(data) {
  const robotsPass = data.robots.passed;
  const llmsPass = data.llms.passed;
  const llmsFiles = Array.isArray(data.llms.files) ? data.llms.files : [];
  const llmsFoundAny = llmsFiles.some((file) => file.found);
  const llmsTruncatedAny = llmsFiles.some((file) => file.truncated);
  const llmsItems = buildLlmsItems(llmsFiles);
  const jsKnown = data.javascript.rendering_available !== false && data.javascript.js_reliant !== null;
  const jsPass = jsKnown && !data.javascript.js_reliant;
  const schemaPass = data.schema.script_count > 0 && data.schema.invalid_script_count === 0;
  const structure = data.content_structure;
  const structurePass = Boolean(structure && structure.passed);
  const provenance = data.provenance || {};
  const provenancePass = Boolean(provenance.passed);
  const results = [robotsPass, llmsPass, jsKnown ? jsPass : null, schemaPass, structurePass, provenancePass];
  const evaluated = results.filter((value) => value !== null);
  const passed = evaluated.filter(Boolean).length;
  const attention = evaluated.length - passed;
  const score = evaluated.length ? Math.round((passed / evaluated.length) * 100) : 0;

  document.querySelector("#score-value").textContent = score;
  const scoreRing = document.querySelector("#score-ring");
  scoreRing.style.setProperty("--score", `${score}%`);
  scoreRing.setAttribute("aria-label", `${score} out of 100`);
  document.querySelector("#passed-count").textContent = passed;
  document.querySelector("#attention-count").textContent = attention;

  const scoreTitle = score >= 75 ? "AI-ready foundation" : score >= 50 ? "A solid start" : "There’s room to improve";
  const scoreDescription = score >= 75
    ? "Your site gives AI systems strong signals. Review the details below to fine-tune visibility."
    : "Address the highlighted checks to make your content easier for AI systems to find and understand.";
  document.querySelector("#score-title").textContent = scoreTitle;
  document.querySelector("#score-description").textContent = scoreDescription;

  const robotsAgents = Array.isArray(data.robots.agents) ? data.robots.agents : [];
  const blockedSearch = robotsAgents.filter((agent) => agent.status === "blocked" && agent.category !== "training");
  const trainingRestricted = data.robots.training_passed === false;
  const directives = Array.isArray(data.robots.page_directives) ? data.robots.page_directives : [];
  const robotsLabel = !robotsPass
    ? (data.robots.error ? "Unavailable" : "Blocked")
    : (trainingRestricted ? "Search allowed" : "Passed");
  const robotsSummary = data.robots.error
    ? "Could not verify robots.txt rules"
    : !robotsPass
      ? (blockedSearch.length && directives.length
        ? "AI search crawlers and page directives restrict access"
        : blockedSearch.length
          ? "One or more AI search crawlers are blocked"
          : "Page-level directives restrict AI indexing")
      : trainingRestricted
        ? "AI search crawlers allowed; training crawlers restricted"
        : "AI crawlers can access this page";
  const robotsDetail = data.robots.error
    ? `Could not fetch robots.txt (${data.robots.error}). Crawler access is unknown.`
    : data.robots.found
      ? `Evaluated against ${describeEvaluatedTarget(data.robots.evaluated_url)} using robots.txt rules.`
      : "No robots.txt was found, so crawlers are allowed by default.";
  const detectedTypes = data.schema.types.length ? data.schema.types : ["No schema types found"];
  const detectedLandmarks = structure
    ? Object.entries(structure.landmarks || {})
        .filter(([, count]) => count > 0)
        .map(([tag, count]) => `<${tag}> (${count})`)
    : [];
  const structureState = structurePass
    ? "pass"
    : (!structure || !structure.has_primary_landmark || structure.h1_count === 0 ? "fail" : "warn");
  const structureLabel = structurePass ? "Passed" : structureState === "fail" ? "Needs work" : "Improve";
  const structureIssues = structure && Array.isArray(structure.issues) ? structure.issues : [];
  const structureDensityPct = structure ? Math.round((structure.content_density || 0) * 100) : 0;
  const structureItems = structurePass
    ? [...detectedLandmarks, "Valid heading order"]
    : structureIssues;
  const provenanceAuthors = Array.isArray(provenance.authors) ? provenance.authors : [];
  const provenancePublishers = Array.isArray(provenance.publishers) ? provenance.publishers : [];
  const provenanceSameAs = Array.isArray(provenance.same_as) ? provenance.same_as : [];
  const hasTimestamp = Boolean(provenance.published_date || provenance.modified_date || provenance.last_modified);
  const missingProvenanceSignals = [];
  if (!provenance.canonical_url) missingProvenanceSignals.push("canonical URL");
  if (!provenanceAuthors.length && !provenancePublishers.length) missingProvenanceSignals.push("author or publisher attribution");
  if (!hasTimestamp) missingProvenanceSignals.push("valid publication or modification date");

  const provenanceItems = [];
  if (provenance.canonical_url) provenanceItems.push(`Canonical: ${provenance.canonical_url}`);
  provenanceAuthors.forEach((author) => provenanceItems.push(`Author: ${author}`));
  provenancePublishers.forEach((publisher) => provenanceItems.push(`Publisher: ${publisher}`));
  if (provenance.published_date) provenanceItems.push(`Published: ${provenance.published_date}`);
  if (provenance.modified_date) provenanceItems.push(`Modified: ${provenance.modified_date}`);
  if (provenance.last_modified) provenanceItems.push(`Last-Modified: ${provenance.last_modified}`);
  provenanceSameAs.forEach((url) => provenanceItems.push(`sameAs: ${url}`));
  if (!provenanceItems.length) provenanceItems.push("No provenance signals found");
  const cards = [
    {
      icon: "◎", title: "AI crawler access", state: robotsPass ? "pass" : "fail", label: robotsLabel,
      summary: robotsSummary,
      detail: robotsDetail,
      bodyHtml: renderRobotsBody(data.robots),
    },
    {
      icon: "≡", title: "LLM guidance", state: llmsPass ? "pass" : "warn", label: llmsPass ? "Passed" : "Improve",
      summary: llmsSummary,
      detail: llmsDetail,
      items: llmsItems,
    },
    {
      icon: "⌁", title: "JavaScript reliance", state: !jsKnown ? "warn" : jsPass ? "pass" : "fail", label: !jsKnown ? "Not tested" : jsPass ? "Passed" : "High reliance",
      summary: !jsKnown ? "Rendering was unavailable" : jsPass ? "Key content is available without JavaScript" : "Important content may require JavaScript",
      detail: !jsKnown ? "This check could not run in the current environment." : `${data.javascript.raw_word_count} words in source HTML · ${data.javascript.rendered_word_count} after rendering.`,
    },
    {
      icon: "◇", title: "Structured data", state: schemaPass ? "pass" : "warn", label: schemaPass ? "Passed" : "Improve",
      summary: schemaPass ? `${data.schema.script_count} valid schema block${data.schema.script_count === 1 ? "" : "s"} found` : "Add or fix Schema.org markup",
      detail: schemaPass ? "Structured data helps machines identify the entities on your page." : data.schema.invalid_script_count ? `${data.schema.invalid_script_count} invalid JSON-LD block(s) need attention.` : "No JSON-LD structured data was detected.",
      items: detectedTypes,
    },
    {
      icon: "▤", title: "Content structure", state: structureState, label: structureLabel,
      summary: structurePass
        ? "Semantic HTML structure is clear"
        : `${structureIssues.length} structural issue${structureIssues.length === 1 ? "" : "s"} found`,
      detail: structure
        ? `${structureDensityPct}% main-content density · ${structure.h1_count} H1 · ${structure.list_count} list${structure.list_count === 1 ? "" : "s"} · ${structure.data_table_count} table${structure.data_table_count === 1 ? "" : "s"} · ${structure.faq_count} FAQ${structure.faq_count === 1 ? "" : "s"}.`
        : "Content structure metrics were not returned.",
      items: structureItems,
    },
    {
      icon: "◈", title: "Provenance & freshness", state: provenancePass ? "pass" : "warn", label: provenancePass ? "Passed" : "Improve",
      summary: provenancePass ? "Authorship, canonical URL, and freshness verified" : "Missing provenance or freshness signals",
      detail: provenancePass
        ? "Canonical identity, attribution, and timestamps help AI systems verify this page."
        : `Missing: ${missingProvenanceSignals.join(", ")}.`,
      items: provenanceItems,
    },
    {
      icon: "❖",
      title: "Sitemap & feeds",
      state: discoveryPass ? "pass" : (discovery.sitemap_found && !discovery.sitemap_valid ? "fail" : "warn"),
      label: discoveryPass ? "Passed" : "Improve",
      summary: discoverySummary,
      detail: discoveryDetail,
      items: discoveryItems,
    },
  ];
  checkGrid.innerHTML = cards.map(renderCard).join("");
}

function showResponse(data, isError = false) {
  displayedResponse = JSON.stringify(data, null, 2);
  responseOutput.textContent = displayedResponse;
  resultPanel.hidden = false;
  copyButton.hidden = isError;
  reportContent.hidden = isError;
  resultUrl.textContent = isError ? "" : (data.final_url || data.requested_url);
  statusMessage.className = `status-message ${isError ? "error" : "success"}`;
  statusMessage.textContent = isError
    ? (data.detail || "The audit could not be completed. Please check the URL and try again.")
    : "Audit complete — here’s how your site performed.";
  if (!isError) renderReport(data);
  resultPanel.scrollIntoView({ behavior: "smooth", block: "start" });
}

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  if (!form.reportValidity()) return;

  setLoading(true);
  statusMessage.className = "status-message";

  try {
    const response = await fetch(`${apiBaseUrl}/api/audit`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: urlInput.value.trim() }),
    });

    let data;
    try {
      data = await response.json();
    } catch {
      data = { detail: `The server returned an unreadable response (${response.status}).` };
    }

    showResponse(data, !response.ok);
  } catch {
    showResponse(
      { detail: `Could not connect to the API at ${apiBaseUrl}. Make sure the backend is running.` },
      true,
    );
  } finally {
    setLoading(false);
  }
});

copyButton.addEventListener("click", async () => {
  if (!displayedResponse) return;

  try {
    await navigator.clipboard.writeText(displayedResponse);
    copyButton.textContent = "Copied";
    window.setTimeout(() => { copyButton.textContent = "Copy JSON"; }, 1600);
  } catch {
    copyButton.textContent = "Copy failed";
  }
});
