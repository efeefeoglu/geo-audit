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
let copyResetTimeoutId = null;

const DEFAULT_ERROR_MESSAGE =
  "The audit could not be completed. Please check the URL and try again.";

function clearCopyResetTimeout() {
  if (copyResetTimeoutId !== null) {
    window.clearTimeout(copyResetTimeoutId);
    copyResetTimeoutId = null;
  }
}

function scheduleCopyButtonReset() {
  clearCopyResetTimeout();
  copyResetTimeoutId = window.setTimeout(() => {
    copyButton.textContent = "Copy JSON";
    copyResetTimeoutId = null;
  }, 1600);
}

function normalizeAuditUrl(rawValue) {
  const trimmed = String(rawValue ?? "").trim();
  if (!trimmed) {
    throw new Error("Please enter a website URL.");
  }

  let candidate = trimmed;
  if (trimmed.startsWith("//")) {
    candidate = `https:${trimmed}`;
  } else {
    const hasExplicitScheme =
      /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed) ||
      /^[a-zA-Z][a-zA-Z0-9+.-]*:(?!\d+(?:$|[/?#]))/.test(trimmed);
    if (!hasExplicitScheme) {
      candidate = `https://${trimmed}`;
    }
  }

  let parsed;
  try {
    parsed = new URL(candidate);
  } catch {
    throw new Error("Please enter a valid http:// or https:// URL (for example, https://example.com).");
  }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error("Only http:// and https:// URLs are supported.");
  }

  return parsed.href;
}

function formatApiError(data) {
  if (!data || typeof data !== "object") return DEFAULT_ERROR_MESSAGE;

  const { detail } = data;
  if (typeof detail === "string" && detail.trim()) {
    return detail.trim();
  }

  if (Array.isArray(detail)) {
    const messages = detail
      .map((item) => {
        if (typeof item === "string") return item.trim();
        if (item && typeof item === "object") {
          if (typeof item.msg === "string") return item.msg.trim();
          if (typeof item.message === "string") return item.message.trim();
        }
        return "";
      })
      .filter(Boolean);
    if (messages.length) return messages.join("; ");
  }

  if (detail && typeof detail === "object") {
    if (typeof detail.msg === "string" && detail.msg.trim()) return detail.msg.trim();
    if (typeof detail.message === "string" && detail.message.trim()) return detail.message.trim();
  }

  return DEFAULT_ERROR_MESSAGE;
}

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

function renderCard({ icon, title, state, label, summary, detail, notes = [], items = [] }) {
  const noteList = notes.length
    ? `<ul class="check-notes">${notes
        .map((note) => `<li class="check-note ${escapeHtml(note.tone || "info")}">${escapeHtml(note.text)}</li>`)
        .join("")}</ul>`
    : "";
  const itemList = items.length
    ? `<ul class="agent-list">${items.map((item) => `<li>${escapeHtml(item)}</li>`).join("")}</ul>`
    : "";
  return `<article class="check-card">
    <div class="check-card-top">
      <div class="check-card-title"><span class="check-icon" aria-hidden="true">${icon}</span><h3>${escapeHtml(title)}</h3></div>
      <span class="badge ${state}">${escapeHtml(label)}</span>
    </div>
    <p class="check-summary">${escapeHtml(summary)}</p>
    <p class="check-detail">${escapeHtml(detail)}</p>${noteList}${itemList}
  </article>`;
}

function buildSchemaCard(schema) {
  const schemaPass =
    typeof schema.passed === "boolean"
      ? schema.passed
      : schema.script_count > 0 && schema.invalid_script_count === 0;
  const entityChecks = Array.isArray(schema.entity_checks) ? schema.entity_checks : [];
  const incompleteChecks = entityChecks.filter((check) => !check.complete && check.missing_properties?.length);
  const renderedOnlyTypes = Array.isArray(schema.rendered_only_types) ? schema.rendered_only_types : [];
  const issues = Array.isArray(schema.issues) ? schema.issues : [];
  const detectedTypes = schema.types.length ? schema.types : ["No schema types found"];

  let summary;
  if (schemaPass) {
    summary = `${schema.script_count} valid schema block${schema.script_count === 1 ? "" : "s"} found`;
  } else if (schema.script_count === 0 && renderedOnlyTypes.length > 0) {
    summary = "Structured data only appears after JavaScript rendering";
  } else {
    summary = "Add or fix Schema.org markup";
  }

  let detail;
  if (schemaPass) {
    detail = "Structured data declares a valid Schema.org context and required entity properties.";
  } else if (schema.invalid_script_count) {
    detail = `${schema.invalid_script_count} invalid JSON-LD block(s) need attention.`;
  } else if (issues.length) {
    detail = issues[0];
  } else {
    detail = "No JSON-LD structured data was detected.";
  }

  const notes = [];
  if (schema.script_count > 0) {
    notes.push({
      tone: schema.has_entity_links ? "ok" : "warn",
      text: schema.has_entity_links
        ? "Entity links found (@id, sameAs, publisher, or author)."
        : "No entity provenance links (@id, sameAs, publisher, or author) detected.",
    });
  }
  for (const check of incompleteChecks) {
    notes.push({
      tone: "warn",
      text: `${check.entity_type} missing required properties: ${check.missing_properties.join(", ")}.`,
    });
  }
  if (renderedOnlyTypes.length > 0) {
    notes.push({
      tone: "warn",
      text: `Rendered-only markup warning: ${renderedOnlyTypes.join(", ")} appeared only after JavaScript execution.`,
    });
  } else if (schema.rendered_only_types === null) {
    notes.push({
      tone: "info",
      text: "Rendered-DOM JSON-LD comparison was unavailable.",
    });
  }

  return {
    icon: "◇",
    title: "Structured data",
    state: schemaPass ? "pass" : "warn",
    label: schemaPass ? "Passed" : "Improve",
    summary,
    detail,
    notes,
    items: detectedTypes,
  };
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
  const schemaPass =
    typeof data.schema.passed === "boolean"
      ? data.schema.passed
      : data.schema.script_count > 0 && data.schema.invalid_script_count === 0;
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

  const allowedAgents = data.robots.agents.filter((agent) => agent.status === "allowed").map((agent) => agent.agent);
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
    buildSchemaCard(data.schema),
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
  clearCopyResetTimeout();
  displayedResponse = JSON.stringify(data, null, 2);
  responseOutput.textContent = displayedResponse;
  resultPanel.hidden = false;
  reportContent.classList.remove("is-stale");
  reportContent.setAttribute("aria-busy", "false");
  copyButton.textContent = "Copy JSON";
  copyButton.hidden = isError;
  copyButton.disabled = isError;
  reportContent.hidden = isError;
  resultUrl.textContent = isError ? "" : (data.final_url || data.requested_url);
  statusMessage.className = `status-message ${isError ? "error" : "success"}`;
  statusMessage.textContent = isError
    ? formatApiError(data)
    : "Audit complete — here’s how your site performed.";
  if (!isError) renderReport(data);
  resultPanel.scrollIntoView({ behavior: "smooth", block: "start" });
}

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  if (!form.reportValidity()) return;

  let normalizedUrl;
  try {
    normalizedUrl = normalizeAuditUrl(urlInput.value);
  } catch (error) {
    showResponse({ detail: error.message }, true);
    return;
  }

  setLoading(true);
  clearCopyResetTimeout();
  copyButton.textContent = "Copy JSON";
  copyButton.disabled = true;
  resultPanel.hidden = false;
  reportContent.classList.add("is-stale");
  reportContent.setAttribute("aria-busy", "true");
  statusMessage.className = "status-message loading";
  statusMessage.textContent = `Auditing ${normalizedUrl}...`;

  try {
    const response = await fetch(`${apiBaseUrl}/api/audit`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: normalizedUrl }),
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
  if (copyButton.disabled || !displayedResponse) return;

  try {
    if (!navigator.clipboard || typeof navigator.clipboard.writeText !== "function") {
      throw new Error("Clipboard API unavailable");
    }
    await navigator.clipboard.writeText(displayedResponse);
    copyButton.textContent = "Copied";
    statusMessage.className = "status-message success";
    statusMessage.textContent = "Audit JSON copied to clipboard.";
  } catch {
    copyButton.textContent = "Copy failed";
    statusMessage.className = "status-message error";
    statusMessage.textContent = "Could not copy audit JSON to clipboard.";
  } finally {
    scheduleCopyButtonReset();
  }
});
