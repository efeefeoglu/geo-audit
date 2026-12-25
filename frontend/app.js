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

function pluralize(count, singular, plural = `${singular}s`) {
  return `${count} ${count === 1 ? singular : plural}`;
}

function getPathLabel(url) {
  try {
    return new URL(url).pathname || url;
  } catch {
    return String(url);
  }
}

function renderCard({ icon, title, state, label, summary, detail, items = [] }) {
  const itemList = items.length
    ? `<ul class="chip-list">${items
        .map((item) => {
          const chip = typeof item === "string" ? { text: item, tone: "neutral" } : item;
          const tone = ["pass", "fail", "warn", "neutral"].includes(chip.tone) ? chip.tone : "neutral";
          return `<li class="chip chip-${tone}">${escapeHtml(chip.text)}</li>`;
        })
        .join("")}</ul>`
    : "";
  return `<article class="check-card">
    <div>
      <div class="check-card-top">
        <div class="check-card-title"><span class="check-icon" aria-hidden="true">${icon}</span><h3>${escapeHtml(title)}</h3></div>
        <span class="badge ${state}">${escapeHtml(label)}</span>
      </div>
      <p class="check-summary">${escapeHtml(summary)}</p>
      <p class="check-detail">${escapeHtml(detail)}</p>
    </div>${itemList}
  </article>`;
}

function buildRobotsCard(robots) {
  const agents = robots.agents || [];
  if (robots.error) {
    return {
      icon: "◎",
      title: "AI crawler access",
      state: "fail",
      label: "Check failed",
      summary: "Could not check robots.txt",
      detail: `robots.txt check failed (${robots.error}). Crawler access could not be verified.`,
      items: agents.map((agent) => ({ text: `Unknown · ${agent.agent}`, tone: "neutral" })),
    };
  }

  const statusOrder = { blocked: 0, unknown: 1, allowed: 2 };
  const sortedAgents = [...agents].sort(
    (a, b) => (statusOrder[a.status] ?? 1) - (statusOrder[b.status] ?? 1),
  );
  const blockedCount = sortedAgents.filter((agent) => agent.status === "blocked").length;

  const items = sortedAgents.map((agent) => {
    if (agent.status === "blocked") {
      return { text: `Blocked · ${agent.agent}`, tone: "fail" };
    }
    if (agent.status === "allowed") {
      return { text: `Allowed · ${agent.agent}`, tone: "pass" };
    }
    return { text: `Unknown · ${agent.agent}`, tone: "neutral" };
  });

  if (robots.passed) {
    return {
      icon: "◎",
      title: "AI crawler access",
      state: "pass",
      label: "Passed",
      summary: "AI crawlers can access your site",
      detail: robots.found
        ? "Based on the rules published in your robots.txt file."
        : "No robots.txt was found, so crawlers are allowed by default.",
      items,
    };
  }

  return {
    icon: "◎",
    title: "AI crawler access",
    state: "fail",
    label: "Blocked",
    summary: blockedCount
      ? `${blockedCount} of ${sortedAgents.length} AI crawlers ${blockedCount === 1 ? "is" : "are"} blocked`
      : "One or more AI crawlers are restricted",
    detail: robots.found
      ? "Based on the rules published in your robots.txt file."
      : "Robots rules could not be confirmed.",
    items,
  };
}

function buildLlmsCard(llms) {
  const files = llms.files || [];
  const items = files.map((file) => {
    const path = getPathLabel(file.url);
    if (file.found && file.has_h1) {
      return { text: `${path} · Valid`, tone: "pass" };
    }
    if (file.found && !file.has_h1) {
      return { text: `${path} · Missing H1`, tone: "warn" };
    }
    if (!file.error || file.error === "HTTP 404") {
      return { text: `${path} · Not found`, tone: "neutral" };
    }
    return { text: `${path} · Error (${file.error})`, tone: "fail" };
  });

  if (llms.passed) {
    return {
      icon: "≡",
      title: "LLM guidance",
      state: "pass",
      label: "Passed",
      summary: "Valid LLM guidance is available",
      detail: "At least one guidance file contains a clear Markdown heading.",
      items,
    };
  }

  const missingH1File = files.find((file) => file.found && !file.has_h1);
  if (missingH1File) {
    const fileName = getPathLabel(missingH1File.url).replace(/^\//, "") || "llms.txt";
    return {
      icon: "≡",
      title: "LLM guidance",
      state: "warn",
      label: "Improve",
      summary: `Add an H1 heading to ${fileName}`,
      detail: `An ${fileName} file was found, but it needs a top-level Markdown heading (# Title).`,
      items,
    };
  }

  const errorFiles = files.filter((file) => !file.found && file.error && file.error !== "HTTP 404");
  if (errorFiles.length) {
    const errorSummary = errorFiles
      .map((file) => `${getPathLabel(file.url)} (${file.error})`)
      .join(", ");
    return {
      icon: "≡",
      title: "LLM guidance",
      state: "fail",
      label: "Check failed",
      summary: "Could not check LLM guidance files",
      detail: `Fetching guidance files failed: ${errorSummary}.`,
      items,
    };
  }

  return {
    icon: "≡",
    title: "LLM guidance",
    state: "warn",
    label: "Improve",
    summary: "Add an llms.txt file",
    detail: "No llms.txt or llms-full.txt file was found. A valid llms.txt helps AI systems understand your most important content.",
    items,
  };
}

function buildJavaScriptCard(javascript, jsKnown, jsPass) {
  const rawWords = javascript.raw_word_count ?? 0;

  if (!jsKnown) {
    const errorDetail = javascript.error || "This check could not run in the current environment.";
    return {
      icon: "⌁",
      title: "JavaScript reliance",
      state: "warn",
      label: "Not tested",
      summary: "Rendering was unavailable",
      detail: errorDetail,
      items: [
        { text: `Source HTML · ${pluralize(rawWords, "word")}`, tone: "neutral" },
        { text: "Browser rendering unavailable", tone: "warn" },
      ],
    };
  }

  const renderedWords = javascript.rendered_word_count ?? 0;
  const hasRatio =
    javascript.raw_to_rendered_ratio !== null && javascript.raw_to_rendered_ratio !== undefined;
  const ratioPercent = hasRatio ? Math.round(javascript.raw_to_rendered_ratio * 100) : null;
  const ratioSuffix = ratioPercent !== null ? ` (${ratioPercent}% HTML coverage)` : "";

  const items = [];
  if (ratioPercent !== null) {
    const thresholdNote =
      renderedWords === 0
        ? "No rendered words"
        : jsPass
          ? "Above 20% threshold"
          : "Below 20% threshold";
    items.push({
      text: `${ratioPercent}% raw ratio · ${thresholdNote}`,
      tone: jsPass ? "pass" : "fail",
    });
  }

  return {
    icon: "⌁",
    title: "JavaScript reliance",
    state: jsPass ? "pass" : "fail",
    label: jsPass ? "Passed" : "High reliance",
    summary: jsPass
      ? "Key content is available without JavaScript"
      : "Important content may require JavaScript",
    detail: `${pluralize(rawWords, "word")} in source HTML · ${renderedWords} after rendering${ratioSuffix}.`,
    items,
  };
}

function buildSchemaCard(schema, schemaPass) {
  const keyEntities = schema.key_entities || {};
  const keyEntries = Object.entries(keyEntities);
  const presentCount = keyEntries.filter(([, present]) => Boolean(present)).length;
  const keySummary = keyEntries.length
    ? `${presentCount} of ${keyEntries.length} key entities detected.`
    : "";

  const items = keyEntries.map(([entity, present]) => ({
    text: `${present ? "Present" : "Missing"} · ${entity}`,
    tone: present ? "pass" : "warn",
  }));

  const extraTypes = (schema.types || []).filter((type) => !(type in keyEntities));
  for (const type of extraTypes) {
    items.push({ text: `Detected · ${type}`, tone: "neutral" });
  }

  let detail;
  if (schemaPass) {
    detail = `${keySummary} Structured data helps machines identify the entities on your page.`.trim();
  } else if (schema.invalid_script_count) {
    const invalidLabel = `${pluralize(schema.invalid_script_count, "invalid JSON-LD block")} ${schema.invalid_script_count === 1 ? "needs" : "need"} attention.`;
    detail = `${invalidLabel} ${keySummary}`.trim();
  } else {
    detail = `No JSON-LD structured data was detected. ${keySummary}`.trim();
  }

  return {
    icon: "◇",
    title: "Structured data",
    state: schemaPass ? "pass" : "warn",
    label: schemaPass ? "Passed" : "Improve",
    summary: schemaPass
      ? `${pluralize(schema.script_count, "valid schema block")} found`
      : "Add or fix Schema.org markup",
    detail,
    items,
  };
}

function renderReport(data) {
  const robotsPass = data.robots.passed;
  const llmsPass = data.llms.passed;
  const jsKnown = data.javascript.rendering_available !== false && data.javascript.js_reliant !== null;
  const jsPass = jsKnown && !data.javascript.js_reliant;
  const schemaPass = data.schema.script_count > 0 && data.schema.invalid_script_count === 0;
  const results = [robotsPass, llmsPass, jsKnown ? jsPass : null, schemaPass];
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

  const cards = [
    buildRobotsCard(data.robots),
    buildLlmsCard(data.llms),
    buildJavaScriptCard(data.javascript, jsKnown, jsPass),
    buildSchemaCard(data.schema, schemaPass),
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
