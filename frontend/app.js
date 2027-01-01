const DEFAULT_ERROR_MESSAGE =
  "The audit could not be completed. Please check the URL and try again.";
const RENDER_ERROR_MESSAGE =
  "The audit completed, but the report could not be rendered. You can inspect or copy the raw JSON response below.";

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

function escapeHtml(value) {
  return String(value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function pluralize(count, singular, plural = `${singular}s`) {
  return `${count} ${count === 1 ? singular : plural}`;
}

function getPathLabel(url) {
  try {
    return new URL(url).pathname || String(url);
  } catch {
    return String(url);
  }
}

function normalizeTone(tone) {
  return ["pass", "fail", "warn", "neutral"].includes(tone) ? tone : "neutral";
}

function renderDiagnosticsDrawer(diagnostics = []) {
  if (!Array.isArray(diagnostics) || diagnostics.length === 0) {
    return "";
  }
  const rows = diagnostics
    .map((entry) => {
      if (typeof entry === "string") {
        return `<li class="diagnostic-row diagnostic-row--text"><span class="diagnostic-dot diagnostic-dot--neutral" aria-hidden="true"></span><span>${escapeHtml(entry)}</span></li>`;
      }
      const tone = normalizeTone(entry.tone);
      if (entry.label !== undefined && entry.value !== undefined) {
        return `<li class="diagnostic-row"><span class="diagnostic-label">${escapeHtml(entry.label)}</span><span class="diagnostic-value diagnostic-value--${tone}">${escapeHtml(entry.value)}</span></li>`;
      }
      return `<li class="diagnostic-row diagnostic-row--text"><span class="diagnostic-dot diagnostic-dot--${tone}" aria-hidden="true"></span><span>${escapeHtml(entry.text ?? "")}</span></li>`;
    })
    .join("");

  const signalLabel = pluralize(diagnostics.length, "signal");
  return `<details class="card-diagnostics">
    <summary class="diagnostics-summary">
      <span>Diagnostics (${escapeHtml(signalLabel)})</span>
      <span class="diagnostics-chevron" aria-hidden="true"></span>
    </summary>
    <ul class="diagnostics-list">${rows}</ul>
  </details>`;
}

function renderCard({
  icon,
  title,
  state,
  label,
  summary,
  detail,
  items = [],
  diagnostics = [],
  category = "",
  filterStatus = "",
  isErrorCard = false,
  hasRawJsonLink = false,
}) {
  const safeState = ["pass", "fail", "warn"].includes(state) ? state : "warn";
  const resolvedFilterStatus = filterStatus || (safeState === "pass" ? "passed" : "attention");
  const itemList = items.length
    ? `<ul class="chip-list">${items
        .map((item) => {
          const chip = typeof item === "string" ? { text: item, tone: "neutral" } : item;
          const tone = normalizeTone(chip.tone);
          return `<li class="chip chip-${tone}">${escapeHtml(chip.text)}</li>`;
        })
        .join("")}</ul>`
    : "";
  const rawJsonAction = hasRawJsonLink
    ? `<button type="button" class="inspect-json-link" data-action="inspect-json">Inspect raw JSON</button>`
    : "";
  const diagnosticsDrawer = renderDiagnosticsDrawer(diagnostics);
  const errorClass = isErrorCard ? " check-card--error" : "";
  const categoryAttr = category ? ` data-category="${escapeHtml(category)}"` : "";

  return `<article class="check-card${errorClass}"${categoryAttr} data-filter-status="${escapeHtml(resolvedFilterStatus)}">
    <div>
      <div class="check-card-top">
        <div class="check-card-title"><span class="check-icon" aria-hidden="true">${icon}</span><h4>${escapeHtml(title)}</h4></div>
        <span class="badge ${safeState}">${escapeHtml(label)}</span>
      </div>
      <p class="check-summary">${escapeHtml(summary)}</p>
      <p class="check-detail">${escapeHtml(detail)}</p>${itemList}${rawJsonAction}
    </div>${diagnosticsDrawer}
  </article>`;
}

function formatDirectiveLabel(directive) {
  const source = directive.source || "page";
  const name = directive.directive || "restricted";
  const valueSuffix = directive.value ? `: ${directive.value}` : "";
  const targetSuffix = directive.target ? ` (${directive.target})` : "";
  return `${source} · ${name}${valueSuffix}${targetSuffix}`;
}

function buildRobotsCard(robots) {
  const agents = Array.isArray(robots.agents) ? robots.agents : [];
  const pageDirectives = Array.isArray(robots.page_directives) ? robots.page_directives : [];

  if (robots.error) {
    const items = [{ text: "robots.txt · Fetch error", tone: "fail" }];
    if (pageDirectives.length > 0) {
      items.push({ text: pluralize(pageDirectives.length, "page directive"), tone: "warn" });
    }
    const diagnostics = [{ label: "robots.txt fetch", value: robots.error, tone: "fail" }];
    for (const agent of agents) {
      const categoryLabel = agent.category === "training" ? "Training" : "Search";
      diagnostics.push({ label: `${categoryLabel} · ${agent.agent}`, value: "Unknown", tone: "neutral" });
    }
    for (const directive of pageDirectives) {
      diagnostics.push({ label: formatDirectiveLabel(directive), value: "Page directive", tone: "warn" });
    }
    return {
      icon: "◎",
      title: "AI crawler access",
      state: "fail",
      label: "Check failed",
      summary: "Could not check robots.txt",
      detail: `robots.txt check failed (${robots.error}). Crawler access could not be verified.`,
      items,
      diagnostics,
    };
  }

  const categoryOrder = { search: 0, training: 1 };
  const statusOrder = { blocked: 0, unknown: 1, allowed: 2 };
  const sortedAgents = [...agents].sort((a, b) => {
    const catDiff = (categoryOrder[a.category] ?? 0) - (categoryOrder[b.category] ?? 0);
    if (catDiff !== 0) return catDiff;
    return (statusOrder[a.status] ?? 1) - (statusOrder[b.status] ?? 1);
  });

  const searchAgents = sortedAgents.filter((agent) => agent.category !== "training");
  const trainingAgents = sortedAgents.filter((agent) => agent.category === "training");
  const blockedSearchCount = searchAgents.filter((agent) => agent.status === "blocked").length;
  const blockedTrainingCount = trainingAgents.filter((agent) => agent.status === "blocked").length;

  const items = [];
  if (searchAgents.length > 0) {
    if (blockedSearchCount > 0) {
      items.push({
        text: `Search · ${blockedSearchCount}/${searchAgents.length} blocked`,
        tone: "fail",
      });
    } else if (robots.search_passed === false) {
      items.push({ text: "Search crawlers · Restricted", tone: "fail" });
    } else {
      items.push({ text: "Search crawlers · Allowed", tone: "pass" });
    }
  }
  if (trainingAgents.length > 0) {
    if (blockedTrainingCount > 0) {
      items.push({ text: `Training · ${blockedTrainingCount} blocked`, tone: "neutral" });
    } else if (robots.training_passed === false) {
      items.push({ text: "Training · Restricted", tone: "neutral" });
    } else {
      items.push({ text: "Training · Allowed", tone: "pass" });
    }
  }
  if (pageDirectives.length > 0) {
    items.push({
      text: pluralize(pageDirectives.length, "page directive"),
      tone: robots.passed ? "warn" : "fail",
    });
  }

  const diagnostics = sortedAgents.map((agent) => {
    const isTraining = agent.category === "training";
    const categoryLabel = isTraining ? "Training" : "Search";
    if (agent.status === "blocked") {
      return {
        label: `${categoryLabel} · ${agent.agent}`,
        value: "Blocked",
        tone: isTraining ? "neutral" : "fail",
      };
    }
    if (agent.status === "allowed") {
      return { label: `${categoryLabel} · ${agent.agent}`, value: "Allowed", tone: "pass" };
    }
    return { label: `${categoryLabel} · ${agent.agent}`, value: "Unknown", tone: "neutral" };
  });

  if (pageDirectives.length > 0) {
    for (const directive of pageDirectives) {
      const isSearchBlockingDirective =
        !robots.passed || ["noindex", "none", "nosnippet"].includes(directive.directive);
      diagnostics.push({
        label: formatDirectiveLabel(directive),
        value: "Page directive",
        tone: isSearchBlockingDirective ? "fail" : "warn",
      });
    }
  } else {
    diagnostics.push({ label: "Page directives", value: "None detected", tone: "pass" });
  }

  const trainingRestricted = robots.training_passed === false || blockedTrainingCount > 0;
  const directiveNames = pageDirectives.map(formatDirectiveLabel);

  if (robots.passed) {
    let summary = "AI crawlers can access your site";
    let detail = robots.found
      ? "Based on the rules published in your robots.txt file."
      : "No robots.txt was found, so crawlers are allowed by default.";

    if (trainingRestricted) {
      summary = "Search crawlers are permitted while training crawlers are restricted";
      detail = robots.found
        ? "AI search crawlers are allowed by robots.txt, while training-only access is selectively blocked."
        : "AI search crawlers are allowed, while page directives restrict training-only crawlers.";
    }

    return {
      icon: "◎",
      title: "AI crawler access",
      state: "pass",
      label: "Passed",
      summary,
      detail,
      items,
      diagnostics,
    };
  }

  let summary;
  let detail;
  if (blockedSearchCount > 0 && pageDirectives.length > 0) {
    summary = `${blockedSearchCount} of ${searchAgents.length} AI search ${blockedSearchCount === 1 ? "crawler is" : "crawlers are"} blocked and page directives restrict access`;
    detail = `Blocked in robots.txt and by page directives (${directiveNames.join(", ")}).`;
  } else if (pageDirectives.length > 0) {
    summary = "Blocked by page-level directives";
    detail = `AI crawlers are allowed by robots.txt, but blocking page directives were detected: ${directiveNames.join(", ")}.`;
  } else if (blockedSearchCount > 0) {
    summary = `${blockedSearchCount} of ${searchAgents.length} AI search ${blockedSearchCount === 1 ? "crawler is" : "crawlers are"} blocked`;
    detail = robots.found
      ? "Based on the rules published in your robots.txt file."
      : "Robots rules could not be confirmed.";
  } else {
    summary = "One or more AI search crawlers are restricted";
    detail = robots.found
      ? "Based on the rules published in your robots.txt file."
      : "Robots rules could not be confirmed.";
  }

  return {
    icon: "◎",
    title: "AI crawler access",
    state: "fail",
    label: "Blocked",
    summary,
    detail,
    items,
    diagnostics,
  };
}

function buildLlmsCard(llms) {
  const files = Array.isArray(llms.files) ? llms.files : [];
  const items = [];
  const diagnostics = [];
  const linkProblems = [];

  for (const file of files) {
    const path = getPathLabel(file.url);
    const issues = Array.isArray(file.issues) ? file.issues : [];
    const sectionCount = Number(file.section_count) || 0;
    const linkCount = Number(file.link_count) || 0;
    const invalidLinks = Number(file.invalid_link_count) || 0;
    const brokenLinks = Number(file.broken_link_count) || 0;
    const checkedLinks = Number(file.checked_link_count);
    const hasLinkProblems = invalidLinks > 0 || brokenLinks > 0;

    if (file.found && file.valid_markdown) {
      const markdownTone = hasLinkProblems ? "neutral" : "pass";
      items.push({ text: `${path} · Valid Markdown`, tone: markdownTone });
      const problems = [];
      if (invalidLinks > 0) {
        const problem = pluralize(invalidLinks, "invalid Markdown link");
        items.push({ text: `${path} · ${problem}`, tone: "fail" });
        problems.push(problem);
      }
      if (brokenLinks > 0) {
        const problem = pluralize(brokenLinks, "broken or unreachable link");
        items.push({ text: `${path} · ${problem}`, tone: "fail" });
        problems.push(checkedLinks > 0 ? `${problem} out of ${checkedLinks} checked` : problem);
      }
      if (problems.length) {
        linkProblems.push(`${path}: ${problems.join("; ")}`);
      }
      if (file.truncated) {
        items.push({ text: `${path} · Truncated`, tone: "warn" });
      }
      diagnostics.push({ label: path, value: "Valid Markdown", tone: markdownTone });
      diagnostics.push({
        label: `${path} structure`,
        value: `${pluralize(sectionCount, "section")} · ${pluralize(linkCount, "link")}`,
        tone: "neutral",
      });
      if (invalidLinks > 0) {
        diagnostics.push({
          label: `${path} link syntax`,
          value: pluralize(invalidLinks, "invalid Markdown link"),
          tone: "fail",
        });
      }
      if (checkedLinks > 0 || brokenLinks > 0 || (checkedLinks === 0 && linkCount > 0)) {
        const reachability = checkedLinks > 0
          ? `${checkedLinks} checked · ${pluralize(brokenLinks, "broken or unreachable link")}`
          : brokenLinks > 0
            ? pluralize(brokenLinks, "broken or unreachable link")
            : "Not checked";
        diagnostics.push({
          label: `${path} link reachability`,
          value: reachability,
          tone: brokenLinks > 0 ? "fail" : "neutral",
        });
      }
      for (const issue of issues) {
        diagnostics.push({ text: issue, tone: "warn" });
      }
      if (file.has_blockquote_summary) {
        diagnostics.push({ label: `${path} summary`, value: "Blockquote present", tone: "pass" });
      }
      if (file.truncated) {
        diagnostics.push({ text: `${path} was truncated during inspection.`, tone: "warn" });
      }
    } else if (file.found && !file.valid_markdown) {
      items.push({ text: `${path} · Invalid Markdown`, tone: "fail" });
      if (file.truncated) {
        items.push({ text: `${path} · Truncated`, tone: "warn" });
      }
      diagnostics.push({ label: path, value: "Invalid Markdown", tone: "fail" });
      if (issues.length > 0) {
        for (const issue of issues) {
          diagnostics.push({ text: issue, tone: "fail" });
        }
      } else {
        diagnostics.push({ text: `${path} did not pass Markdown structure validation.`, tone: "warn" });
      }
      if (file.truncated) {
        diagnostics.push({ text: `${path} was truncated during inspection.`, tone: "warn" });
      }
      if (sectionCount > 0 || linkCount > 0) {
        diagnostics.push({
          label: `${path} structure`,
          value: `${pluralize(sectionCount, "section")} · ${pluralize(linkCount, "link")}`,
          tone: "neutral",
        });
      }
    } else if (!file.error || file.error === "HTTP 404") {
      items.push({ text: `${path} · Not found`, tone: "neutral" });
      diagnostics.push({ label: path, value: "Not found", tone: "neutral" });
    } else {
      items.push({ text: `${path} · Error`, tone: "fail" });
      diagnostics.push({ label: path, value: `Error (${file.error})`, tone: "fail" });
    }
  }

  if (llms.passed) {
    const validFiles = files.filter((file) => file.found && file.valid_markdown);
    const truncatedAny = validFiles.some((file) => file.truncated);
    const detail = truncatedAny
      ? "Valid Markdown guidance was found, though the response was truncated during analysis."
      : "At least one guidance file provides valid Markdown structure for AI systems.";
    return {
      icon: "≡",
      title: "LLM guidance",
      state: "pass",
      label: "Passed",
      summary: "Valid LLM guidance is available",
      detail,
      items,
      diagnostics,
    };
  }

  const foundInvalidFile = files.find((file) => file.found && !file.valid_markdown);
  if (foundInvalidFile) {
    const path = getPathLabel(foundInvalidFile.url);
    const fileName = path.replace(/^\//, "") || "llms.txt";
    const issues = Array.isArray(foundInvalidFile.issues) ? foundInvalidFile.issues : [];
    const issueText = issues.length
      ? issues.join(" ")
      : "It did not pass Markdown structure validation.";
    const truncatedNote = foundInvalidFile.truncated
      ? " Response was truncated during inspection."
      : "";
    return {
      icon: "≡",
      title: "LLM guidance",
      state: "warn",
      label: "Improve",
      summary: `${fileName} needs valid Markdown formatting`,
      detail: `Found ${path}, but validation failed: ${issueText}${truncatedNote}`,
      items,
      diagnostics,
    };
  }

  if (linkProblems.length) {
    return {
      icon: "≡",
      title: "LLM guidance",
      state: "warn",
      label: "Improve",
      summary: "Fix links in your LLM guidance",
      detail: `Found guidance with valid Markdown, but link validation failed: ${linkProblems.join(". ")}. Correct invalid URLs and check unreachable destinations.`,
      items,
      diagnostics,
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
      diagnostics,
    };
  }

  if (files.some((file) => file.found)) {
    return {
      icon: "≡",
      title: "LLM guidance",
      state: "warn",
      label: "Improve",
      summary: "Review LLM guidance diagnostics",
      detail: "Guidance was found, but the overall check did not pass. Inspect the diagnostics or raw audit response.",
      items,
      diagnostics,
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
    diagnostics,
  };
}

function buildJavaScriptCard(javascript, jsKnown, jsPass) {
  const rawWords = javascript.raw_word_count ?? 0;
  const hasPrimaryRaw =
    javascript.raw_primary_word_count !== null && javascript.raw_primary_word_count !== undefined;
  const rawPrimaryWords = hasPrimaryRaw ? Number(javascript.raw_primary_word_count) : null;
  const hasPrimaryRendered =
    javascript.rendered_primary_word_count !== null &&
    javascript.rendered_primary_word_count !== undefined;
  const renderedPrimaryWords = hasPrimaryRendered
    ? Number(javascript.rendered_primary_word_count)
    : null;
  const hasPrimaryRatio =
    javascript.primary_raw_to_rendered_ratio !== null &&
    javascript.primary_raw_to_rendered_ratio !== undefined;
  const primaryRatioPercent = hasPrimaryRatio
    ? Math.round(Number(javascript.primary_raw_to_rendered_ratio) * 100)
    : null;
  const hasRawPrimaryHeadings =
    javascript.raw_primary_heading_count !== null &&
    javascript.raw_primary_heading_count !== undefined;
  const rawPrimaryHeadings = hasRawPrimaryHeadings
    ? Number(javascript.raw_primary_heading_count)
    : null;
  const hasRenderedPrimaryHeadings =
    javascript.rendered_primary_heading_count !== null &&
    javascript.rendered_primary_heading_count !== undefined;
  const renderedPrimaryHeadings = hasRenderedPrimaryHeadings
    ? Number(javascript.rendered_primary_heading_count)
    : null;
  const hasHeadingParity =
    javascript.primary_heading_parity !== null && javascript.primary_heading_parity !== undefined;
  const headingParity = hasHeadingParity ? Boolean(javascript.primary_heading_parity) : null;

  if (!jsKnown) {
    const errorDetail = javascript.error || "This check could not run in the current environment.";
    const diagnostics = [
      { label: "Source HTML", value: pluralize(rawWords, "word"), tone: "neutral" },
    ];
    if (hasPrimaryRaw) {
      diagnostics.push({
        label: "Primary content (raw)",
        value: pluralize(rawPrimaryWords, "word"),
        tone: "neutral",
      });
    }
    if (hasRawPrimaryHeadings) {
      diagnostics.push({
        label: "Primary headings (raw)",
        value: pluralize(rawPrimaryHeadings, "heading"),
        tone: "neutral",
      });
    }
    diagnostics.push({ label: "Browser rendering", value: errorDetail, tone: "warn" });
    return {
      icon: "⌁",
      title: "JavaScript reliance",
      state: "warn",
      label: "Not tested",
      summary: "Rendering was unavailable",
      detail: errorDetail,
      items: [{ text: "Browser rendering unavailable", tone: "warn" }],
      diagnostics,
    };
  }

  const renderedWords = javascript.rendered_word_count ?? 0;
  const hasRatio =
    javascript.raw_to_rendered_ratio !== null && javascript.raw_to_rendered_ratio !== undefined;
  const ratioPercent = hasRatio ? Math.round(javascript.raw_to_rendered_ratio * 100) : null;
  const ratioSuffix = ratioPercent !== null ? ` (${ratioPercent}% HTML coverage)` : "";

  const thresholdNote =
    renderedWords === 0
      ? "No rendered words"
      : jsPass
        ? "Meets threshold"
        : "Below threshold";

  const headingOnlyFailure =
    !jsPass &&
    headingParity === false &&
    primaryRatioPercent !== null &&
    primaryRatioPercent >= 50 &&
    (rawPrimaryWords === null || rawPrimaryWords > 0);

  const items = [];
  if (primaryRatioPercent !== null) {
    items.push({
      text: `${primaryRatioPercent}% primary ratio`,
      tone: jsPass ? "pass" : headingOnlyFailure ? "neutral" : "fail",
    });
  } else if (ratioPercent !== null) {
    items.push({
      text: `${ratioPercent}% raw ratio`,
      tone: jsPass ? "pass" : "fail",
    });
  }
  if (hasHeadingParity) {
    const headingText =
      hasRawPrimaryHeadings && hasRenderedPrimaryHeadings
        ? `${rawPrimaryHeadings}/${renderedPrimaryHeadings} headings`
        : headingParity
          ? "Headings match"
          : "Headings JS-only";
    items.push({
      text: headingText,
      tone: headingParity ? "pass" : "fail",
    });
  }

  const diagnostics = [];
  if (hasPrimaryRaw && hasPrimaryRendered) {
    diagnostics.push({
      label: "Primary content (raw)",
      value: pluralize(rawPrimaryWords, "word"),
      tone: "neutral",
    });
    diagnostics.push({
      label: "Primary content (rendered)",
      value: pluralize(renderedPrimaryWords, "word"),
      tone: "neutral",
    });
  }
  if (primaryRatioPercent !== null) {
    diagnostics.push({
      label: "Primary-content ratio",
      value: headingOnlyFailure
        ? `${primaryRatioPercent}%`
        : `${primaryRatioPercent}% · ${jsPass ? "Meets threshold" : "Below threshold"}`,
      tone: jsPass ? "pass" : headingOnlyFailure ? "neutral" : "fail",
    });
  }
  if (hasHeadingParity) {
    const countsPrefix =
      hasRawPrimaryHeadings && hasRenderedPrimaryHeadings
        ? `${rawPrimaryHeadings}/${renderedPrimaryHeadings} · `
        : "";
    diagnostics.push({
      label: "Primary headings",
      value: `${countsPrefix}${headingParity ? "Parity" : "Missing in raw HTML"}`,
      tone: headingParity ? "pass" : "fail",
    });
  }
  diagnostics.push(
    { label: "Source HTML", value: pluralize(rawWords, "word"), tone: "neutral" },
    { label: "Rendered DOM", value: pluralize(renderedWords, "word"), tone: "neutral" },
  );
  if (ratioPercent !== null) {
    diagnostics.push({
      label: "Raw-to-rendered ratio",
      value: primaryRatioPercent !== null ? `${ratioPercent}%` : `${ratioPercent}% · ${thresholdNote}`,
      tone: primaryRatioPercent !== null ? "neutral" : jsPass ? "pass" : "fail",
    });
  }

  const detail =
    hasPrimaryRaw && hasPrimaryRendered
      ? `${pluralize(rawPrimaryWords, "primary word")} in raw HTML · ${renderedPrimaryWords} after rendering${primaryRatioPercent !== null ? ` (${primaryRatioPercent}% primary coverage)` : ""}.`
      : `${pluralize(rawWords, "word")} in source HTML · ${renderedWords} after rendering${ratioSuffix}.`;

  return {
    icon: "⌁",
    title: "JavaScript reliance",
    state: jsPass ? "pass" : "fail",
    label: jsPass ? "Passed" : "High reliance",
    summary: jsPass
      ? "Key content is available without JavaScript"
      : "Important content may require JavaScript",
    detail,
    items,
    diagnostics,
  };
}

function buildSchemaCard(schema, schemaPass) {
  const scriptCount = Number(schema.script_count) || 0;
  const invalidScriptCount = Number(schema.invalid_script_count) || 0;
  const validContextCount = Number(schema.valid_context_count) || 0;
  const keyEntities = schema.key_entities && typeof schema.key_entities === "object"
    ? schema.key_entities
    : {};
  const keyEntries = Object.entries(keyEntities);
  const presentEntries = keyEntries.filter(([, present]) => Boolean(present));
  const presentCount = presentEntries.length;
  const keySummary = keyEntries.length
    ? `${presentCount} of ${keyEntries.length} key entities detected.`
    : "";
  const entityChecks = Array.isArray(schema.entity_checks) ? schema.entity_checks : [];
  const incompleteChecks = entityChecks.filter((check) => !check.complete);
  const renderedOnlyTypes = Array.isArray(schema.rendered_only_types)
    ? schema.rendered_only_types
    : [];
  const issues = Array.isArray(schema.issues) ? schema.issues : [];

  const items = [];
  if (scriptCount > 0 && validContextCount < scriptCount) {
    items.push({ text: `${validContextCount}/${scriptCount} valid @context`, tone: "fail" });
  }
  for (const check of incompleteChecks.slice(0, 2)) {
    const missingProps = Array.isArray(check.missing_properties) ? check.missing_properties : [];
    items.push({
      text: missingProps.length
        ? `${check.entity_type} · Missing ${missingProps.join(", ")}`
        : `${check.entity_type} · Incomplete`,
      tone: "fail",
    });
  }
  if (renderedOnlyTypes.length > 0) {
    items.push({
      text: `Rendered-only · ${renderedOnlyTypes.join(", ")}`,
      tone: "warn",
    });
  }
  if (items.length === 0) {
    if (presentEntries.length > 0) {
      for (const [entity] of presentEntries.slice(0, 3)) {
        items.push({ text: entity, tone: "pass" });
      }
    }
    if (scriptCount > 0) {
      items.push({
        text: schema.has_entity_links ? "Entity links" : "No entity links",
        tone: schema.has_entity_links ? "pass" : "warn",
      });
    } else if (invalidScriptCount > 0) {
      items.push({ text: pluralize(invalidScriptCount, "invalid block"), tone: "fail" });
    } else {
      items.push({ text: "No JSON-LD found", tone: "warn" });
    }
  }

  const diagnostics = [
    {
      label: "Valid @context",
      value: `${validContextCount}/${scriptCount}`,
      tone: scriptCount > 0 && validContextCount === scriptCount ? "pass" : scriptCount > 0 ? "fail" : "neutral",
    },
    {
      label: "Entity links",
      value: schema.has_entity_links ? "Detected" : "None detected",
      tone: schema.has_entity_links ? "pass" : scriptCount > 0 ? "warn" : "neutral",
    },
    {
      label: "Rendered-only types",
      value: renderedOnlyTypes.length > 0
        ? renderedOnlyTypes.join(", ")
        : schema.rendered_only_types === null
          ? "Unavailable"
          : "None",
      tone: renderedOnlyTypes.length > 0 ? "warn" : "neutral",
    },
  ];

  for (const check of entityChecks) {
    const missingProps = Array.isArray(check.missing_properties) ? check.missing_properties : [];
    diagnostics.push({
      label: check.entity_type,
      value: check.complete
        ? "Complete"
        : missingProps.length
          ? `Missing ${missingProps.join(", ")}`
          : "Incomplete",
      tone: check.complete ? "pass" : "fail",
    });
  }

  for (const issue of issues) {
    diagnostics.push({ text: issue, tone: "fail" });
  }

  const extraTypes = (Array.isArray(schema.types) ? schema.types : []).filter(
    (type) => !(type in keyEntities),
  );
  if (extraTypes.length > 0) {
    diagnostics.push({ label: "Other types", value: extraTypes.join(", "), tone: "neutral" });
  }

  let summary;
  let detail;
  if (schemaPass) {
    summary = `${pluralize(scriptCount, "valid schema block")} found`;
    detail = `${keySummary} Valid Schema.org context and required entity properties detected.`.trim();
  } else if (scriptCount === 0 && renderedOnlyTypes.length > 0) {
    summary = "Structured data only appears after JavaScript rendering";
    detail =
      issues[0] ||
      `Rendered-only JSON-LD types detected after JavaScript execution: ${renderedOnlyTypes.join(", ")}.`;
  } else if (invalidScriptCount > 0) {
    summary = "Add or fix Schema.org markup";
    const invalidLabel = `${pluralize(invalidScriptCount, "invalid JSON-LD block")} ${invalidScriptCount === 1 ? "needs" : "need"} attention.`;
    detail = `${invalidLabel} ${keySummary}`.trim();
  } else if (scriptCount > 0) {
    summary = incompleteChecks.length > 0
      ? `${pluralize(incompleteChecks.length, "schema block")} ${incompleteChecks.length === 1 ? "needs" : "need"} required properties`
      : "Fix incomplete Schema.org markup";
    if (issues.length > 0) {
      detail = `${issues[0]} ${keySummary}`.trim();
    } else if (validContextCount < scriptCount) {
      detail = `JSON-LD markup is missing a valid schema.org @context (${validContextCount}/${scriptCount} valid). ${keySummary}`.trim();
    } else if (incompleteChecks.length > 0) {
      detail = `${pluralize(incompleteChecks.length, "schema entity", "schema entities")} missing required properties. ${keySummary}`.trim();
    } else {
      detail = `No supported Schema.org entity types were found in JSON-LD markup. ${keySummary}`.trim();
    }
  } else {
    summary = "Add or fix Schema.org markup";
    detail = `No JSON-LD structured data was detected. ${keySummary}`.trim();
  }

  return {
    icon: "◇",
    title: "Structured data",
    state: schemaPass ? "pass" : "warn",
    label: schemaPass ? "Passed" : "Improve",
    summary,
    detail,
    items,
    diagnostics,
  };
}

function buildContentStructureCard(structure) {
  const passed = Boolean(structure.passed);
  const issues = Array.isArray(structure.issues) ? structure.issues : [];
  const findings = Array.isArray(structure.findings) ? structure.findings : [];
  const hasScore = typeof structure.chunkability_score === "number";
  const chunkabilityScore = hasScore ? Math.round(structure.chunkability_score) : null;
  const errorFindings = findings.filter((f) => f && f.severity === "error");
  const warningFindings = findings.filter((f) => f && f.severity === "warning");
  const skippedLevels = Array.isArray(structure.skipped_heading_levels)
    ? structure.skipped_heading_levels
    : [];
  const landmarks = structure.landmarks && typeof structure.landmarks === "object"
    ? structure.landmarks
    : {};
  const densityPct = Math.round((Number(structure.content_density) || 0) * 100);
  const h1Count = Number(structure.h1_count) || 0;
  const listCount = Number(structure.list_count) || 0;
  const tableCount = Number(structure.data_table_count) || 0;
  const faqCount = Number(structure.faq_count) || 0;
  const totalWords = Number(structure.total_word_count) || 0;
  const mainWords = Number(structure.main_content_word_count) || 0;

  const items = [];
  if (chunkabilityScore !== null) {
    items.push({
      text: `Score ${chunkabilityScore}/100`,
      tone: passed ? "pass" : errorFindings.length > 0 ? "fail" : "warn",
    });
  }
  if (errorFindings.length > 0) {
    items.push({
      text: pluralize(errorFindings.length, "error"),
      tone: "fail",
    });
  }
  if (warningFindings.length > 0) {
    items.push({
      text: pluralize(warningFindings.length, "warning"),
      tone: "warn",
    });
  }
  items.push(
    {
      text: `${densityPct}% density`,
      tone: densityPct >= 30 && totalWords > 0 ? "pass" : "warn",
    },
    {
      text: `${h1Count} H1`,
      tone: h1Count === 1 ? "pass" : "warn",
    },
    {
      text: structure.has_primary_landmark ? "Primary landmark" : "Missing <main>/<article>",
      tone: structure.has_primary_landmark ? "pass" : "fail",
    },
  );

  if (faqCount > 0) {
    items.push({ text: pluralize(faqCount, "FAQ"), tone: "pass" });
  }

  const activeLandmarks = Object.entries(landmarks)
    .filter(([, count]) => Number(count) > 0)
    .map(([name]) => name);

  const diagnostics = [];
  if (chunkabilityScore !== null) {
    diagnostics.push({
      label: "Chunkability score",
      value: `${chunkabilityScore}/100`,
      tone: passed ? "pass" : errorFindings.length > 0 ? "fail" : "warn",
    });
  }
  diagnostics.push(
    {
      label: "Heading hierarchy",
      value: structure.heading_hierarchy_valid ? "Valid" : "Needs review",
      tone: structure.heading_hierarchy_valid ? "pass" : "warn",
    },
    {
      label: "Landmarks",
      value: activeLandmarks.length ? activeLandmarks.join(", ") : "None detected",
      tone: structure.has_primary_landmark ? "pass" : "fail",
    },
    {
      label: "Main content words",
      value: `${mainWords}/${totalWords} (${densityPct}%)`,
      tone: densityPct >= 30 && totalWords > 0 ? "pass" : "warn",
    },
    {
      label: "Structured elements",
      value: `${pluralize(listCount, "list")} · ${pluralize(tableCount, "table")} · ${pluralize(faqCount, "FAQ")}`,
      tone: "neutral",
    },
  );

  if (typeof structure.paragraph_count === "number" && structure.paragraph_count > 0) {
    const oversized = Number(structure.oversized_paragraph_count) || 0;
    const maxWords = Number(structure.max_paragraph_word_count) || 0;
    diagnostics.push({
      label: "Paragraphs",
      value: `${structure.paragraph_count} · max ${maxWords} words${oversized > 0 ? ` (${oversized} oversized)` : ""}`,
      tone: oversized === 0 ? "pass" : "warn",
    });
  }
  if (structure.words_per_heading !== null && structure.words_per_heading !== undefined) {
    diagnostics.push({
      label: "Words per heading",
      value: `${structure.words_per_heading}`,
      tone: "neutral",
    });
  }
  if (typeof structure.has_title === "boolean" || typeof structure.has_meta_description === "boolean") {
    const metaParts = [];
    if (typeof structure.has_title === "boolean") {
      metaParts.push(structure.has_title ? "<title> present" : "Missing <title>");
    }
    if (typeof structure.has_meta_description === "boolean") {
      metaParts.push(
        structure.has_meta_description ? "meta description present" : "Missing meta description",
      );
    }
    diagnostics.push({
      label: "Page metadata",
      value: metaParts.join(" · "),
      tone:
        structure.has_title === false
          ? "fail"
          : structure.has_meta_description === false
            ? "warn"
            : "pass",
    });
  }
  if (typeof structure.image_count === "number" && structure.image_count > 0) {
    const withAlt = Number(structure.images_with_alt_count) || 0;
    const altPct = Math.round((Number(structure.image_alt_coverage) || 0) * 100);
    diagnostics.push({
      label: "Image alt coverage",
      value: `${withAlt}/${structure.image_count} (${altPct}%)`,
      tone: withAlt === structure.image_count ? "pass" : "warn",
    });
  }
  if (
    (typeof structure.blockquote_count === "number" && structure.blockquote_count > 0) ||
    (typeof structure.cite_count === "number" && structure.cite_count > 0)
  ) {
    diagnostics.push({
      label: "Citations",
      value: `${pluralize(Number(structure.blockquote_count) || 0, "blockquote")} · ${pluralize(Number(structure.cite_count) || 0, "cite")}`,
      tone: "pass",
    });
  }

  if (skippedLevels.length > 0) {
    diagnostics.push({
      label: "Skipped headings",
      value: skippedLevels.join(", "),
      tone: "warn",
    });
  }

  if (findings.length > 0) {
    for (const finding of findings) {
      const isError = finding.severity === "error";
      diagnostics.push({
        text: `[${isError ? "Error" : "Warning"}] ${finding.message}`,
        tone: isError ? "fail" : "warn",
      });
    }
  } else {
    for (const issue of issues) {
      diagnostics.push({ text: issue, tone: "warn" });
    }
  }

  const scorePrefix = chunkabilityScore !== null ? `Score ${chunkabilityScore}/100 · ` : "";
  const metricsSummary = `${scorePrefix}${densityPct}% main-content density (${mainWords}/${totalWords} words) · ${h1Count} H1 · ${pluralize(listCount, "list")} · ${pluralize(tableCount, "table")}.`;
  const primaryIssue =
    errorFindings[0]?.message || warningFindings[0]?.message || issues[0] || "";
  const detail = passed || !primaryIssue ? metricsSummary : `${primaryIssue} ${metricsSummary}`;

  const cardState = passed ? "pass" : errorFindings.length > 0 ? "fail" : "warn";
  const cardLabel = passed ? "Passed" : errorFindings.length > 0 ? "Needs fixes" : "Improve";
  const findingCount = findings.length || issues.length;

  return {
    icon: "▤",
    title: "Content structure",
    state: cardState,
    label: cardLabel,
    summary: passed
      ? warningFindings.length > 0
        ? `Semantic structure passed with ${pluralize(warningFindings.length, "warning")}`
        : "Semantic HTML structure is clear"
      : `${pluralize(findingCount || 1, "structural issue")} found`,
    detail,
    items,
    diagnostics,
  };
}

function buildProvenanceCard(provenance) {
  const passed = Boolean(provenance.passed);
  const authors = Array.isArray(provenance.authors) ? provenance.authors : [];
  const publishers = Array.isArray(provenance.publishers) ? provenance.publishers : [];
  const sameAs = Array.isArray(provenance.same_as) ? provenance.same_as : [];
  const entityIds = Array.isArray(provenance.entity_ids) ? provenance.entity_ids : [];
  const hasTimestamp = Boolean(
    provenance.published_date || provenance.modified_date || provenance.last_modified,
  );

  const missingSignals = [];
  if (!provenance.canonical_url) missingSignals.push("canonical URL");
  if (authors.length === 0 && publishers.length === 0) {
    missingSignals.push("author or publisher attribution");
  }
  if (!hasTimestamp) missingSignals.push("publication or modification date");

  const items = [
    {
      text: provenance.canonical_url ? "Canonical" : "Missing canonical",
      tone: provenance.canonical_url ? "pass" : "warn",
    },
    {
      text: authors.length > 0 ? "Author" : publishers.length > 0 ? "Publisher" : "Missing attribution",
      tone: authors.length > 0 || publishers.length > 0 ? "pass" : "warn",
    },
    {
      text: provenance.modified_date
        ? "Modified"
        : provenance.published_date
          ? "Published"
          : provenance.last_modified
            ? "Last-Modified"
            : "No freshness date",
      tone: hasTimestamp ? "pass" : "warn",
    },
  ];

  const diagnostics = [
    {
      label: 'rel="canonical"',
      value: provenance.canonical_url || "Missing",
      tone: provenance.canonical_url ? "pass" : "warn",
    },
  ];

  if (authors.length > 0) {
    diagnostics.push({ label: "Authors", value: authors.join(", "), tone: "pass" });
  }
  if (publishers.length > 0) {
    diagnostics.push({ label: "Publishers", value: publishers.join(", "), tone: "pass" });
  }
  if (authors.length === 0 && publishers.length === 0) {
    diagnostics.push({ label: "Attribution", value: "None detected", tone: "warn" });
  }

  if (provenance.published_date) {
    diagnostics.push({ label: "datePublished", value: provenance.published_date, tone: "pass" });
  }
  if (provenance.modified_date) {
    diagnostics.push({ label: "dateModified", value: provenance.modified_date, tone: "pass" });
  }
  if (provenance.last_modified) {
    diagnostics.push({ label: "Last-Modified", value: provenance.last_modified, tone: "pass" });
  }
  if (!hasTimestamp) {
    diagnostics.push({ label: "Freshness date", value: "Missing", tone: "warn" });
  }

  if (sameAs.length > 0) {
    diagnostics.push({
      label: `sameAs (${sameAs.length})`,
      value: sameAs.join(", "),
      tone: "pass",
    });
  }
  if (entityIds.length > 0) {
    diagnostics.push({
      label: `Entity IDs (${entityIds.length})`,
      value: entityIds.join(", "),
      tone: "neutral",
    });
  }

  return {
    icon: "◈",
    title: "Provenance & freshness",
    state: passed ? "pass" : "warn",
    label: passed ? "Passed" : "Improve",
    summary: passed
      ? "Authorship, canonical URL, and freshness verified"
      : "Missing provenance or freshness signals",
    detail: passed
      ? "Canonical identity, attribution, and timestamps help AI systems verify this page."
      : `Missing: ${missingSignals.join(", ")}.`,
    items,
    diagnostics,
  };
}

function buildDiscoveryCard(discovery) {
  const passed = Boolean(discovery.passed);
  const feeds = Array.isArray(discovery.feeds) ? discovery.feeds : [];
  const urlCount = Number(discovery.url_count) || 0;
  const sitemapPath = discovery.sitemap_url
    ? getPathLabel(discovery.sitemap_url).replace(/^\//, "") || "sitemap.xml"
    : "sitemap.xml";
  const sourceLabel = discovery.sitemap_source === "robots"
    ? "Declared in robots.txt"
    : "Default /sitemap.xml";

  const items = [];
  if (discovery.sitemap_found && discovery.sitemap_valid && urlCount > 0) {
    items.push({ text: `${sitemapPath} · ${pluralize(urlCount, "URL")}`, tone: "pass" });
  } else if (discovery.sitemap_found && discovery.sitemap_valid) {
    items.push({ text: `${sitemapPath} · 0 URLs`, tone: "warn" });
  } else if (discovery.sitemap_found && !discovery.sitemap_valid) {
    items.push({ text: `${sitemapPath} · Invalid XML`, tone: "fail" });
  } else {
    const errorSuffix = discovery.error && discovery.error !== "HTTP 404"
      ? `Error (${discovery.error})`
      : "Not found";
    items.push({
      text: `${sitemapPath} · ${errorSuffix}`,
      tone: discovery.error && discovery.error !== "HTTP 404" ? "fail" : "warn",
    });
  }

  if (feeds.length > 0) {
    items.push({ text: pluralize(feeds.length, "feed"), tone: "pass" });
  } else {
    items.push({ text: "No RSS/Atom feeds", tone: "neutral" });
  }

  const diagnostics = [
    {
      label: "Sitemap source",
      value: sourceLabel,
      tone: discovery.sitemap_source === "robots" ? "pass" : "neutral",
    },
  ];
  if (discovery.sitemap_type) {
    diagnostics.push({ label: "Sitemap type", value: discovery.sitemap_type, tone: "neutral" });
  }
  if (discovery.latest_lastmod) {
    diagnostics.push({ label: "Latest lastmod", value: discovery.latest_lastmod, tone: "pass" });
  }
  if (feeds.length > 0) {
    for (const feed of feeds) {
      diagnostics.push({
        label: feed.title || feed.type || "Feed",
        value: getPathLabel(feed.url),
        tone: "pass",
      });
    }
  } else {
    diagnostics.push({ label: "Syndication feeds", value: "None detected", tone: "neutral" });
  }
  if (discovery.error) {
    diagnostics.push({
      label: "Fetch/parse note",
      value: discovery.error,
      tone: discovery.error === "HTTP 404" ? "warn" : "fail",
    });
  }

  let state = "warn";
  let label = "Improve";
  let summary;
  let detail;

  if (passed) {
    state = "pass";
    label = "Passed";
    summary = "Valid sitemap available for automated discovery";
    const feedNote = feeds.length > 0
      ? ` ${pluralize(feeds.length, "syndication feed")} also detected.`
      : "";
    detail = `${sitemapPath} lists ${pluralize(urlCount, "URL")}.${feedNote}`;
  } else if (discovery.sitemap_found && !discovery.sitemap_valid) {
    state = "fail";
    label = "Invalid";
    summary = "Sitemap was found but could not be parsed";
    detail = discovery.error || "The sitemap XML could not be parsed cleanly.";
  } else if (discovery.sitemap_found && discovery.sitemap_valid && urlCount === 0) {
    summary = "Sitemap contains no URLs";
    detail = `${sitemapPath} is valid XML, but no URL entries were found.`;
  } else {
    summary = "No valid XML sitemap found";
    detail = discovery.error && discovery.error !== "HTTP 404"
      ? `Could not fetch ${sitemapPath}: ${discovery.error}.`
      : "Publish an XML sitemap and reference it in robots.txt to help AI crawlers discover pages.";
  }

  return {
    icon: "❖",
    title: "Sitemap & feeds",
    state,
    label,
    summary,
    detail,
    items,
    diagnostics,
  };
}

function buildCrawlAccessCard(crawlAccess) {
  const passed = Boolean(crawlAccess.passed);
  const statusCode =
    crawlAccess.final_status_code !== null && crawlAccess.final_status_code !== undefined
      ? Number(crawlAccess.final_status_code)
      : null;
  const redirectCount = Number(crawlAccess.redirect_count) || 0;
  const redirectHops = Array.isArray(crawlAccess.redirect_hops) ? crawlAccess.redirect_hops : [];
  const redirectLoop = Boolean(crawlAccess.redirect_loop);
  const maxHopsExceeded = Boolean(crawlAccess.max_hops_exceeded);
  const wafDetected = Boolean(crawlAccess.waf_detected);
  const wafBarriers = Array.isArray(crawlAccess.waf_barriers) ? crawlAccess.waf_barriers : [];
  const providers = [...new Set(wafBarriers.map((b) => b && b.provider).filter(Boolean))];
  const accessGateDetected = Boolean(crawlAccess.access_gate_detected);
  const accessGateType = crawlAccess.access_gate_type || null;
  const error = crawlAccess.error || null;

  const formatWafLabel = (provider) => (/waf/i.test(provider) ? provider : `${provider} WAF`);

  const items = [];
  if (statusCode !== null && !Number.isNaN(statusCode)) {
    const statusTone =
      statusCode >= 200 && statusCode < 300
        ? "pass"
        : statusCode >= 400
          ? "fail"
          : "warn";
    items.push({ text: `HTTP ${statusCode}`, tone: statusTone });
  }
  if (wafDetected) {
    if (providers.length > 0) {
      for (const provider of providers.slice(0, 2)) {
        items.push({ text: formatWafLabel(provider), tone: "fail" });
      }
    } else {
      items.push({ text: "WAF barrier", tone: "fail" });
    }
  }
  if (redirectLoop) {
    items.push({ text: "Redirect loop", tone: "fail" });
  } else if (maxHopsExceeded) {
    items.push({ text: "Max redirects exceeded", tone: "fail" });
  } else {
    items.push({
      text: pluralize(redirectCount, "redirect"),
      tone: redirectCount <= 3 ? "neutral" : "warn",
    });
  }
  if (accessGateDetected) {
    items.push({
      text: accessGateType === "payment_required" ? "Payment required" : "Auth required",
      tone: "fail",
    });
  }

  const diagnostics = [
    {
      label: "HTTP status",
      value: statusCode !== null && !Number.isNaN(statusCode) ? `HTTP ${statusCode}` : "Unknown",
      tone:
        statusCode !== null && statusCode >= 200 && statusCode < 300
          ? "pass"
          : statusCode !== null && statusCode >= 400
            ? "fail"
            : "warn",
    },
    {
      label: "Redirects",
      value: redirectLoop
        ? `${pluralize(redirectCount, "hop")} · Loop detected`
        : maxHopsExceeded
          ? `${pluralize(redirectCount, "hop")} · Hop limit exceeded`
          : pluralize(redirectCount, "hop"),
      tone: redirectLoop || maxHopsExceeded ? "fail" : "neutral",
    },
  ];

  for (let i = 0; i < Math.min(redirectHops.length, 5); i += 1) {
    const hop = redirectHops[i];
    if (!hop || typeof hop !== "object") continue;
    const hopTarget = hop.location || hop.url || "";
    diagnostics.push({
      label: `Hop ${i + 1}${hop.status_code ? ` (HTTP ${hop.status_code})` : ""}`,
      value: hopTarget ? getPathLabel(hopTarget) : "Redirect",
      tone: "neutral",
    });
  }

  diagnostics.push({
    label: "WAF barriers",
    value: wafDetected ? (providers.length > 0 ? providers.join(", ") : "Detected") : "None detected",
    tone: wafDetected ? "fail" : "pass",
  });

  for (const barrier of wafBarriers) {
    if (!barrier || typeof barrier !== "object") continue;
    const parts = [barrier.provider, barrier.signal_type, barrier.signal, barrier.detail].filter(Boolean);
    if (parts.length > 0) {
      diagnostics.push({ text: parts.join(" · "), tone: "fail" });
    }
  }

  if (accessGateDetected) {
    diagnostics.push({
      label: "Access gate",
      value:
        accessGateType === "payment_required"
          ? "HTTP 402 Payment Required"
          : "HTTP 401 Authentication Required",
      tone: "fail",
    });
  }

  if (error) {
    diagnostics.push({ label: "Error", value: error, tone: "fail" });
  }

  if (passed) {
    const statusLabel = statusCode !== null && !Number.isNaN(statusCode) ? `HTTP ${statusCode}` : "HTTP 200";
    const detail =
      redirectCount > 0
        ? `Resolved with ${statusLabel} after ${pluralize(redirectCount, "redirect")} with no WAF barriers.`
        : `Resolved with ${statusLabel} and no WAF or redirect barriers.`;
    return {
      icon: "⇄",
      title: "Crawl & WAF access",
      state: "pass",
      label: "Passed",
      summary: "Page is directly reachable by crawlers",
      detail,
      items,
      diagnostics,
    };
  }

  let summary;
  let detail;
  if (wafDetected) {
    const vendorLabel = providers.length > 0 ? formatWafLabel(providers[0]) : "WAF barrier";
    summary =
      statusCode !== null && !Number.isNaN(statusCode)
        ? `${vendorLabel} returned HTTP ${statusCode}`
        : `${vendorLabel} blocked crawler access`;
    detail =
      error ||
      `Detected ${pluralize(wafBarriers.length || 1, "WAF barrier signal")} (${providers.length > 0 ? providers.join(", ") : "unknown provider"}) blocking automated crawl access.`;
  } else if (redirectLoop) {
    summary = "Redirect loop blocked crawl access";
    detail = error || `Stopped after ${pluralize(redirectCount, "redirect")} due to a redirect loop.`;
  } else if (maxHopsExceeded) {
    summary = "Too many redirects blocked crawl access";
    detail = error || `Exceeded the maximum redirect hop limit after ${pluralize(redirectCount, "hop")}.`;
  } else if (accessGateDetected) {
    summary =
      accessGateType === "payment_required"
        ? "Payment gate returned HTTP 402"
        : "Authentication gate returned HTTP 401";
    detail = error || "An access gate prevented automated crawlers from fetching the page.";
  } else if (error) {
    summary = "Crawl access check failed";
    detail = error;
  } else {
    summary =
      statusCode !== null && !Number.isNaN(statusCode)
        ? `Page returned HTTP ${statusCode}`
        : "Crawl access is restricted";
    detail = `Automated crawl access failed${statusCode !== null && !Number.isNaN(statusCode) ? ` with HTTP ${statusCode}` : ""}.`;
  }

  return {
    icon: "⇄",
    title: "Crawl & WAF access",
    state: "fail",
    label: "Failed",
    summary,
    detail,
    items,
    diagnostics,
  };
}

function buildAiPolicyCard(aiPolicy) {
  const passed = Boolean(aiPolicy.passed);
  const contentSignals = Array.isArray(aiPolicy.content_signals) ? aiPolicy.content_signals : [];
  const malformedSignals = Array.isArray(aiPolicy.malformed_content_signals)
    ? aiPolicy.malformed_content_signals
    : [];
  const contentUsage = Array.isArray(aiPolicy.content_usage) ? aiPolicy.content_usage : [];
  const malformedUsage = Array.isArray(aiPolicy.malformed_content_usage)
    ? aiPolicy.malformed_content_usage
    : [];
  const tdmReservation = aiPolicy.tdm_reservation || "not_declared";
  const tdmSource = aiPolicy.tdm_reservation_source || null;
  const tdmPolicyUrl = aiPolicy.tdm_policy_url || null;
  const tdmrep =
    aiPolicy.tdmrep_file && typeof aiPolicy.tdmrep_file === "object" ? aiPolicy.tdmrep_file : null;
  const effectivePolicies = Array.isArray(aiPolicy.effective_policies)
    ? aiPolicy.effective_policies
    : [];
  const verifications = Array.isArray(aiPolicy.policy_verifications)
    ? aiPolicy.policy_verifications
    : [];
  const conflicts = Array.isArray(aiPolicy.conflicts) ? aiPolicy.conflicts : [];
  const issues = Array.isArray(aiPolicy.issues) ? aiPolicy.issues : [];
  const failedVerifications = verifications.filter((v) => v && !v.passed);
  const malformedCount = malformedSignals.length + malformedUsage.length;

  const items = [];
  if (conflicts.length > 0) {
    items.push({ text: pluralize(conflicts.length, "policy conflict"), tone: "fail" });
  }
  if (malformedCount > 0) {
    items.push({ text: pluralize(malformedCount, "malformed directive"), tone: "fail" });
  }
  if (tdmReservation === "reserved") {
    items.push({ text: "TDM reserved", tone: "warn" });
  } else if (tdmReservation === "not_reserved") {
    items.push({ text: "TDM not reserved", tone: "pass" });
  } else {
    items.push({ text: "TDM not declared", tone: "neutral" });
  }
  if (tdmrep && tdmrep.found && tdmrep.valid) {
    items.push({ text: "tdmrep.json valid", tone: "pass" });
  } else if (tdmrep && tdmrep.found && !tdmrep.valid) {
    items.push({ text: "tdmrep.json invalid", tone: "fail" });
  }
  if (contentSignals.length > 0 && items.length < 4) {
    items.push({ text: pluralize(contentSignals.length, "Content-Signal"), tone: "neutral" });
  }
  if (failedVerifications.length > 0) {
    items.push({
      text: pluralize(failedVerifications.length, "verification issue"),
      tone: "fail",
    });
  }

  const tdmLabel =
    tdmReservation === "reserved"
      ? `Reserved${tdmSource ? ` (${tdmSource})` : ""}`
      : tdmReservation === "not_reserved"
        ? `Not reserved${tdmSource ? ` (${tdmSource})` : ""}`
        : "Not declared";

  const diagnostics = [
    {
      label: "TDM reservation",
      value: tdmLabel,
      tone:
        tdmReservation === "reserved"
          ? "warn"
          : tdmReservation === "not_reserved"
            ? "pass"
            : "neutral",
    },
  ];

  if (tdmPolicyUrl) {
    diagnostics.push({ label: "TDM policy URL", value: tdmPolicyUrl, tone: "neutral" });
  }

  if (tdmrep) {
    if (tdmrep.found && tdmrep.valid) {
      const ruleCount = Number(tdmrep.rule_count) || 0;
      diagnostics.push({
        label: "tdmrep.json",
        value: `Valid (${pluralize(ruleCount, "rule")})`,
        tone: "pass",
      });
    } else if (tdmrep.found) {
      diagnostics.push({
        label: "tdmrep.json",
        value: tdmrep.error ? `Invalid (${tdmrep.error})` : "Invalid",
        tone: "fail",
      });
    } else {
      const hasFetchErr = tdmrep.error && tdmrep.error !== "HTTP 404";
      diagnostics.push({
        label: "tdmrep.json",
        value: hasFetchErr ? `Error (${tdmrep.error})` : "Not found",
        tone: hasFetchErr ? "warn" : "neutral",
      });
    }
  }

  if (contentSignals.length > 0) {
    for (const directive of contentSignals) {
      if (!directive || typeof directive !== "object") continue;
      const entries = Object.entries(directive.signals || {})
        .map(([key, value]) => `${key}=${value}`)
        .join(", ");
      diagnostics.push({
        label: `Content-Signal (${directive.source || "policy"})`,
        value: entries || directive.raw || "Declared",
        tone: "neutral",
      });
    }
  } else {
    diagnostics.push({ label: "Content-Signal", value: "None declared", tone: "neutral" });
  }

  if (contentUsage.length > 0) {
    for (const directive of contentUsage) {
      if (!directive || typeof directive !== "object") continue;
      const prefs = Object.entries(directive.preferences || {})
        .map(([key, value]) => `${key}=${value}`)
        .join(", ");
      diagnostics.push({
        label: `Content-Usage (${directive.source || "policy"})`,
        value: prefs || directive.raw || "Declared",
        tone: "neutral",
      });
    }
  }

  const conflictMessages = new Set();
  for (const conflict of conflicts) {
    if (!conflict || typeof conflict !== "object") continue;
    const msg = conflict.message || "Policy conflict detected.";
    conflictMessages.add(msg);
    diagnostics.push({ text: msg, tone: "fail" });
  }

  for (const policy of effectivePolicies) {
    if (!policy || typeof policy !== "object") continue;
    const hasConflict = Array.isArray(policy.conflicts) && policy.conflicts.length > 0;
    const value = `crawl: ${policy.crawl || "unknown"} · search: ${policy.search || "unknown"} · train: ${policy.ai_train || "unknown"}`;
    diagnostics.push({
      label: `Agent · ${policy.agent}`,
      value,
      tone: hasConflict ? "fail" : policy.search === "blocked" ? "warn" : "neutral",
    });
  }

  for (const verification of verifications) {
    if (!verification || typeof verification !== "object") continue;
    const verificationIssues = Array.isArray(verification.issues) ? verification.issues : [];
    diagnostics.push({
      label: `Policy URL (${getPathLabel(verification.url)})`,
      value: verification.passed
        ? "Verified"
        : verification.error || verificationIssues[0] || "Verification failed",
      tone: verification.passed ? "pass" : "fail",
    });
  }

  for (const issue of issues) {
    if (!conflictMessages.has(issue)) {
      diagnostics.push({ text: issue, tone: passed ? "warn" : "fail" });
    }
  }

  if (passed) {
    const hasDeclarations = Boolean(aiPolicy.has_policy_declarations);
    return {
      icon: "§",
      title: "AI policy & TDM",
      state: "pass",
      label: "Passed",
      summary: hasDeclarations
        ? "AI policy declarations are consistent"
        : "No conflicting AI policy declarations",
      detail: hasDeclarations
        ? "TDM, Content-Signal, and crawler policy directives align without conflicts."
        : "No TDM or Content-Signal policy directives were declared, and no conflicts were found.",
      items,
      diagnostics,
    };
  }

  let summary;
  let detail;
  if (conflicts.length > 0) {
    summary =
      conflicts.length === 1
        ? "Conflicting TDM and robots directives"
        : `${pluralize(conflicts.length, "policy conflict")} detected`;
    detail =
      conflicts[0]?.message ||
      issues[0] ||
      "Conflicting directives were found across AI policy layers.";
  } else if (tdmrep && tdmrep.found && !tdmrep.valid) {
    summary = "Invalid tdmrep.json policy file";
    detail =
      tdmrep.error ||
      issues[0] ||
      "Found /.well-known/tdmrep.json, but it could not be validated.";
  } else if (malformedCount > 0) {
    summary = "Malformed AI policy directives";
    detail = issues[0] || "One or more Content-Signal or Content-Usage directives are malformed.";
  } else if (failedVerifications.length > 0) {
    const firstFailed = failedVerifications[0];
    const firstFailedIssues = Array.isArray(firstFailed.issues) ? firstFailed.issues : [];
    summary = "TDM policy verification failed";
    detail =
      firstFailed.error ||
      firstFailedIssues[0] ||
      issues[0] ||
      "Referenced TDM policy URL could not be verified.";
  } else {
    summary = "AI policy issues detected";
    detail = issues[0] || "Review AI policy diagnostics for details.";
  }

  return {
    icon: "§",
    title: "AI policy & TDM",
    state: "fail",
    label: "Failed",
    summary,
    detail,
    items,
    diagnostics,
  };
}

function buildMarkdownDeliveryCard(markdown) {
  const passed = Boolean(markdown.passed);
  const servesMarkdown = Boolean(markdown.serves_markdown);
  const validMarkdown = Boolean(markdown.valid_markdown);
  const varyAccept = Boolean(markdown.vary_accept);
  const htmlVaryAccept = markdown.html_vary_accept;
  const hasTokens = typeof markdown.markdown_tokens === "number";
  const tokens = hasTokens ? markdown.markdown_tokens : null;
  const alternates = Array.isArray(markdown.alternate_links) ? markdown.alternate_links : [];
  const parity =
    markdown.parity && typeof markdown.parity === "object" ? markdown.parity : null;
  const issues = Array.isArray(markdown.issues) ? markdown.issues : [];
  const error = markdown.error || null;
  const hasVarySupport = varyAccept && htmlVaryAccept !== false;

  const items = [];
  if (servesMarkdown && validMarkdown) {
    items.push({ text: "Valid Markdown", tone: "pass" });
  } else if (servesMarkdown) {
    items.push({ text: "Invalid Markdown", tone: "fail" });
  } else {
    items.push({ text: "No Markdown", tone: "fail" });
  }

  items.push({
    text: hasVarySupport ? "Vary: Accept" : "Missing Vary: Accept",
    tone: hasVarySupport ? "pass" : "fail",
  });

  if (hasTokens) {
    items.push({ text: pluralize(tokens, "token"), tone: "neutral" });
  }
  if (alternates.length > 0) {
    items.push({ text: pluralize(alternates.length, "alternate link"), tone: "pass" });
  }
  if (
    parity &&
    parity.word_count_ratio !== null &&
    parity.word_count_ratio !== undefined
  ) {
    const parityPct = Math.round(Number(parity.word_count_ratio) * 100);
    items.push({
      text: `${parityPct}% word parity`,
      tone: parity.passed ? "pass" : "warn",
    });
  }

  const diagnostics = [
    {
      label: "Content negotiation",
      value: servesMarkdown
        ? markdown.content_type || "text/markdown"
        : markdown.content_type
          ? `Returned ${markdown.content_type}`
          : "Not supported",
      tone: servesMarkdown ? "pass" : "fail",
    },
    {
      label: "Valid Markdown",
      value: validMarkdown ? "Yes" : "No",
      tone: validMarkdown ? "pass" : "fail",
    },
    {
      label: "Vary: Accept",
      value: varyAccept
        ? htmlVaryAccept === false
          ? "Missing on HTML response"
          : "Present"
        : "Missing",
      tone: hasVarySupport ? "pass" : "fail",
    },
  ];

  if (hasTokens) {
    diagnostics.push({
      label: "Markdown tokens",
      value: pluralize(tokens, "token"),
      tone: "neutral",
    });
  }

  diagnostics.push({
    label: "Alternate links",
    value:
      alternates.length > 0
        ? alternates.map((link) => getPathLabel(link.url)).join(", ")
        : "None detected",
    tone: alternates.length > 0 ? "pass" : "neutral",
  });

  if (parity) {
    const wordRatioPct =
      parity.word_count_ratio !== null && parity.word_count_ratio !== undefined
        ? `${Math.round(Number(parity.word_count_ratio) * 100)}%`
        : "N/A";
    diagnostics.push({
      label: "Word parity",
      value: `${parity.markdown_word_count ?? 0}/${parity.html_word_count ?? 0} words (${wordRatioPct})`,
      tone: parity.passed ? "pass" : "warn",
    });
    if (parity.heading_overlap_ratio !== null && parity.heading_overlap_ratio !== undefined) {
      const headingPct = Math.round(Number(parity.heading_overlap_ratio) * 100);
      diagnostics.push({
        label: "Heading overlap",
        value: `${parity.matched_heading_count ?? 0}/${parity.html_heading_count ?? 0} (${headingPct}%)`,
        tone: parity.passed ? "pass" : "warn",
      });
    }
  }

  if (error) {
    diagnostics.push({ label: "Error", value: error, tone: "fail" });
  }

  for (const issue of issues) {
    diagnostics.push({ text: issue, tone: passed ? "warn" : "fail" });
  }

  if (passed) {
    const detail = hasTokens
      ? `Responded with valid Markdown (${pluralize(tokens, "token")}) and Vary: Accept caching headers.`
      : "Responded with valid Markdown and Vary: Accept caching headers.";
    return {
      icon: "◫",
      title: "Markdown delivery",
      state: "pass",
      label: "Passed",
      summary: "Valid Markdown delivered via content negotiation",
      detail,
      items,
      diagnostics,
    };
  }

  let summary;
  let detail;
  if (error) {
    summary = "Could not verify Markdown delivery";
    detail = `Probing Accept: text/markdown failed (${error}).`;
  } else if (!servesMarkdown) {
    summary =
      markdown.status_code === 406
        ? "HTTP 406 returned for Markdown accept header"
        : "HTML returned for Markdown accept header";
    detail =
      issues[0] ||
      "The server did not return text/markdown when requested with Accept: text/markdown.";
  } else if (!validMarkdown) {
    summary = "Markdown response failed validation";
    detail = issues[0] || "The text/markdown response did not contain valid Markdown content.";
  } else if (!hasVarySupport) {
    summary = "Missing Vary: Accept header for Markdown";
    detail =
      issues[0] ||
      "Add Vary: Accept on HTML and Markdown responses to prevent cache poisoning.";
  } else if (parity && !parity.passed) {
    const parityIssues = Array.isArray(parity.issues) ? parity.issues : [];
    summary = "Markdown content parity check failed";
    detail =
      issues[0] ||
      parityIssues[0] ||
      "Markdown output is missing content compared to the HTML page.";
  } else {
    summary = "Markdown delivery needs attention";
    detail = issues[0] || "Review Markdown delivery diagnostics for details.";
  }

  return {
    icon: "◫",
    title: "Markdown delivery",
    state: "fail",
    label: "Failed",
    summary,
    detail,
    items,
    diagnostics,
  };
}

const AUDIT_PILLARS = Object.freeze([
  { id: "crawl", title: "Crawl & access", columns: 2 },
  { id: "policy", title: "AI policy & delivery", columns: 3 },
  { id: "content", title: "Content & trust", columns: 3 },
]);

const AUDIT_CATEGORY_REGISTRY = Object.freeze([
  {
    key: "crawl_access",
    pillar: "crawl",
    icon: "⇄",
    title: "Crawl & WAF access",
    evaluate(data) {
      return Boolean(data.crawl_access.passed);
    },
    build(section) {
      return buildCrawlAccessCard(section);
    },
  },
  {
    key: "robots",
    pillar: "crawl",
    icon: "◎",
    title: "AI crawler access",
    evaluate(data) {
      return Boolean(data.robots.passed);
    },
    build(section) {
      return buildRobotsCard(section);
    },
  },
  {
    key: "discovery",
    pillar: "crawl",
    icon: "❖",
    title: "Sitemap & feeds",
    evaluate(data) {
      return Boolean(data.discovery.passed);
    },
    build(section) {
      return buildDiscoveryCard(section);
    },
  },
  {
    key: "javascript",
    pillar: "crawl",
    icon: "⌁",
    title: "JavaScript reliance",
    evaluate(data) {
      const js = data.javascript;
      const jsKnown =
        js.rendering_available !== false &&
        js.js_reliant !== null &&
        js.js_reliant !== undefined;
      return jsKnown ? !js.js_reliant : null;
    },
    build(section, context) {
      return buildJavaScriptCard(section, context.evaluated !== null, Boolean(context.evaluated));
    },
  },
  {
    key: "ai_policy",
    pillar: "policy",
    icon: "§",
    title: "AI policy & TDM",
    evaluate(data) {
      return Boolean(data.ai_policy.passed);
    },
    build(section) {
      return buildAiPolicyCard(section);
    },
  },
  {
    key: "markdown_delivery",
    pillar: "policy",
    icon: "◫",
    title: "Markdown delivery",
    evaluate(data) {
      return Boolean(data.markdown_delivery.passed);
    },
    build(section) {
      return buildMarkdownDeliveryCard(section);
    },
  },
  {
    key: "llms",
    pillar: "policy",
    icon: "≡",
    title: "LLM guidance",
    evaluate(data) {
      return Boolean(data.llms.passed);
    },
    build(section) {
      return buildLlmsCard(section);
    },
  },
  {
    key: "schema",
    pillar: "content",
    icon: "◇",
    title: "Structured data",
    evaluate(data) {
      const schema = data.schema;
      return typeof schema.passed === "boolean"
        ? schema.passed
        : schema.script_count > 0 && schema.invalid_script_count === 0;
    },
    build(section, context) {
      return buildSchemaCard(section, Boolean(context.evaluated));
    },
  },
  {
    key: "content_structure",
    pillar: "content",
    icon: "▤",
    title: "Content structure",
    evaluate(data) {
      return Boolean(data.content_structure.passed);
    },
    build(section) {
      return buildContentStructureCard(section);
    },
  },
  {
    key: "provenance",
    pillar: "content",
    icon: "◈",
    title: "Provenance & freshness",
    evaluate(data) {
      return Boolean(data.provenance.passed);
    },
    build(section) {
      return buildProvenanceCard(section);
    },
  },
]);

function buildErrorFallbackCard(entry, error) {
  const message = error && error.message ? error.message : "Unexpected data format";
  return {
    icon: entry.icon || "!",
    title: entry.title || entry.key,
    state: "fail",
    label: "Render error",
    summary: "Could not render this check",
    detail: "Unexpected data was returned for this category. Inspect the raw JSON response below for details.",
    items: [{ text: "Rendering failed", tone: "fail" }],
    diagnostics: [{ text: message, tone: "fail" }],
    category: entry.key,
    filterStatus: "attention",
    isErrorCard: true,
    hasRawJsonLink: true,
  };
}

function assertAuditPayload(data, registry = AUDIT_CATEGORY_REGISTRY) {
  if (!data || typeof data !== "object") {
    throw new TypeError("Invalid audit response payload.");
  }
  const hasAnySection = registry.some(
    (entry) => data[entry.key] && typeof data[entry.key] === "object",
  );
  if (!hasAnySection) {
    throw new TypeError("Audit response is missing all recognized report sections.");
  }
}

function formatFilterStatus(filter, visibleCount) {
  if (visibleCount === 0) {
    return "No checks match this filter.";
  }
  if (filter === "attention") {
    return `Showing ${pluralize(visibleCount, "check")} needing attention.`;
  }
  if (filter === "passed") {
    return `Showing ${pluralize(visibleCount, "passed check")}.`;
  }
  if (filter === "untested") {
    return `Showing ${pluralize(visibleCount, "untested check")}.`;
  }
  return `Showing all ${pluralize(visibleCount, "check")}.`;
}

function createLiveRegionCoordinator({
  urlInput = null,
  urlError = null,
  statusMessage = null,
  errorAlert = null,
  resultTitle = null,
  filterStatus = null,
} = {}) {
  function focusElement(element) {
    if (element && typeof element.focus === "function") {
      element.focus();
    }
  }

  function showFieldError(message) {
    if (urlInput && typeof urlInput.setAttribute === "function") {
      urlInput.setAttribute("aria-invalid", "true");
      urlInput.setAttribute("aria-describedby", "website-url-error website-url-hint");
    }
    if (urlError) {
      urlError.textContent = message;
      urlError.hidden = false;
    }
    focusElement(urlInput);
  }

  function clearFieldError() {
    if (urlInput) {
      if (typeof urlInput.removeAttribute === "function") {
        urlInput.removeAttribute("aria-invalid");
      } else if (typeof urlInput.setAttribute === "function") {
        urlInput.setAttribute("aria-invalid", "false");
      }
      if (typeof urlInput.setAttribute === "function") {
        urlInput.setAttribute("aria-describedby", "website-url-hint");
      }
    }
    if (urlError) {
      urlError.textContent = "";
      urlError.hidden = true;
    }
  }

  function announceStatus(message, variant = "") {
    if (errorAlert) {
      errorAlert.textContent = "";
      errorAlert.hidden = true;
    }
    if (statusMessage) {
      statusMessage.className = variant ? `status-message ${variant}` : "status-message";
      statusMessage.textContent = message;
    }
  }

  function announceError(message, { focus = false } = {}) {
    if (statusMessage) {
      statusMessage.className = "status-message";
      statusMessage.textContent = "";
    }
    if (errorAlert) {
      errorAlert.textContent = message;
      errorAlert.hidden = false;
      if (focus) {
        focusElement(errorAlert);
      }
    } else if (statusMessage) {
      statusMessage.className = "status-message error";
      statusMessage.textContent = message;
      if (focus) {
        focusElement(statusMessage);
      }
    }
  }

  function focusReportHeading() {
    focusElement(resultTitle);
  }

  function announceFilterStatus(message) {
    if (filterStatus) {
      filterStatus.textContent = message;
    }
  }

  return {
    focusElement,
    showFieldError,
    clearFieldError,
    announceStatus,
    announceError,
    focusReportHeading,
    announceFilterStatus,
  };
}

function applyFilter(filter, doc = document) {
  const normalizedFilter = ["all", "attention", "passed", "untested"].includes(filter) ? filter : "all";

  if (typeof doc.querySelectorAll === "function") {
    const pills = doc.querySelectorAll("#filter-bar .filter-pill");
    pills.forEach((pill) => {
      const pillFilter = pill.getAttribute ? pill.getAttribute("data-filter") : pill.dataset?.filter;
      const isActive = pillFilter === normalizedFilter;
      if (typeof pill.setAttribute === "function") {
        pill.setAttribute("aria-pressed", String(isActive));
      }
    });

    const cards = doc.querySelectorAll("#check-grid .check-card");
    let visibleCount = 0;
    cards.forEach((card) => {
      const cardStatus = card.getAttribute
        ? card.getAttribute("data-filter-status")
        : card.dataset?.filterStatus;
      const shouldShow = normalizedFilter === "all" || cardStatus === normalizedFilter;
      card.hidden = !shouldShow;
      if (shouldShow) visibleCount += 1;
    });

    const sections = doc.querySelectorAll("#check-grid .pillar-section");
    sections.forEach((section) => {
      const sectionCards = typeof section.querySelectorAll === "function"
        ? section.querySelectorAll(".check-card")
        : [];
      const anyVisible = Array.from(sectionCards).some((card) => !card.hidden);
      section.hidden = !anyVisible;
    });

    const emptyState = doc.querySelector("#filter-empty-state");
    if (emptyState) {
      emptyState.hidden = visibleCount > 0;
    }

    const filterStatus = doc.querySelector("#filter-status");
    if (filterStatus) {
      filterStatus.textContent = formatFilterStatus(normalizedFilter, visibleCount);
    }
  }

  return normalizedFilter;
}

function renderReport(data, doc = document, registry = AUDIT_CATEGORY_REGISTRY) {
  assertAuditPayload(data, registry);

  const outcomes = registry.map((entry) => {
    try {
      const sectionData = data[entry.key];
      if (!sectionData || typeof sectionData !== "object") {
        throw new TypeError(`Missing or invalid "${entry.key}" report section.`);
      }
      const evaluated = entry.evaluate(data);
      const card = entry.build(sectionData, { evaluated, data });
      const filterStatus =
        evaluated === null ? "untested" : card.state === "pass" ? "passed" : "attention";
      return {
        entry,
        evaluated,
        card: { ...card, category: entry.key, filterStatus },
      };
    } catch (cardError) {
      console.error(`Failed to render "${entry.key}" card:`, cardError);
      return {
        entry,
        evaluated: false,
        card: buildErrorFallbackCard(entry, cardError),
      };
    }
  });

  const backendSummary =
    data.summary &&
    typeof data.summary === "object" &&
    typeof data.summary.score === "number"
      ? data.summary
      : null;

  let passed;
  let attention;
  let untested;
  let score;
  let scoreTitle;
  let scoreDescription;

  if (backendSummary) {
    score = Math.max(0, Math.min(100, Math.round(backendSummary.score)));
    passed = Number.isFinite(backendSummary.passed_count) ? backendSummary.passed_count : 0;
    attention = Number.isFinite(backendSummary.attention_count) ? backendSummary.attention_count : 0;
    untested = Number.isFinite(backendSummary.untested_count) ? backendSummary.untested_count : 0;
    scoreTitle =
      typeof backendSummary.tier === "string" && backendSummary.tier.trim()
        ? backendSummary.tier
        : score >= 75
          ? "AI-ready foundation"
          : score >= 50
            ? "A solid start"
            : "There’s room to improve";
    if (backendSummary.has_critical_blockers) {
      scoreDescription =
        "Critical crawl or access blockers were detected. Resolve the blocking errors below before optimizing optional AI signals.";
    } else if (score >= 75) {
      scoreDescription =
        "Your site gives AI systems strong signals. Review the details below to fine-tune visibility.";
    } else {
      scoreDescription =
        "Address the highlighted checks to make your content easier for AI systems to find and understand.";
    }
  } else {
    const evaluatedResults = outcomes
      .map((outcome) => outcome.evaluated)
      .filter((value) => value !== null);
    passed = evaluatedResults.filter(Boolean).length;
    attention = evaluatedResults.length - passed;
    untested = outcomes.length - evaluatedResults.length;
    score = evaluatedResults.length ? Math.round((passed / evaluatedResults.length) * 100) : 0;
    scoreTitle =
      score >= 75
        ? "AI-ready foundation"
        : score >= 50
          ? "A solid start"
          : "There’s room to improve";
    scoreDescription =
      score >= 75
        ? "Your site gives AI systems strong signals. Review the details below to fine-tune visibility."
        : "Address the highlighted checks to make your content easier for AI systems to find and understand.";
  }

  doc.querySelector("#score-value").textContent = score;
  const scoreRing = doc.querySelector("#score-ring");
  scoreRing.style.setProperty("--score", `${score}%`);
  scoreRing.setAttribute("aria-valuenow", String(score));
  scoreRing.setAttribute("aria-valuetext", `${score} out of 100`);
  doc.querySelector("#passed-count").textContent = passed;
  doc.querySelector("#attention-count").textContent = attention;
  const untestedStat = doc.querySelector("#untested-stat");
  const untestedCount = doc.querySelector("#untested-count");
  if (untestedCount) untestedCount.textContent = untested;
  if (untestedStat) untestedStat.hidden = untested === 0;

  doc.querySelector("#score-title").textContent = scoreTitle;
  doc.querySelector("#score-description").textContent = scoreDescription;

  const scoreMeta = doc.querySelector("#score-meta");
  if (scoreMeta) {
    if (backendSummary) {
      const badges = [];
      if (backendSummary.has_critical_blockers) {
        badges.push('<span class="score-badge score-badge--blocker">Critical blockers</span>');
      }
      const counts = backendSummary.severity_counts || {};
      if (counts.error > 0) {
        badges.push(
          `<span class="score-badge score-badge--error">${escapeHtml(pluralize(counts.error, "error"))}</span>`,
        );
      }
      if (counts.warning > 0) {
        badges.push(
          `<span class="score-badge score-badge--warning">${escapeHtml(pluralize(counts.warning, "warning"))}</span>`,
        );
      }
      if (counts.info > 0) {
        badges.push(
          `<span class="score-badge score-badge--info">${escapeHtml(pluralize(counts.info, "note"))}</span>`,
        );
      }
      scoreMeta.innerHTML = badges.join("");
      scoreMeta.hidden = badges.length === 0;
    } else {
      scoreMeta.innerHTML = "";
      scoreMeta.hidden = true;
    }
  }

  const totalCards = outcomes.length;
  const passedCardsCount = outcomes.filter((o) => o.card.filterStatus === "passed").length;
  const untestedCardsCount = outcomes.filter((o) => o.card.filterStatus === "untested").length;
  const attentionCardsCount = outcomes.filter((o) => o.card.filterStatus === "attention").length;

  const filterCountAll = doc.querySelector("#filter-count-all");
  const filterCountAttention = doc.querySelector("#filter-count-attention");
  const filterCountPassed = doc.querySelector("#filter-count-passed");
  const filterCountUntested = doc.querySelector("#filter-count-untested");
  const filterPillUntested = doc.querySelector("#filter-pill-untested");
  if (filterCountAll) filterCountAll.textContent = String(totalCards);
  if (filterCountAttention) filterCountAttention.textContent = String(attentionCardsCount);
  if (filterCountPassed) filterCountPassed.textContent = String(passedCardsCount);
  if (filterCountUntested) filterCountUntested.textContent = String(untestedCardsCount);
  if (filterPillUntested) filterPillUntested.hidden = untestedCardsCount === 0;

  const sectionsHtml = AUDIT_PILLARS.map((pillar) => {
    const pillarOutcomes = outcomes.filter((outcome) => outcome.entry.pillar === pillar.id);
    if (pillarOutcomes.length === 0) return "";
    const pillarCards = pillarOutcomes.map((outcome) => renderCard(outcome.card)).join("");
    const pillarPassed = pillarOutcomes.filter((outcome) => outcome.card.filterStatus === "passed").length;
    const headingId = `pillar-${pillar.id}`;
    return `<section class="pillar-section" data-pillar="${escapeHtml(pillar.id)}" aria-labelledby="${escapeHtml(headingId)}">
      <div class="pillar-header">
        <h3 id="${escapeHtml(headingId)}" class="pillar-heading">${escapeHtml(pillar.title)}</h3>
        <span class="pillar-tally">${pillarPassed} of ${pillarOutcomes.length} passed</span>
      </div>
      <div class="pillar-grid pillar-grid--${pillar.columns}">${pillarCards}</div>
    </section>`;
  }).join("");

  const emptyStateHtml = `<p id="filter-empty-state" class="filter-empty-state" hidden>No checks match this filter.</p>`;
  doc.querySelector("#check-grid").innerHTML = `${sectionsHtml}${emptyStateHtml}`;

  applyFilter("all", doc);
}

function initApp(doc = document, win = window, reportRenderer = renderReport) {
  const form = doc.querySelector("#audit-form");
  const urlInput = doc.querySelector("#website-url");
  const urlError = doc.querySelector("#website-url-error");
  const submitButton = doc.querySelector("#submit-button");
  const submitLabel = submitButton.querySelector(".button-label");
  const resultPanel = doc.querySelector("#result-panel");
  const resultTitle = doc.querySelector("#result-title");
  const responseOutput = doc.querySelector("#response-output");
  const statusMessage = doc.querySelector("#status-message");
  const errorAlert = doc.querySelector("#error-alert");
  const copyButton = doc.querySelector("#copy-button");
  const reportContent = doc.querySelector("#report-content");
  const scoreCard = doc.querySelector("#score-card");
  const filterBar = doc.querySelector("#filter-bar");
  const filterStatus = doc.querySelector("#filter-status");
  const resultUrl = doc.querySelector("#result-url");
  const checkGrid = doc.querySelector("#check-grid");
  const technicalDetails = doc.querySelector("#technical-details");
  const apiMeta = doc.querySelector('meta[name="geo-audit-api-url"]');
  const apiBaseUrl = (apiMeta ? apiMeta.content : "").replace(/\/$/, "");

  const coordinator = createLiveRegionCoordinator({
    urlInput,
    urlError,
    statusMessage,
    errorAlert,
    resultTitle,
    filterStatus,
  });

  let displayedResponse = "";
  let copyResetTimeoutId = null;
  let isSubmitting = false;

  function clearCopyResetTimeout() {
    if (copyResetTimeoutId !== null) {
      win.clearTimeout(copyResetTimeoutId);
      copyResetTimeoutId = null;
    }
  }

  function scheduleCopyButtonReset() {
    clearCopyResetTimeout();
    copyResetTimeoutId = win.setTimeout(() => {
      copyButton.textContent = "Copy JSON";
      copyResetTimeoutId = null;
    }, 1600);
  }

  function setLoading(isLoading) {
    isSubmitting = Boolean(isLoading);
    submitButton.disabled = false;
    if (isSubmitting) {
      submitButton.setAttribute("aria-disabled", "true");
    } else if (typeof submitButton.removeAttribute === "function") {
      submitButton.removeAttribute("aria-disabled");
    } else {
      submitButton.setAttribute("aria-disabled", "false");
    }
    submitButton.classList.toggle("loading", isSubmitting);
    submitButton.setAttribute("aria-busy", String(isSubmitting));
    submitLabel.classList.toggle("sr-only", isSubmitting);
    submitLabel.textContent = isSubmitting ? "Auditing…" : "Run audit";
  }

  function showResponse(data, isError = false) {
    clearCopyResetTimeout();
    try {
      displayedResponse = JSON.stringify(data, null, 2) ?? String(data);
    } catch {
      displayedResponse = String(data);
    }
    responseOutput.textContent = displayedResponse;
    resultPanel.hidden = false;
    reportContent.classList.remove("is-stale");
    reportContent.setAttribute("aria-busy", "false");
    copyButton.textContent = "Copy JSON";

    if (isError) {
      copyButton.hidden = true;
      copyButton.disabled = true;
      reportContent.hidden = true;
      resultUrl.textContent = "";
      if (typeof resultPanel.scrollIntoView === "function") {
        resultPanel.scrollIntoView({ behavior: "smooth", block: "start" });
      }
      coordinator.announceError(formatApiError(data), { focus: true });
      return;
    }

    copyButton.hidden = false;
    copyButton.disabled = false;
    reportContent.hidden = false;
    resultUrl.textContent =
      data && typeof data === "object" ? (data.final_url || data.requested_url || "") : "";

    let renderedSuccessfully = false;
    try {
      reportRenderer(data, doc);
      if (scoreCard) scoreCard.hidden = false;
      if (filterBar) filterBar.hidden = false;
      if (filterStatus) filterStatus.hidden = false;
      checkGrid.hidden = false;
      coordinator.announceStatus("Audit complete — here’s how your site performed.", "success");
      renderedSuccessfully = true;
    } catch (renderError) {
      console.error("Failed to render audit report:", renderError);
      if (scoreCard) scoreCard.hidden = true;
      if (filterBar) filterBar.hidden = true;
      if (filterStatus) filterStatus.hidden = true;
      checkGrid.hidden = true;
      checkGrid.innerHTML = "";
      if (technicalDetails) technicalDetails.open = true;
      coordinator.announceError(RENDER_ERROR_MESSAGE, { focus: false });
    }

    if (typeof resultPanel.scrollIntoView === "function") {
      resultPanel.scrollIntoView({ behavior: "smooth", block: "start" });
    }

    if (renderedSuccessfully) {
      coordinator.focusReportHeading();
    } else {
      coordinator.focusElement(errorAlert || statusMessage);
    }
  }

  async function handleSubmit(event) {
    event.preventDefault();
    if (isSubmitting || submitButton.getAttribute?.("aria-disabled") === "true") {
      return;
    }

    let normalizedUrl;
    try {
      normalizedUrl = normalizeAuditUrl(urlInput.value);
    } catch (error) {
      coordinator.showFieldError(error.message);
      return;
    }

    coordinator.clearFieldError();
    setLoading(true);
    clearCopyResetTimeout();
    copyButton.textContent = "Copy JSON";
    copyButton.disabled = true;
    resultPanel.hidden = false;
    reportContent.classList.add("is-stale");
    reportContent.setAttribute("aria-busy", "true");
    coordinator.announceStatus(`Auditing ${normalizedUrl}...`, "loading");

    let response;
    try {
      response = await win.fetch(`${apiBaseUrl}/api/audit`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url: normalizedUrl }),
      });
    } catch {
      showResponse(
        { detail: `Could not connect to the API at ${apiBaseUrl}. Make sure the backend is running.` },
        true,
      );
      setLoading(false);
      return;
    }

    let data;
    try {
      data = await response.json();
    } catch {
      data = { detail: `The server returned an unreadable response (${response.status}).` };
    }

    try {
      showResponse(data, !response.ok);
    } finally {
      setLoading(false);
    }
  }

  form.addEventListener("submit", handleSubmit);

  if (urlInput && typeof urlInput.addEventListener === "function") {
    urlInput.addEventListener("input", () => {
      const hasError =
        urlInput.getAttribute?.("aria-invalid") === "true" ||
        (urlError && (!urlError.hidden || Boolean(urlError.textContent)));
      if (hasError) {
        coordinator.clearFieldError();
      }
    });
  }

  if (filterBar && typeof filterBar.addEventListener === "function") {
    filterBar.addEventListener("click", (event) => {
      const target = event?.target;
      const pill = typeof target?.closest === "function" ? target.closest(".filter-pill") : target;
      if (!pill) return;
      const filter = pill.getAttribute ? pill.getAttribute("data-filter") : pill.dataset?.filter;
      if (filter) {
        applyFilter(filter, doc);
      }
    });
  }

  if (checkGrid && typeof checkGrid.addEventListener === "function") {
    checkGrid.addEventListener("click", (event) => {
      const target = event?.target;
      const actionButton = typeof target?.closest === "function"
        ? target.closest('[data-action="inspect-json"]')
        : target;
      if (!actionButton) return;
      if (technicalDetails) {
        technicalDetails.open = true;
        if (typeof technicalDetails.scrollIntoView === "function") {
          technicalDetails.scrollIntoView({ behavior: "smooth", block: "start" });
        }
      }
      if (responseOutput && typeof responseOutput.focus === "function") {
        responseOutput.focus();
      }
    });
  }

  copyButton.addEventListener("click", async () => {
    if (copyButton.disabled || !displayedResponse) return;

    try {
      if (!win.navigator?.clipboard || typeof win.navigator.clipboard.writeText !== "function") {
        throw new Error("Clipboard API unavailable");
      }
      await win.navigator.clipboard.writeText(displayedResponse);
      copyButton.textContent = "Copied";
      coordinator.announceStatus("Audit JSON copied to clipboard.", "success");
    } catch {
      copyButton.textContent = "Copy failed";
      coordinator.announceError("Could not copy audit JSON to clipboard.", { focus: false });
    } finally {
      scheduleCopyButtonReset();
    }
  });

  return { showResponse, handleSubmit, setLoading, coordinator };
}

if (typeof document !== "undefined" && document.querySelector("#audit-form")) {
  initApp(document, window, renderReport);
}

if (typeof module !== "undefined" && module.exports) {
  module.exports = {
    DEFAULT_ERROR_MESSAGE,
    RENDER_ERROR_MESSAGE,
    AUDIT_PILLARS,
    AUDIT_CATEGORY_REGISTRY,
    normalizeAuditUrl,
    formatApiError,
    escapeHtml,
    pluralize,
    getPathLabel,
    renderDiagnosticsDrawer,
    renderCard,
    buildCrawlAccessCard,
    buildAiPolicyCard,
    buildMarkdownDeliveryCard,
    buildRobotsCard,
    buildLlmsCard,
    buildJavaScriptCard,
    buildSchemaCard,
    buildContentStructureCard,
    buildProvenanceCard,
    buildDiscoveryCard,
    buildErrorFallbackCard,
    formatFilterStatus,
    createLiveRegionCoordinator,
    applyFilter,
    renderReport,
    initApp,
  };
}
