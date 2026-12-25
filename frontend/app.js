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

function renderCard({ icon, title, state, label, summary, detail, items = [] }) {
  const safeState = ["pass", "fail", "warn"].includes(state) ? state : "warn";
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
        <span class="badge ${safeState}">${escapeHtml(label)}</span>
      </div>
      <p class="check-summary">${escapeHtml(summary)}</p>
      <p class="check-detail">${escapeHtml(detail)}</p>
    </div>${itemList}
  </article>`;
}

function formatDirectiveLabel(directive) {
  const source = directive.source || "page";
  const name = directive.directive || "restricted";
  const targetSuffix = directive.target ? ` (${directive.target})` : "";
  return `${source} · ${name}${targetSuffix}`;
}

function buildRobotsCard(robots) {
  const agents = Array.isArray(robots.agents) ? robots.agents : [];
  const pageDirectives = Array.isArray(robots.page_directives) ? robots.page_directives : [];

  if (robots.error) {
    const items = agents.map((agent) => {
      const categoryLabel = agent.category === "training" ? "Training" : "Search";
      return { text: `${categoryLabel} · ${agent.agent} Unknown`, tone: "neutral" };
    });
    for (const directive of pageDirectives) {
      items.push({ text: formatDirectiveLabel(directive), tone: "warn" });
    }
    return {
      icon: "◎",
      title: "AI crawler access",
      state: "fail",
      label: "Check failed",
      summary: "Could not check robots.txt",
      detail: `robots.txt check failed (${robots.error}). Crawler access could not be verified.`,
      items,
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

  const items = sortedAgents.map((agent) => {
    const isTraining = agent.category === "training";
    const categoryLabel = isTraining ? "Training" : "Search";
    if (agent.status === "blocked") {
      return {
        text: `${categoryLabel} · ${agent.agent} Blocked`,
        tone: isTraining ? "neutral" : "fail",
      };
    }
    if (agent.status === "allowed") {
      return { text: `${categoryLabel} · ${agent.agent} Allowed`, tone: "pass" };
    }
    return { text: `${categoryLabel} · ${agent.agent} Unknown`, tone: "neutral" };
  });

  if (pageDirectives.length > 0) {
    for (const directive of pageDirectives) {
      const isSearchBlockingDirective =
        !robots.passed || ["noindex", "none", "nosnippet"].includes(directive.directive);
      items.push({
        text: formatDirectiveLabel(directive),
        tone: isSearchBlockingDirective ? "fail" : "warn",
      });
    }
  } else {
    items.push({ text: "No blocking page directives", tone: "pass" });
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
  };
}

function buildLlmsCard(llms) {
  const files = Array.isArray(llms.files) ? llms.files : [];
  const items = [];

  for (const file of files) {
    const path = getPathLabel(file.url);
    const issues = Array.isArray(file.issues) ? file.issues : [];
    const sectionCount = Number(file.section_count) || 0;
    const linkCount = Number(file.link_count) || 0;

    if (file.found && file.valid_markdown) {
      items.push({ text: `${path} · Valid`, tone: "pass" });
      if (sectionCount > 0 || linkCount > 0) {
        items.push({
          text: `${pluralize(sectionCount, "section")} · ${pluralize(linkCount, "link")}`,
          tone: "neutral",
        });
      }
      if (file.truncated) {
        items.push({ text: `${path} · Truncated`, tone: "warn" });
      }
    } else if (file.found && !file.valid_markdown) {
      items.push({ text: `${path} · Invalid Markdown`, tone: "fail" });
      if (file.truncated) {
        items.push({ text: `${path} · Truncated`, tone: "warn" });
      }
      if (issues.length > 0) {
        for (const issue of issues.slice(0, 3)) {
          items.push({ text: issue, tone: "fail" });
        }
      } else {
        items.push({ text: `${path} · Validation failed`, tone: "warn" });
      }
      if (sectionCount > 0 || linkCount > 0) {
        items.push({
          text: `${pluralize(sectionCount, "section")} · ${pluralize(linkCount, "link")}`,
          tone: "neutral",
        });
      }
    } else if (!file.error || file.error === "HTTP 404") {
      items.push({ text: `${path} · Not found`, tone: "neutral" });
    } else {
      items.push({ text: `${path} · Error (${file.error})`, tone: "fail" });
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
  const scriptCount = Number(schema.script_count) || 0;
  const invalidScriptCount = Number(schema.invalid_script_count) || 0;
  const validContextCount = Number(schema.valid_context_count) || 0;
  const keyEntities = schema.key_entities && typeof schema.key_entities === "object"
    ? schema.key_entities
    : {};
  const keyEntries = Object.entries(keyEntities);
  const presentCount = keyEntries.filter(([, present]) => Boolean(present)).length;
  const keySummary = keyEntries.length
    ? `${presentCount} of ${keyEntries.length} key entities detected.`
    : "";
  const entityChecks = Array.isArray(schema.entity_checks) ? schema.entity_checks : [];
  const incompleteChecks = entityChecks.filter((check) => !check.complete);
  const renderedOnlyTypes = Array.isArray(schema.rendered_only_types)
    ? schema.rendered_only_types
    : [];
  const issues = Array.isArray(schema.issues) ? schema.issues : [];

  const items = keyEntries.map(([entity, present]) => ({
    text: `${present ? "Present" : "Missing"} · ${entity}`,
    tone: present ? "pass" : "neutral",
  }));

  const extraTypes = (Array.isArray(schema.types) ? schema.types : []).filter(
    (type) => !(type in keyEntities),
  );
  for (const type of extraTypes) {
    items.push({ text: `Detected · ${type}`, tone: "neutral" });
  }

  if (scriptCount > 0) {
    if (validContextCount < scriptCount) {
      items.push({
        text: `${validContextCount}/${scriptCount} valid @context`,
        tone: "fail",
      });
    }
    items.push({
      text: schema.has_entity_links ? "Entity links found" : "No entity links",
      tone: schema.has_entity_links ? "pass" : "warn",
    });
  }

  for (const check of incompleteChecks) {
    const missingProps = Array.isArray(check.missing_properties) ? check.missing_properties : [];
    items.push({
      text: missingProps.length
        ? `${check.entity_type} missing ${missingProps.join(", ")}`
        : `${check.entity_type} incomplete`,
      tone: "fail",
    });
  }

  if (renderedOnlyTypes.length > 0) {
    items.push({
      text: `Rendered-only · ${renderedOnlyTypes.join(", ")}`,
      tone: "warn",
    });
  } else if (schema.rendered_only_types === null) {
    items.push({
      text: "Rendered-DOM comparison unavailable",
      tone: "neutral",
    });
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
    summary = "Fix incomplete Schema.org markup";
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
  };
}

function buildContentStructureCard(structure) {
  const passed = Boolean(structure.passed);
  const issues = Array.isArray(structure.issues) ? structure.issues : [];
  const skippedLevels = Array.isArray(structure.skipped_heading_levels)
    ? structure.skipped_heading_levels
    : [];
  const densityPct = Math.round((Number(structure.content_density) || 0) * 100);
  const h1Count = Number(structure.h1_count) || 0;
  const listCount = Number(structure.list_count) || 0;
  const tableCount = Number(structure.data_table_count) || 0;
  const faqCount = Number(structure.faq_count) || 0;
  const totalWords = Number(structure.total_word_count) || 0;
  const mainWords = Number(structure.main_content_word_count) || 0;

  const items = [
    {
      text: `${densityPct}% main density`,
      tone: densityPct >= 30 && totalWords > 0 ? "pass" : "warn",
    },
    {
      text: structure.has_primary_landmark ? "Primary landmark found" : "Missing <main>/<article>",
      tone: structure.has_primary_landmark ? "pass" : "fail",
    },
    {
      text: `${h1Count} H1`,
      tone: h1Count === 1 ? "pass" : "warn",
    },
    {
      text: pluralize(listCount, "list"),
      tone: listCount > 0 ? "pass" : "neutral",
    },
    {
      text: pluralize(tableCount, "table"),
      tone: tableCount > 0 ? "pass" : "neutral",
    },
  ];

  if (faqCount > 0) {
    items.push({ text: pluralize(faqCount, "FAQ"), tone: "pass" });
  }

  if (skippedLevels.length > 0) {
    items.push({
      text: `Skipped headings · ${skippedLevels.join(", ")}`,
      tone: "warn",
    });
  }

  const metricsSummary = `${densityPct}% main-content density (${mainWords}/${totalWords} words) · ${h1Count} H1 · ${pluralize(listCount, "list")} · ${pluralize(tableCount, "table")} · ${pluralize(faqCount, "FAQ")}.`;
  const detail = passed || issues.length === 0
    ? metricsSummary
    : `${issues[0]} ${metricsSummary}`;

  return {
    icon: "▤",
    title: "Content structure",
    state: passed ? "pass" : "warn",
    label: passed ? "Passed" : "Improve",
    summary: passed
      ? "Semantic HTML structure is clear"
      : `${pluralize(issues.length || 1, "structural issue")} found`,
    detail,
    items,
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

  const items = [];
  if (provenance.canonical_url) {
    items.push({ text: "Canonical set", tone: "pass" });
  } else {
    items.push({ text: "Missing canonical URL", tone: "warn" });
  }

  if (authors.length > 0 || publishers.length > 0) {
    for (const author of authors.slice(0, 2)) {
      items.push({ text: `Author · ${author}`, tone: "pass" });
    }
    for (const publisher of publishers.slice(0, 2)) {
      items.push({ text: `Publisher · ${publisher}`, tone: "pass" });
    }
  } else {
    items.push({ text: "Missing author/publisher", tone: "warn" });
  }

  if (provenance.modified_date) {
    items.push({ text: `Modified ${provenance.modified_date}`, tone: "pass" });
  } else if (provenance.published_date) {
    items.push({ text: `Published ${provenance.published_date}`, tone: "pass" });
  } else if (provenance.last_modified) {
    items.push({ text: `Last-Modified ${provenance.last_modified}`, tone: "pass" });
  } else {
    items.push({ text: "No freshness date", tone: "warn" });
  }

  if (sameAs.length > 0) {
    items.push({ text: pluralize(sameAs.length, "sameAs link"), tone: "pass" });
  }
  if (entityIds.length > 0) {
    items.push({ text: pluralize(entityIds.length, "entity ID"), tone: "neutral" });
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
    items.push({ text: `${sitemapPath} · ${errorSuffix}`, tone: discovery.error && discovery.error !== "HTTP 404" ? "fail" : "warn" });
  }

  items.push({
    text: sourceLabel,
    tone: discovery.sitemap_source === "robots" ? "pass" : "neutral",
  });

  if (discovery.sitemap_type) {
    items.push({ text: `Type · ${discovery.sitemap_type}`, tone: "neutral" });
  }

  if (discovery.latest_lastmod) {
    items.push({ text: `Updated ${discovery.latest_lastmod}`, tone: "pass" });
  }

  if (feeds.length > 0) {
    items.push({ text: `${pluralize(feeds.length, "feed")} detected`, tone: "pass" });
  } else {
    items.push({ text: "No RSS/Atom feeds", tone: "neutral" });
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
  };
}

function assertAuditPayload(data) {
  if (!data || typeof data !== "object") {
    throw new TypeError("Invalid audit response payload.");
  }
  const requiredSections = [
    "robots",
    "llms",
    "javascript",
    "schema",
    "content_structure",
    "provenance",
    "discovery",
  ];
  for (const key of requiredSections) {
    if (!data[key] || typeof data[key] !== "object") {
      throw new TypeError(`Audit response is missing required "${key}" report section.`);
    }
  }
}

function renderReport(data, doc = document) {
  assertAuditPayload(data);

  const robotsPass = Boolean(data.robots.passed);
  const llmsPass = Boolean(data.llms.passed);
  const jsKnown =
    data.javascript.rendering_available !== false &&
    data.javascript.js_reliant !== null &&
    data.javascript.js_reliant !== undefined;
  const jsPass = jsKnown && !data.javascript.js_reliant;
  const schemaPass =
    typeof data.schema.passed === "boolean"
      ? data.schema.passed
      : data.schema.script_count > 0 && data.schema.invalid_script_count === 0;
  const contentStructurePass = Boolean(data.content_structure.passed);
  const provenancePass = Boolean(data.provenance.passed);
  const discoveryPass = Boolean(data.discovery.passed);

  const results = [
    robotsPass,
    llmsPass,
    jsKnown ? jsPass : null,
    schemaPass,
    contentStructurePass,
    provenancePass,
    discoveryPass,
  ];
  const evaluated = results.filter((value) => value !== null);
  const passed = evaluated.filter(Boolean).length;
  const attention = evaluated.length - passed;
  const score = evaluated.length ? Math.round((passed / evaluated.length) * 100) : 0;

  doc.querySelector("#score-value").textContent = score;
  const scoreRing = doc.querySelector("#score-ring");
  scoreRing.style.setProperty("--score", `${score}%`);
  scoreRing.setAttribute("aria-valuenow", String(score));
  scoreRing.setAttribute("aria-valuetext", `${score} out of 100`);
  doc.querySelector("#passed-count").textContent = passed;
  doc.querySelector("#attention-count").textContent = attention;

  const scoreTitle =
    score >= 75
      ? "AI-ready foundation"
      : score >= 50
        ? "A solid start"
        : "There’s room to improve";
  const scoreDescription =
    score >= 75
      ? "Your site gives AI systems strong signals. Review the details below to fine-tune visibility."
      : "Address the highlighted checks to make your content easier for AI systems to find and understand.";
  doc.querySelector("#score-title").textContent = scoreTitle;
  doc.querySelector("#score-description").textContent = scoreDescription;

  const cards = [
    buildRobotsCard(data.robots),
    buildLlmsCard(data.llms),
    buildJavaScriptCard(data.javascript, jsKnown, jsPass),
    buildSchemaCard(data.schema, schemaPass),
    buildContentStructureCard(data.content_structure),
    buildProvenanceCard(data.provenance),
    buildDiscoveryCard(data.discovery),
  ];
  doc.querySelector("#check-grid").innerHTML = cards.map(renderCard).join("");
}

function initApp(doc = document, win = window, reportRenderer = renderReport) {
  const form = doc.querySelector("#audit-form");
  const urlInput = doc.querySelector("#website-url");
  const submitButton = doc.querySelector("#submit-button");
  const submitLabel = submitButton.querySelector(".button-label");
  const resultPanel = doc.querySelector("#result-panel");
  const responseOutput = doc.querySelector("#response-output");
  const statusMessage = doc.querySelector("#status-message");
  const copyButton = doc.querySelector("#copy-button");
  const reportContent = doc.querySelector("#report-content");
  const scoreCard = doc.querySelector("#score-card");
  const resultUrl = doc.querySelector("#result-url");
  const checkGrid = doc.querySelector("#check-grid");
  const technicalDetails = doc.querySelector("#technical-details");
  const apiMeta = doc.querySelector('meta[name="geo-audit-api-url"]');
  const apiBaseUrl = (apiMeta ? apiMeta.content : "").replace(/\/$/, "");

  let displayedResponse = "";
  let copyResetTimeoutId = null;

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
    submitButton.disabled = isLoading;
    submitButton.classList.toggle("loading", isLoading);
    submitButton.setAttribute("aria-busy", String(isLoading));
    submitLabel.classList.toggle("sr-only", isLoading);
    submitLabel.textContent = isLoading ? "Auditing…" : "Run audit";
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
      statusMessage.className = "status-message error";
      statusMessage.textContent = formatApiError(data);
      if (typeof resultPanel.scrollIntoView === "function") {
        resultPanel.scrollIntoView({ behavior: "smooth", block: "start" });
      }
      return;
    }

    copyButton.hidden = false;
    copyButton.disabled = false;
    reportContent.hidden = false;
    resultUrl.textContent =
      data && typeof data === "object" ? (data.final_url || data.requested_url || "") : "";

    try {
      reportRenderer(data, doc);
      if (scoreCard) scoreCard.hidden = false;
      checkGrid.hidden = false;
      statusMessage.className = "status-message success";
      statusMessage.textContent = "Audit complete — here’s how your site performed.";
    } catch (renderError) {
      console.error("Failed to render audit report:", renderError);
      if (scoreCard) scoreCard.hidden = true;
      checkGrid.hidden = true;
      checkGrid.innerHTML = "";
      if (technicalDetails) technicalDetails.open = true;
      statusMessage.className = "status-message error";
      statusMessage.textContent = RENDER_ERROR_MESSAGE;
    }

    if (typeof resultPanel.scrollIntoView === "function") {
      resultPanel.scrollIntoView({ behavior: "smooth", block: "start" });
    }
  }

  async function handleSubmit(event) {
    event.preventDefault();
    if (typeof form.reportValidity === "function" && !form.reportValidity()) return;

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

  copyButton.addEventListener("click", async () => {
    if (copyButton.disabled || !displayedResponse) return;

    try {
      if (!win.navigator?.clipboard || typeof win.navigator.clipboard.writeText !== "function") {
        throw new Error("Clipboard API unavailable");
      }
      await win.navigator.clipboard.writeText(displayedResponse);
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

  return { showResponse, handleSubmit, setLoading };
}

if (typeof document !== "undefined" && document.querySelector("#audit-form")) {
  initApp(document, window, renderReport);
}

if (typeof module !== "undefined" && module.exports) {
  module.exports = {
    DEFAULT_ERROR_MESSAGE,
    RENDER_ERROR_MESSAGE,
    normalizeAuditUrl,
    formatApiError,
    escapeHtml,
    pluralize,
    getPathLabel,
    renderCard,
    buildRobotsCard,
    buildLlmsCard,
    buildJavaScriptCard,
    buildSchemaCard,
    buildContentStructureCard,
    buildProvenanceCard,
    buildDiscoveryCard,
    renderReport,
    initApp,
  };
}
