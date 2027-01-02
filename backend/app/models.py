import re
from typing import Annotated, Literal

from pydantic import AnyHttpUrl, BaseModel, Field, field_validator


LLMsLinkCheckMode = Literal["syntax", "sampled", "full"]


class AuditRequest(BaseModel):
    url: AnyHttpUrl
    include_deep_verification: bool = False
    depth: Literal["standard", "deep"] = "standard"
    llms_link_check_mode: LLMsLinkCheckMode = "sampled"
    sample_pages: bool = False
    max_sample_pages: int | None = Field(default=None, ge=1, le=50)

    @field_validator("url", mode="before")
    @classmethod
    def default_to_https(cls, value: object) -> object:
        if not isinstance(value, str):
            return value

        value = value.strip()
        if value.startswith("//"):
            return f"https:{value}"
        # A numeric port on a bare host is not a URL scheme.
        if value and not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*:(?!\d+(?:$|[/?#]))", value):
            return f"https://{value}"
        return value


class ValidationFinding(BaseModel):
    code: str
    severity: Literal["error", "warning", "info"]
    message: str
    target: str | None = None


class AgentRule(BaseModel):
    agent: str
    status: Literal["allowed", "blocked", "unknown"]
    category: Literal["search", "training"] = "search"
    matched_rule: str | None = None
    matched_group: str | None = None
    crawl_delay: float | None = None
    live_status: Literal["allowed", "blocked", "unknown"] | None = None
    live_status_code: int | None = None


class PageDirective(BaseModel):
    source: Literal["x-robots-tag", "meta"]
    directive: Literal[
        "noindex",
        "noai",
        "noimageai",
        "nosnippet",
        "none",
        "max-snippet",
        "max-image-preview",
        "max-video-preview",
        "unavailable_after",
    ]
    target: str | None = None
    value: str | None = None
    hop_url: str | None = None


class RedirectHop(BaseModel):
    url: str
    status_code: int
    location: str | None = None
    x_robots_tag: list[str] = Field(default_factory=list)


class WafBarrier(BaseModel):
    provider: str
    signal_type: Literal["header", "status_code", "html_interstitial", "meta_refresh"]
    signal: str
    status_code: int | None = None
    detail: str | None = None


class CrawlerProbeResult(BaseModel):
    agent: str
    category: Literal["search", "training"] = "search"
    user_agent: str
    status_code: int | None = None
    final_url: str | None = None
    redirect_count: int = 0
    redirect_loop: bool = False
    max_hops_exceeded: bool = False
    waf_detected: bool = False
    waf_barriers: list[WafBarrier] = Field(default_factory=list)
    body_bytes: int | None = None
    body_size_ratio: float | None = None
    status_parity: bool | None = None
    url_parity: bool | None = None
    body_size_parity: bool | None = None
    parity_passed: bool = True
    accessible: bool = True
    timed_out: bool = False
    error: str | None = None


class RateLimitInfo(BaseModel):
    limit: int | None = None
    remaining: int | None = None
    reset_seconds: int | None = None
    policy: str | None = None
    raw_headers: dict[str, str] = Field(default_factory=dict)


class CrawlAccessReport(BaseModel):
    initial_url: str
    final_url: str
    final_status_code: int
    content_type: str | None = None
    is_html: bool = True
    redirect_count: int = 0
    redirect_hops: list[RedirectHop] = Field(default_factory=list)
    redirect_loop: bool = False
    max_hops_exceeded: bool = False
    waf_detected: bool = False
    waf_barriers: list[WafBarrier] = Field(default_factory=list)
    crawler_probes: list[CrawlerProbeResult] = Field(default_factory=list)
    probe_parity_passed: bool = True
    access_gate_detected: bool = False
    access_gate_type: Literal["auth_required", "payment_required"] | None = None
    www_authenticate_schemes: list[str] = Field(default_factory=list)
    payment_headers: dict[str, str] = Field(default_factory=dict)
    retry_after_raw: str | None = None
    retry_after_seconds: int | None = None
    rate_limit_headers: dict[str, str] = Field(default_factory=dict)
    rate_limit: RateLimitInfo | None = None
    passed: bool = True
    findings: list[ValidationFinding] = Field(default_factory=list)
    error: str | None = None


class ContentSignalDirective(BaseModel):
    source: Literal["robots.txt", "http_header"]
    user_agent: str | None = None
    signals: dict[str, Literal["yes", "no"]] = Field(default_factory=dict)
    raw: str


class ContentUsageDirective(BaseModel):
    source: Literal["robots.txt", "http_header"]
    user_agent: str | None = None
    path: str | None = None
    preferences: dict[str, Literal["y", "n"]] = Field(default_factory=dict)
    raw: str


class AITxtRule(BaseModel):
    user_agent: str
    directive: Literal["allow", "disallow"]
    pattern: str


class AITxtReport(BaseModel):
    url: str
    found: bool = False
    valid: bool = False
    rules: list[AITxtRule] = Field(default_factory=list)
    usage_preferences: dict[str, dict[str, Literal["allowed", "blocked"]]] = Field(default_factory=dict)
    matched_agents: dict[str, Literal["allowed", "blocked"]] = Field(default_factory=dict)
    issues: list[str] = Field(default_factory=list)
    error: str | None = None


class TDMSignal(BaseModel):
    source: Literal["http_header", "html_meta", "tdmrep_json"]
    reservation: Literal["reserved", "not_reserved"] | None = None
    policy_url: str | None = None
    matched_location: str | None = None
    raw_reservation: str | None = None


class RobotsReport(BaseModel):
    url: str
    found: bool
    passed: bool
    agents: list[AgentRule]
    evaluated_url: str | None = None
    search_passed: bool = True
    training_passed: bool = True
    byte_length: int | None = None
    truncated: bool = False
    crawl_delay: float | None = None
    crawl_delays: dict[str, float] = Field(default_factory=dict)
    page_directives: list[PageDirective] = Field(default_factory=list)
    content_signals: list[ContentSignalDirective] = Field(default_factory=list)
    malformed_content_signals: list[str] = Field(default_factory=list)
    content_usage: list[ContentUsageDirective] = Field(default_factory=list)
    malformed_content_usage: list[str] = Field(default_factory=list)
    tdm_signals: list[TDMSignal] = Field(default_factory=list)
    tdm_reservation: Literal["reserved", "not_reserved", "not_declared"] = "not_declared"
    tdm_policy_url: str | None = None
    sitemaps: list[str] = Field(default_factory=list)
    licenses: list[str] = Field(default_factory=list)
    redirect_count: int = 0
    redirect_hops: list[RedirectHop] = Field(default_factory=list)
    waf_detected: bool = False
    waf_barriers: list[WafBarrier] = Field(default_factory=list)
    findings: list[ValidationFinding] = Field(default_factory=list)
    error: str | None = None


LLMsDiscoverySource = Literal["root", "subpath", "http_link_header", "html_link"]


class LLMsLinkCheck(BaseModel):
    url: str
    valid_syntax: bool = True
    has_description: bool = False
    reachable: bool | None = None
    status_code: int | None = None
    error: str | None = None
    robots_blocked_agents: list[str] = Field(default_factory=list)


class LLMsFileReport(BaseModel):
    url: str
    found: bool
    valid_markdown: bool
    has_h1: bool
    content_type: str | None = None
    byte_length: int | None = None
    truncated: bool = False
    has_blockquote_summary: bool = False
    section_count: int = 0
    link_count: int = 0
    invalid_link_count: int = 0
    checked_link_count: int = 0
    broken_link_count: int = 0
    described_link_count: int = 0
    link_check_mode: LLMsLinkCheckMode = "sampled"
    link_checks: list[LLMsLinkCheck] = Field(default_factory=list)
    link_checks_truncated: bool = False
    estimated_tokens: int = 0
    required_tokens: int | None = None
    optional_tokens: int | None = None
    token_count_truncated: bool = False
    token_encoding: str | None = None
    token_budget_tier: Literal["compact", "standard", "large", "oversized"] | None = None
    exceeds_token_budget: bool = False
    discovery_source: LLMsDiscoverySource | None = None
    robots_blocked_agents: list[str] = Field(default_factory=list)
    issues: list[str] = Field(default_factory=list)
    error: str | None = None


class LLMsParityReport(BaseModel):
    llms_url: str
    llms_full_url: str
    h1_title_match: bool | None = None
    llms_h1_title: str | None = None
    llms_full_h1_title: str | None = None
    h2_overlap_ratio: float | None = None
    missing_h2_headings: list[str] = Field(default_factory=list)
    word_count_ratio: float | None = None
    token_count_ratio: float | None = None
    full_smaller_than_index: bool = False
    md_link_count: int = 0
    covered_md_link_count: int = 0
    md_link_coverage_ratio: float | None = None
    passed: bool = True
    issues: list[str] = Field(default_factory=list)


class LLMsReport(BaseModel):
    passed: bool
    files: list[LLMsFileReport]
    parity: LLMsParityReport | None = None
    findings: list[ValidationFinding] = Field(default_factory=list)


class JavaScriptReport(BaseModel):
    raw_word_count: int
    rendered_word_count: int | None
    raw_to_rendered_ratio: float | None
    js_reliant: bool | None
    rendering_available: bool = True
    error: str | None = None
    raw_primary_word_count: int | None = None
    rendered_primary_word_count: int | None = None
    primary_raw_to_rendered_ratio: float | None = None
    raw_primary_heading_count: int | None = None
    rendered_primary_heading_count: int | None = None
    primary_heading_parity: bool | None = None
    parity_passed: bool | None = None
    directive_parity: bool | None = None
    metadata_parity: bool | None = None
    schema_parity: bool | None = None
    structure_parity: bool | None = None
    hydration_frameworks: list[str] = Field(default_factory=list)
    hydration_markers: list[str] = Field(default_factory=list)
    hydration_detected: bool = False
    empty_spa_shell_detected: bool = False
    spa_shell_ids: list[str] = Field(default_factory=list)
    findings: list[ValidationFinding] = Field(default_factory=list)


class SameAsLink(BaseModel):
    url: str
    authority: str | None = None
    is_authoritative: bool = False
    is_self_referential: bool = False
    valid: bool = True
    reachable: bool | None = None
    status_code: int | None = None
    error: str | None = None


class TopicEntity(BaseModel):
    relation: Literal["about", "mentions", "knowsAbout"]
    name: str | None = None
    entity_type: str | None = None
    entity_id: str | None = None
    url: str | None = None
    same_as: list[str] = Field(default_factory=list)
    grounded: bool = False


class EntityCheck(BaseModel):
    entity_type: str
    complete: bool
    missing_properties: list[str] = Field(default_factory=list)
    has_entity_links: bool = False
    is_primary: bool = True
    source_format: Literal["json-ld", "microdata", "rdfa"] = "json-ld"
    entity_id: str | None = None
    resolved_type: str | None = None


class PaywallSelectorCheck(BaseModel):
    css_selector: str | None = None
    is_accessible_for_free: bool | None = None
    valid_syntax: bool = True
    matched_node_count: int = 0
    entity_type: str = "WebPageElement"
    owner_entity_type: str | None = None
    error: str | None = None


class SchemaReport(BaseModel):
    script_count: int
    types: list[str]
    key_entities: dict[str, bool]
    invalid_script_count: int
    passed: bool = False
    valid_context_count: int = 0
    entity_checks: list[EntityCheck] = Field(default_factory=list)
    has_entity_links: bool = False
    rendered_only_types: list[str] | None = None
    issues: list[str] = Field(default_factory=list)
    detected_formats: list[str] = Field(default_factory=list)
    opengraph: dict[str, str] = Field(default_factory=dict)
    twitter_cards: dict[str, str] = Field(default_factory=dict)
    dublin_core: dict[str, list[str]] = Field(default_factory=dict)
    scholarly_citation: dict[str, list[str]] = Field(default_factory=dict)
    authoritative_same_as: list[str] = Field(default_factory=list)
    same_as_authorities: list[str] = Field(default_factory=list)
    same_as_links: list[SameAsLink] = Field(default_factory=list)
    topic_entities: list[TopicEntity] = Field(default_factory=list)
    entity_identifiers: list[str] = Field(default_factory=list)
    is_accessible_for_free: bool | None = None
    paywall_declared: bool = False
    paywall_has_part_count: int = 0
    paywall_selector_checks: list[PaywallSelectorCheck] = Field(default_factory=list)
    missing_paywall_selectors: list[str] = Field(default_factory=list)
    invalid_paywall_selectors: list[str] = Field(default_factory=list)
    findings: list[ValidationFinding] = Field(default_factory=list)


class ContentStructureFinding(ValidationFinding):
    pass


class OversizedSectionInfo(BaseModel):
    heading: str = ""
    level: int = 0
    heading_id: str | None = None
    token_count: int = 0


class ContentStructureReport(BaseModel):
    landmarks: dict[str, int]
    has_primary_landmark: bool
    heading_counts: dict[str, int]
    h1_count: int
    skipped_heading_levels: list[str]
    heading_hierarchy_valid: bool
    list_count: int
    data_table_count: int
    faq_count: int
    total_word_count: int
    main_content_word_count: int
    content_density: float
    passed: bool
    issues: list[str]
    chunkability_score: int = 0
    score_breakdown: dict[str, int] = Field(default_factory=dict)
    findings: list[ContentStructureFinding] = Field(default_factory=list)
    paragraph_count: int = 0
    max_paragraph_word_count: int = 0
    oversized_paragraph_count: int = 0
    words_per_heading: float | None = None
    has_title: bool = False
    has_meta_description: bool = False
    image_count: int = 0
    images_with_alt_count: int = 0
    image_alt_coverage: float | None = None
    svg_count: int = 0
    accessible_svg_count: int = 0
    svg_accessibility_coverage: float | None = None
    video_count: int = 0
    captioned_video_count: int = 0
    audio_count: int = 0
    captioned_audio_count: int = 0
    canvas_count: int = 0
    accessible_canvas_count: int = 0
    figure_count: int = 0
    figures_with_caption_count: int = 0
    lazy_image_placeholder_count: int = 0
    code_block_count: int = 0
    code_blocks_with_language_count: int = 0
    blockquote_count: int = 0
    cite_count: int = 0
    total_table_count: int = 0
    headerless_table_count: int = 0
    tables_with_caption_count: int = 0
    external_citation_link_count: int = 0
    data_nosnippet_count: int = 0
    data_nosnippet_word_count: int = 0
    data_nosnippet_word_ratio: float = 0.0
    iframe_count: int = 0
    primary_iframe_count: int = 0
    primary_bpe_token_count: int = 0
    section_count: int = 0
    max_section_bpe_tokens: int = 0
    avg_section_bpe_tokens: float | None = None
    oversized_section_count: int = 0
    oversized_sections: list[OversizedSectionInfo] = Field(default_factory=list)
    subheading_count: int = 0
    anchored_subheading_count: int = 0
    heading_anchor_coverage: float | None = None
    empty_heading_id_count: int = 0
    duplicate_heading_ids: list[str] = Field(default_factory=list)
    hidden_element_count: int = 0
    hidden_primary_element_count: int = 0
    hidden_primary_word_count: int = 0
    open_details_count: int = 0
    collapsed_details_count: int = 0
    collapsed_details_word_count: int = 0
    modal_overlay_count: int = 0
    modal_overlay_word_count: int = 0


class HreflangLink(BaseModel):
    hreflang: str
    url: str
    valid_tag: bool = True


class ProvenanceReport(BaseModel):
    passed: bool
    canonical_url: str | None = None
    canonical_status: Literal[
        "match",
        "normalized_match",
        "same_origin_mismatch",
        "cross_origin_mismatch",
        "missing",
    ] | None = None
    canonical_matches_final_url: bool | None = None
    html_lang: str | None = None
    content_language: str | None = None
    og_locale: str | None = None
    hreflang_links: list[HreflangLink] = Field(default_factory=list)
    authors: list[str] = Field(default_factory=list)
    grounded_authors: list[str] = Field(default_factory=list)
    publishers: list[str] = Field(default_factory=list)
    published_date: str | None = None
    modified_date: str | None = None
    last_modified: str | None = None
    dates_valid: bool = True
    same_as: list[str] = Field(default_factory=list)
    entity_ids: list[str] = Field(default_factory=list)
    license_urls: list[str] = Field(default_factory=list)
    rsl_license_urls: list[str] = Field(default_factory=list)
    acquire_license_urls: list[str] = Field(default_factory=list)
    credit_texts: list[str] = Field(default_factory=list)
    copyright_notices: list[str] = Field(default_factory=list)
    transcripts: list[str] = Field(default_factory=list)
    digital_source_types: list[str] = Field(default_factory=list)
    detected_formats: list[str] = Field(default_factory=list)
    authoritative_same_as: list[str] = Field(default_factory=list)
    same_as_authorities: list[str] = Field(default_factory=list)
    same_as_links: list[SameAsLink] = Field(default_factory=list)
    topic_entities: list[TopicEntity] = Field(default_factory=list)
    entity_identifiers: list[str] = Field(default_factory=list)
    issues: list[str] = Field(default_factory=list)
    findings: list[ValidationFinding] = Field(default_factory=list)


class FeedLink(BaseModel):
    url: str
    type: str
    title: str | None = None
    reachable: bool | None = None
    status_code: int | None = None
    content_type: str | None = None
    error: str | None = None


class MarkdownAlternateLink(BaseModel):
    url: str
    type: str
    title: str | None = None
    source: Literal["html_link", "http_link_header"] = "html_link"


class DiscoveryReport(BaseModel):
    sitemap_url: str
    sitemap_source: Literal["robots", "default"]
    sitemap_found: bool
    sitemap_valid: bool
    sitemap_type: Literal["urlset", "sitemapindex"] | None = None
    url_count: int = 0
    latest_lastmod: str | None = None
    target_lastmod: str | None = None
    lastmod_coverage: float | None = None
    future_lastmod_count: int = 0
    sitemaps_checked: int = 0
    final_url_in_sitemap: bool | None = None
    sitemap_truncated: bool = False
    hreflang_link_count: int = 0
    news_entry_count: int = 0
    feeds: list[FeedLink] = Field(default_factory=list)
    reachable_feed_count: int = 0
    markdown_alternates: list[MarkdownAlternateLink] = Field(default_factory=list)
    vary_accept: bool = False
    passed: bool
    issues: list[str] = Field(default_factory=list)
    findings: list[ValidationFinding] = Field(default_factory=list)
    error: str | None = None


class TDMRepFileReport(BaseModel):
    url: str
    found: bool
    valid: bool = False
    rule_count: int = 0
    matched_location: str | None = None
    matched_reservation: Literal["reserved", "not_reserved"] | None = None
    matched_policy_url: str | None = None
    error: str | None = None


class PolicyConflict(BaseModel):
    layers: list[str] = Field(default_factory=list)
    message: str


class AgentEffectivePolicy(BaseModel):
    agent: str
    category: Literal["search", "training"]
    crawl: Literal["allowed", "blocked", "unknown"]
    search: Literal["allowed", "blocked", "unknown"]
    ai_train: Literal["allowed", "blocked", "unknown"]
    ai_input: Literal["allowed", "blocked", "unknown"]
    sources: list[str] = Field(default_factory=list)
    conflicts: list[str] = Field(default_factory=list)


class TDMPolicyVerification(BaseModel):
    url: str
    final_url: str | None = None
    reachable: bool = False
    status_code: int | None = None
    content_type: str | None = None
    valid_media_type: bool = False
    byte_length: int | None = None
    truncated: bool = False
    passed: bool = False
    issues: list[str] = Field(default_factory=list)
    error: str | None = None


RSLDiscoverySource = Literal["robots_txt", "html_link", "http_link_header", "well_known"]


class RSLPaymentTerm(BaseModel):
    type: str
    standard: str | None = None
    custom: str | None = None
    amount: str | None = None
    currency: str | None = None


class RSLContentRule(BaseModel):
    url_pattern: str = "/"
    matched: bool = False
    server: str | None = None
    permits: dict[str, list[str]] = Field(default_factory=dict)
    prohibits: dict[str, list[str]] = Field(default_factory=dict)
    payments: list[RSLPaymentTerm] = Field(default_factory=list)


class RSLDocumentReport(BaseModel):
    url: str
    source: RSLDiscoverySource
    found: bool = False
    valid: bool = False
    content_rules: list[RSLContentRule] = Field(default_factory=list)
    matched_rule_count: int = 0
    permits: dict[str, list[str]] = Field(default_factory=dict)
    prohibits: dict[str, list[str]] = Field(default_factory=dict)
    payments: list[RSLPaymentTerm] = Field(default_factory=list)
    issues: list[str] = Field(default_factory=list)
    error: str | None = None


class AIPolicyReport(BaseModel):
    content_signals: list[ContentSignalDirective] = Field(default_factory=list)
    malformed_content_signals: list[str] = Field(default_factory=list)
    content_usage: list[ContentUsageDirective] = Field(default_factory=list)
    malformed_content_usage: list[str] = Field(default_factory=list)
    ai_txt: AITxtReport | None = None
    rsl_discovered_urls: list[str] = Field(default_factory=list)
    rsl_documents: list[RSLDocumentReport] = Field(default_factory=list)
    rsl_permits: dict[str, list[str]] = Field(default_factory=dict)
    rsl_prohibits: dict[str, list[str]] = Field(default_factory=dict)
    rsl_payments: list[RSLPaymentTerm] = Field(default_factory=list)
    tdm_signals: list[TDMSignal] = Field(default_factory=list)
    tdm_reservation: Literal["reserved", "not_reserved", "not_declared"] = "not_declared"
    tdm_reservation_source: Literal["http_header", "html_meta", "tdmrep_json"] | None = None
    tdm_policy_url: str | None = None
    tdmrep_file: TDMRepFileReport
    effective_policies: list[AgentEffectivePolicy] = Field(default_factory=list)
    policy_verifications: list[TDMPolicyVerification] = Field(default_factory=list)
    deep_verification_performed: bool = False
    conflicts: list[PolicyConflict] = Field(default_factory=list)
    has_policy_declarations: bool = False
    passed: bool = True
    issues: list[str] = Field(default_factory=list)
    findings: list[ValidationFinding] = Field(default_factory=list)


class MarkdownParityReport(BaseModel):
    source: Literal["negotiated", "alternate"]
    source_url: str
    html_word_count: int = 0
    markdown_word_count: int = 0
    word_count_ratio: float | None = None
    html_heading_count: int = 0
    markdown_heading_count: int = 0
    matched_heading_count: int = 0
    heading_overlap_ratio: float | None = None
    missing_headings: list[str] = Field(default_factory=list)
    is_empty: bool = False
    is_html_disguised: bool = False
    severely_truncated: bool = False
    is_bloated: bool = False
    actual_markdown_tokens: int | None = None
    html_tokens: int | None = None
    token_reduction_ratio: float | None = None
    html_table_count: int = 0
    markdown_table_count: int = 0
    table_retention_ratio: float | None = None
    html_code_block_count: int = 0
    markdown_code_block_count: int = 0
    code_block_retention_ratio: float | None = None
    html_link_count: int = 0
    markdown_link_count: int = 0
    link_retention_ratio: float | None = None
    passed: bool = False
    issues: list[str] = Field(default_factory=list)


class MarkdownAlternateVerification(BaseModel):
    url: str
    final_url: str | None = None
    reachable: bool = False
    status_code: int | None = None
    content_type: str | None = None
    serves_markdown: bool = False
    valid_markdown: bool = False
    byte_length: int | None = None
    truncated: bool = False
    parity: MarkdownParityReport | None = None
    passed: bool = False
    issues: list[str] = Field(default_factory=list)
    error: str | None = None


class MarkdownDeliveryReport(BaseModel):
    probed_url: str
    status_code: int | None = None
    content_type: str | None = None
    serves_markdown: bool = False
    valid_markdown: bool = False
    vary_accept: bool = False
    html_vary_accept: bool | None = None
    markdown_tokens: int | None = None
    actual_markdown_tokens: int | None = None
    html_tokens: int | None = None
    token_reduction_ratio: float | None = None
    token_encoding: str | None = None
    token_header_drift: bool = False
    token_header_drift_ratio: float | None = None
    byte_length: int | None = None
    truncated: bool = False
    alternate_links: list[MarkdownAlternateLink] = Field(default_factory=list)
    parity: MarkdownParityReport | None = None
    alternate_verifications: list[MarkdownAlternateVerification] = Field(default_factory=list)
    deep_verification_performed: bool = False
    delivery_mode: Literal["negotiated", "alternate", "both", "direct", "none"] = "none"
    negotiated_passed: bool = False
    alternate_passed: bool = False
    passed: bool = False
    issues: list[str] = Field(default_factory=list)
    findings: list[ValidationFinding] = Field(default_factory=list)
    error: str | None = None


class EndpointReachabilityCheck(BaseModel):
    url: str
    final_url: str | None = None
    reachable: bool = False
    status_code: int | None = None
    content_type: str | None = None
    auth_or_method_constrained: bool = False
    error: str | None = None


class OAuthAuthorizationServerCheck(BaseModel):
    authorization_server: str
    metadata_url: str
    final_url: str | None = None
    metadata_type: Literal["oauth_authorization_server", "openid_configuration"] | None = None
    reachable: bool = False
    status_code: int | None = None
    content_type: str | None = None
    valid_media_type: bool = False
    valid_json: bool = False
    issuer: str | None = None
    issuer_matches: bool = False
    passed: bool = False
    error: str | None = None


class AgentLinkRelation(BaseModel):
    rel: str
    url: str
    type: str | None = None
    title: str | None = None
    source: Literal["http_link_header", "html_link", "api_catalog"] = "http_link_header"
    reachable: bool | None = None
    status_code: int | None = None
    content_type: str | None = None
    valid_media_type: bool | None = None
    valid_spec: bool | None = None
    spec_format: str | None = None
    byte_length: int | None = None
    truncated: bool = False
    error: str | None = None


class AgentCardReport(BaseModel):
    url: str
    final_url: str | None = None
    found: bool = False
    status_code: int | None = None
    content_type: str | None = None
    valid_media_type: bool = False
    valid_json: bool = False
    valid_schema: bool = False
    byte_length: int | None = None
    truncated: bool = False
    legacy_fallback_used: bool = False
    name: str | None = None
    agent_url: str | None = None
    version: str | None = None
    capabilities: list[str] = Field(default_factory=list)
    skills: list[str] = Field(default_factory=list)
    endpoint_check: EndpointReachabilityCheck | None = None
    passed: bool = True
    findings: list[ValidationFinding] = Field(default_factory=list)
    error: str | None = None


class ApiCatalogReport(BaseModel):
    url: str
    final_url: str | None = None
    found: bool = False
    status_code: int | None = None
    content_type: str | None = None
    valid_media_type: bool = False
    valid_json: bool = False
    valid_schema: bool = False
    byte_length: int | None = None
    truncated: bool = False
    linkset_count: int = 0
    anchors: list[str] = Field(default_factory=list)
    relations: list[AgentLinkRelation] = Field(default_factory=list)
    passed: bool = True
    findings: list[ValidationFinding] = Field(default_factory=list)
    error: str | None = None


class OAuthProtectedResourceReport(BaseModel):
    url: str
    final_url: str | None = None
    found: bool = False
    status_code: int | None = None
    content_type: str | None = None
    valid_media_type: bool = False
    valid_json: bool = False
    valid_schema: bool = False
    byte_length: int | None = None
    truncated: bool = False
    discovery_source: Literal["root_well_known", "path_well_known", "www_authenticate"] | None = None
    resource: str | None = None
    resource_origin_aligned: bool | None = None
    authorization_servers: list[str] = Field(default_factory=list)
    authorization_server_checks: list[OAuthAuthorizationServerCheck] = Field(default_factory=list)
    scopes_supported: list[str] = Field(default_factory=list)
    bearer_methods_supported: list[str] = Field(default_factory=list)
    passed: bool = True
    findings: list[ValidationFinding] = Field(default_factory=list)
    error: str | None = None


class MCPServerCardReport(BaseModel):
    url: str
    final_url: str | None = None
    found: bool = False
    status_code: int | None = None
    content_type: str | None = None
    valid_media_type: bool = False
    valid_json: bool = False
    valid_schema: bool = False
    byte_length: int | None = None
    truncated: bool = False
    name: str | None = None
    version: str | None = None
    transport: str | None = None
    endpoint: str | None = None
    capabilities: list[str] = Field(default_factory=list)
    endpoint_check: EndpointReachabilityCheck | None = None
    passed: bool = True
    findings: list[ValidationFinding] = Field(default_factory=list)
    error: str | None = None


class AgentDiscoveryReport(BaseModel):
    agent_card: AgentCardReport
    api_catalog: ApiCatalogReport
    oauth_protected_resource: OAuthProtectedResourceReport
    mcp_server_card: MCPServerCardReport
    link_relations: list[AgentLinkRelation] = Field(default_factory=list)
    deep_link_verification_performed: bool = False
    passed: bool = True
    issues: list[str] = Field(default_factory=list)
    findings: list[ValidationFinding] = Field(default_factory=list)


class SiteSamplePassRates(BaseModel):
    http_status: float | None = None
    robots: float | None = None
    directives: float | None = None
    canonical: float | None = None
    schema_org: float | None = Field(default=None, alias="schema")
    provenance: float | None = None
    content_structure: float | None = None
    render_parity: float | None = None

    model_config = {"populate_by_name": True}


class SampledPageResult(BaseModel):
    url: str
    final_url: str | None = None
    section: str
    source: Literal["sitemap", "llms", "both"]
    status_code: int | None = None
    http_ok: bool = False
    content_type: str | None = None
    is_html: bool = False
    byte_length: int | None = None
    response_truncated: bool = False
    redirect_count: int = 0
    redirect_hops: list[RedirectHop] = Field(default_factory=list)
    redirect_loop: bool = False
    max_hops_exceeded: bool = False
    ssrf_blocked: bool = False
    robots_allowed: bool = True
    robots_blocked_agents: list[str] = Field(default_factory=list)
    page_directives: list[PageDirective] = Field(default_factory=list)
    directives_passed: bool = True
    canonical_url: str | None = None
    canonical_status: Literal[
        "match",
        "normalized_match",
        "same_origin_mismatch",
        "cross_origin_mismatch",
        "missing",
    ] | None = None
    canonical_passed: bool | None = None
    schema_types: list[str] = Field(default_factory=list)
    schema_present: bool | None = None
    schema_passed: bool | None = None
    has_author: bool = False
    has_publisher: bool = False
    has_dates: bool = False
    dates_valid: bool | None = None
    html_lang: str | None = None
    provenance_passed: bool | None = None
    word_count: int | None = None
    main_content_word_count: int | None = None
    h1_count: int | None = None
    content_density: float | None = None
    chunkability_score: int | None = None
    content_structure_passed: bool | None = None
    render_checked: bool = False
    js_reliant: bool | None = None
    render_parity_passed: bool | None = None
    passed: bool = False
    findings: list[ValidationFinding] = Field(default_factory=list)
    error: str | None = None


class SiteSampleSectionSummary(BaseModel):
    section: str
    candidate_count: int = 0
    sampled_count: int = 0
    passed_count: int = 0
    failed_count: int = 0
    pass_rate: float | None = None
    pass_rates: SiteSamplePassRates = Field(default_factory=SiteSamplePassRates)
    top_issue_codes: list[str] = Field(default_factory=list)


class SiteSampleSummary(BaseModel):
    enabled: bool = True
    total_candidates: int = 0
    sitemap_candidates: int = 0
    llms_candidates: int = 0
    selected_count: int = 0
    sampled_count: int = 0
    completed_count: int = 0
    failed_count: int = 0
    rendered_count: int = 0
    truncated: bool = False
    truncation_reason: str | None = None
    budget_seconds: float = 0.0
    elapsed_seconds: float = 0.0
    pass_rates: SiteSamplePassRates = Field(default_factory=SiteSamplePassRates)
    sections: list[SiteSampleSectionSummary] = Field(default_factory=list)
    pages: list[SampledPageResult] = Field(default_factory=list)
    passed: bool = True
    issues: list[str] = Field(default_factory=list)
    findings: list[ValidationFinding] = Field(default_factory=list)


class CacheControlDirectives(BaseModel):
    raw: str | None = None
    max_age: int | None = None
    s_maxage: int | None = None
    no_cache: bool = False
    no_store: bool = False
    must_revalidate: bool = False
    stale_while_revalidate: int | None = None
    public: bool = False
    private: bool = False


class ConditionalProbeReport(BaseModel):
    attempted: bool = False
    skipped_reason: str | None = None
    url: str | None = None
    sent_if_none_match: str | None = None
    sent_if_modified_since: str | None = None
    status_code: int | None = None
    revalidation_supported: bool | None = None
    timed_out: bool = False
    error: str | None = None


class FreshnessDriftPair(BaseModel):
    source_a: str
    timestamp_a: str
    source_b: str
    timestamp_b: str
    delta_seconds: float
    delta_hours: float
    exceeds_threshold: bool


class HttpFreshnessReport(BaseModel):
    status_code: int | None = None
    cache_control: CacheControlDirectives = Field(default_factory=CacheControlDirectives)
    etag: str | None = None
    etag_weak: bool | None = None
    expires: str | None = None
    expires_utc: str | None = None
    age_seconds: int | None = None
    last_modified_raw: str | None = None
    last_modified: str | None = None
    vary_tokens: list[str] = Field(default_factory=list)
    vary_accept: bool = False
    vary_user_agent: bool = False
    vary_wildcard: bool = False
    conditional_probe: ConditionalProbeReport = Field(default_factory=ConditionalProbeReport)
    revalidation_supported: bool | None = None
    structured_modified_date: str | None = None
    sitemap_lastmod: str | None = None
    drift_threshold_hours: float = 24.0
    drift_detected: bool = False
    max_drift_hours: float | None = None
    drift_pairs: list[FreshnessDriftPair] = Field(default_factory=list)
    passed: bool = True
    findings: list[ValidationFinding] = Field(default_factory=list)


class AuditFinding(ValidationFinding):
    category: str
    pillar: Literal["crawl", "policy", "content"]


class SeverityCounts(BaseModel):
    error: int = 0
    warning: int = 0
    info: int = 0


class PillarScore(BaseModel):
    pillar: Literal["crawl", "policy", "content"]
    title: str
    score: int = Field(ge=0, le=100)
    evaluated_count: int = 0
    passed_count: int = 0
    attention_count: int = 0
    untested_count: int = 0
    weight: float = 0.0


class AuditSummary(BaseModel):
    score: int = Field(ge=0, le=100)
    tier: str
    has_critical_blockers: bool = False
    evaluated_count: int = 0
    passed_count: int = 0
    attention_count: int = 0
    untested_count: int = 0
    severity_counts: SeverityCounts = Field(default_factory=SeverityCounts)
    pillar_scores: dict[str, PillarScore] = Field(default_factory=dict)
    findings: list[AuditFinding] = Field(default_factory=list)


class AuditResponse(BaseModel):
    requested_url: str
    final_url: str
    robots: RobotsReport
    crawl_access: CrawlAccessReport
    llms: LLMsReport
    javascript: JavaScriptReport
    schema_org: SchemaReport = Field(alias="schema")
    content_structure: ContentStructureReport
    provenance: ProvenanceReport
    discovery: DiscoveryReport
    ai_policy: AIPolicyReport
    markdown_delivery: MarkdownDeliveryReport
    agent_discovery: AgentDiscoveryReport
    http_freshness: Annotated[HttpFreshnessReport, "HTTP caching and freshness diagnostics"] = Field(
        default_factory=HttpFreshnessReport
    )
    site_sample: SiteSampleSummary | None = None
    summary: AuditSummary | None = None

    model_config = {"populate_by_name": True}
