from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    mcp_api_key: str = ""
    request_timeout_seconds: float = 15.0
    browser_timeout_ms: int = 20_000
    max_response_bytes: int = 2_000_000
    max_redirect_hops: int = 10
    user_agent: str = "GeoAuditBot/1.0"
    crawler_probe_agents: tuple[str, ...] = (
        "Googlebot",
        "Bingbot",
        "Applebot",
        "OAI-SearchBot",
        "ChatGPT-User",
        "PerplexityBot",
        "Perplexity-User",
        "Claude-SearchBot",
        "Claude-User",
        "ClaudeBot",
        "GPTBot",
    )
    crawler_probe_concurrency: int = 5
    crawler_probe_timeout_seconds: float = 4.0
    crawler_probe_max_redirect_hops: int = 5
    crawler_probe_min_body_size_ratio: float = 0.5
    robots_max_crawl_delay_seconds: float = 10.0
    min_content_density: float = 0.3
    min_primary_words: int = 50
    max_paragraph_words: int = 150
    max_words_per_heading: int = 300
    min_words_for_heading_density: int = 300
    max_section_bpe_tokens: int = 512
    min_heading_anchor_coverage: float = 0.8
    primary_js_word_ratio: float = 0.5
    spa_shell_max_primary_words: int = 20
    parity_internal_link_error_delta: int = 1
    parity_nav_link_error_delta: int = 1
    parity_table_row_error_delta: int = 1
    parity_list_item_error_delta: int = 1
    parity_citation_error_delta: int = 1
    parity_code_block_error_delta: int = 1
    parity_iframe_error_delta: int = 1
    min_content_structure_score: int = 75
    iframe_sparse_primary_word_threshold: int = 50
    data_nosnippet_error_ratio: float = 0.5
    hidden_primary_words_warning_threshold: int = 50
    collapsed_details_warning_threshold: int = 3
    collapsed_details_words_warning_threshold: int = 30
    modal_overlay_warning_threshold: int = 1
    max_deep_verification_urls: int = 3
    min_markdown_word_ratio: float = 0.35
    max_markdown_word_ratio: float = 2.5
    min_markdown_heading_overlap: float = 0.5
    min_markdown_zero_baseline_words: int = 5
    markdown_token_header_drift_tolerance: float = 0.25
    max_sitemaps_to_check: int = 5
    max_sitemap_index_children: int = 5
    max_feeds_to_check: int = 5
    deep_audit_budget_seconds: float = 8.0
    deep_max_sitemaps_to_check: int = 25
    deep_max_feeds_to_check: int = 10
    deep_max_hreflang_checks: int = 5
    deep_max_author_profile_checks: int = 5
    deep_max_same_as_checks: int = 5
    max_sitemap_decompressed_bytes: int = 10_485_760
    max_sitemap_protocol_bytes: int = 52_428_800
    max_sitemap_entries: int = 50_000
    max_feed_bytes: int = 2_000_000
    llms_max_links_to_check: int = 20
    llms_full_max_links_to_check: int = 100
    llms_max_link_checks_reported: int = 100
    llms_link_check_concurrency: int = 5
    llms_link_probe_timeout_seconds: float = 3.0
    llms_sampled_probe_budget_seconds: float = 8.0
    llms_full_probe_budget_seconds: float = 15.0
    llms_link_max_redirect_hops: int = 3
    llms_full_min_body_words: int = 20
    llms_txt_token_budget: int = 10_000
    llms_full_txt_token_budget: int = 100_000
    max_agent_manifest_bytes: int = 512_000
    agent_discovery_timeout_seconds: float = 4.0
    agent_discovery_max_redirect_hops: int = 5
    agent_discovery_concurrency: int = 4
    deep_max_agent_link_checks: int = 5
    site_sample_max_pages: int = 10
    site_sample_max_pages_limit: int = 25
    site_sample_max_per_section: int = 3
    site_sample_concurrency: int = 4
    site_sample_max_response_bytes: int = 512_000
    site_sample_page_timeout_seconds: float = 5.0
    site_sample_budget_seconds: float = 10.0
    site_sample_max_redirect_hops: int = 5
    site_sample_max_render_pages: int = 2
    site_sample_max_candidates_per_section: int = 10
    site_sample_max_total_candidates: int = 200
    freshness_drift_threshold_hours: float = 24.0
    conditional_probe_timeout_seconds: float = 4.0
    max_rsl_bytes: int = 512_000
    max_rsl_documents: int = 5

    model_config = SettingsConfigDict(env_prefix="GEO_AUDIT_", env_file=".env")


settings = Settings()
