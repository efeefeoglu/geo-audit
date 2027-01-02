import time

from app.robots_parser import RobotsTxtParser


def test_empirical_regression_disallow_root_then_allow_docs():
    robots_txt = (
        "User-agent: *\n"
        "Disallow: /\n"
        "Allow: /docs/\n"
    )
    parser = RobotsTxtParser(robots_txt)

    docs_result = parser.evaluate("OAI-SearchBot", "https://example.com/docs/guide")
    assert docs_result.allowed is True
    assert docs_result.matched_rule == "Allow: /docs/"
    assert docs_result.matched_group == "*"

    root_result = parser.evaluate("OAI-SearchBot", "https://example.com/private/page")
    assert root_result.allowed is False
    assert root_result.matched_rule == "Disallow: /"
    assert root_result.matched_group == "*"


def test_empirical_regression_wildcard_and_end_anchor_pdf():
    robots_txt = (
        "User-agent: *\n"
        "Disallow: /*.pdf$\n"
    )
    parser = RobotsTxtParser(robots_txt)

    pdf_result = parser.evaluate("GPTBot", "https://example.com/files/spec.pdf")
    assert pdf_result.allowed is False
    assert pdf_result.matched_rule == "Disallow: /*.pdf$"
    assert pdf_result.matched_group == "*"

    # End anchor '$' must NOT match when query string or trailing path follows
    pdf_query = parser.evaluate("GPTBot", "https://example.com/files/spec.pdf?download=1")
    assert pdf_query.allowed is True
    assert pdf_query.matched_rule is None
    assert pdf_query.matched_group == "*"

    pdf_prefix = parser.evaluate("GPTBot", "https://example.com/files/spec.pdf.html")
    assert pdf_prefix.allowed is True
    assert pdf_prefix.matched_rule is None


def test_equal_length_allow_and_disallow_resolves_to_allow():
    robots_txt = (
        "User-agent: *\n"
        "Disallow: /docs/\n"
        "Allow: /docs/\n"
    )
    parser = RobotsTxtParser(robots_txt)
    result = parser.evaluate("PerplexityBot", "https://example.com/docs/guide")
    assert result.allowed is True
    assert result.matched_rule == "Allow: /docs/"
    assert result.matched_group == "*"

    # Regardless of declaration order
    reversed_parser = RobotsTxtParser(
        "User-agent: *\nAllow: /docs/\nDisallow: /docs/\n"
    )
    rev_result = reversed_parser.evaluate("PerplexityBot", "https://example.com/docs/guide")
    assert rev_result.allowed is True
    assert rev_result.matched_rule == "Allow: /docs/"

    # Equal length with wildcard: /page (5) vs /pag* (5)
    wildcard_tie = RobotsTxtParser(
        "User-agent: *\nDisallow: /page\nAllow: /pag*\n"
    )
    tie_result = wildcard_tie.evaluate("OAI-SearchBot", "https://example.com/page")
    assert tie_result.allowed is True
    assert tie_result.matched_rule == "Allow: /pag*"


def test_longest_match_specificity_with_wildcards_and_anchors():
    robots_txt = (
        "User-agent: *\n"
        "Allow: /fish\n"
        "Disallow: /fish$\n"
        "Allow: /files/spec.pdf\n"
        "Disallow: /*.pdf$\n"
    )
    parser = RobotsTxtParser(robots_txt)

    # /fish$ (6 octets) is more specific than /fish (5 octets)
    exact_fish = parser.evaluate("Claude-SearchBot", "https://example.com/fish")
    assert exact_fish.allowed is False
    assert exact_fish.matched_rule == "Disallow: /fish$"

    # /fish/salmon matches only /fish
    sub_fish = parser.evaluate("Claude-SearchBot", "https://example.com/fish/salmon")
    assert sub_fish.allowed is True
    assert sub_fish.matched_rule == "Allow: /fish"

    # /files/spec.pdf (15 octets) beats /*.pdf$ (7 octets)
    allowed_pdf = parser.evaluate("Claude-SearchBot", "https://example.com/files/spec.pdf")
    assert allowed_pdf.allowed is True
    assert allowed_pdf.matched_rule == "Allow: /files/spec.pdf"

    other_pdf = parser.evaluate("Claude-SearchBot", "https://example.com/other/doc.pdf")
    assert other_pdf.allowed is False
    assert other_pdf.matched_rule == "Disallow: /*.pdf$"


def test_case_insensitive_user_agent_and_group_merging():
    robots_txt = (
        "User-agent: *\n"
        "Disallow: /\n\n"
        "User-agent: oai-searchbot\n"
        "Disallow: /admin/\n\n"
        "User-agent: OAI-SearchBot\n"
        "Allow: /admin/public/\n"
        "Disallow: /secret/\n"
    )
    parser = RobotsTxtParser(robots_txt)

    # Specific group overrides '*' completely (does NOT inherit Disallow: / from '*')
    home = parser.evaluate("OAI-SearchBot", "https://example.com/")
    assert home.allowed is True
    assert home.matched_rule is None
    assert home.matched_group == "oai-searchbot"

    # Rules from both OAI-SearchBot blocks are merged
    admin_priv = parser.evaluate("OAI-SearchBot", "https://example.com/admin/panel")
    assert admin_priv.allowed is False
    assert admin_priv.matched_rule == "Disallow: /admin/"

    admin_pub = parser.evaluate("OAI-SearchBot", "https://example.com/admin/public/info")
    assert admin_pub.allowed is True
    assert admin_pub.matched_rule == "Allow: /admin/public/"

    secret = parser.evaluate("OAI-SearchBot", "https://example.com/secret/key")
    assert secret.allowed is False
    assert secret.matched_rule == "Disallow: /secret/"

    # Unlisted agent falls back to '*'
    gpt = parser.evaluate("GPTBot", "https://example.com/")
    assert gpt.allowed is False
    assert gpt.matched_rule == "Disallow: /"
    assert gpt.matched_group == "*"


def test_empty_specific_group_overrides_wildcard_disallow():
    robots_txt = (
        "User-agent: *\n"
        "Disallow: /\n\n"
        "User-agent: PerplexityBot\n"
        "Disallow:\n"
    )
    parser = RobotsTxtParser(robots_txt)

    perp = parser.evaluate("PerplexityBot", "https://example.com/docs")
    assert perp.allowed is True
    assert perp.matched_rule is None
    assert perp.matched_group == "PerplexityBot"

    other = parser.evaluate("GPTBot", "https://example.com/docs")
    assert other.allowed is False
    assert other.matched_rule == "Disallow: /"
    assert other.matched_group == "*"


def test_percent_encoding_normalization():
    robots_txt = (
        "User-agent: *\n"
        "Disallow: /docs/%67uide\n"
        "Disallow: /dir%2fsub\n"
        "Disallow: /caf%c3%a9\n"
        "Disallow: /literal/%2a\n"
    )
    parser = RobotsTxtParser(robots_txt)

    # Unreserved '%67' ('g') is decoded in both rule and target
    assert parser.evaluate("GPTBot", "https://example.com/docs/guide").allowed is False
    assert parser.evaluate("GPTBot", "https://example.com/docs/%67uide").allowed is False

    # Reserved '%2f' is normalized to '%2F' and MUST NOT match literal '/'
    assert parser.evaluate("GPTBot", "https://example.com/dir/sub").allowed is True
    assert parser.evaluate("GPTBot", "https://example.com/dir%2Fsub").allowed is False
    assert parser.evaluate("GPTBot", "https://example.com/dir%2fsub").allowed is False

    # Non-ASCII UTF-8 characters match uppercase percent-encoding
    assert parser.evaluate("GPTBot", "https://example.com/café").allowed is False
    assert parser.evaluate("GPTBot", "https://example.com/caf%C3%A9").allowed is False

    # '%2a' is normalized to '%2A' and NOT treated as '*' wildcard
    assert parser.evaluate("GPTBot", "https://example.com/literal/anything").allowed is True
    assert parser.evaluate("GPTBot", "https://example.com/literal/%2A").allowed is False


def test_bom_comments_and_sitemaps():
    robots_txt = (
        "\ufeff# Leading comment\n"
        "User-agent: GPTBot # inline comment\n"
        "Sitemap: https://example.com/sitemap-1.xml\n"
        "Disallow: /private/ # block private\n"
        "Sitemap: https://example.com/sitemap-2.xml\n"
    )
    parser = RobotsTxtParser(robots_txt)
    assert parser.sitemaps == [
        "https://example.com/sitemap-1.xml",
        "https://example.com/sitemap-2.xml",
    ]
    res = parser.evaluate("GPTBot", "https://example.com/private/doc")
    assert res.allowed is False
    assert res.matched_rule == "Disallow: /private/"
    assert res.matched_group == "GPTBot"


def test_redos_resilience_with_adversarial_wildcards():
    # Pattern with many repeated '*' wildcards that would cause catastrophic
    # backtracking in naive regex engines
    adversarial_pattern = "/" + "*a" * 80 + "*b$"
    robots_txt = f"User-agent: *\nDisallow: {adversarial_pattern}\n"
    parser = RobotsTxtParser(robots_txt)

    target = "https://example.com/" + "a" * 300 + "c"
    start = time.monotonic()
    result = parser.evaluate("OAI-SearchBot", target)
    elapsed = time.monotonic() - start

    assert result.allowed is True
    assert elapsed < 0.2, f"Matcher took too long ({elapsed:.3f}s)"


def test_crawl_delay_exact_and_wildcard_groups_and_invalid_values():
    robots_txt = (
        "User-agent: *\n"
        "Crawl-delay: 2.5\n"
        "Allow: /\n\n"
        "User-agent: GPTBot\n"
        "Crawl-delay: 10\n"
        "Disallow: /private/\n\n"
        "User-agent: ClaudeBot\n"
        "Disallow: /secret/\n\n"
        "User-agent: PerplexityBot\n"
        "Crawl-delay: -5\n"
        "Crawl-delay: not-a-number\n"
        "Crawl-delay: nan\n"
        "Crawl-delay: inf\n"
        "Allow: /\n"
    )
    parser = RobotsTxtParser(robots_txt)

    assert parser.crawl_delays == {"*": 2.5, "GPTBot": 10.0}
    assert parser.crawl_delay("GPTBot") == 10.0
    assert parser.crawl_delay("OAI-SearchBot") == 2.5
    # Exact group without Crawl-delay overrides '*' and does not inherit wildcard delay
    assert parser.crawl_delay("ClaudeBot") is None
    # Invalid / negative / non-finite Crawl-delay values are ignored
    assert parser.crawl_delay("PerplexityBot") is None

    gpt_res = parser.evaluate("GPTBot", "https://example.com/public")
    assert gpt_res.allowed is True
    assert gpt_res.matched_group == "GPTBot"
    assert gpt_res.crawl_delay == 10.0

    oai_res = parser.evaluate("OAI-SearchBot", "https://example.com/public")
    assert oai_res.allowed is True
    assert oai_res.matched_group == "*"
    assert oai_res.crawl_delay == 2.5

    claude_res = parser.evaluate("ClaudeBot", "https://example.com/public")
    assert claude_res.allowed is True
    assert claude_res.matched_group == "ClaudeBot"
    assert claude_res.crawl_delay is None


def test_robots_over_512_kib_truncates_consistently():
    from app.robots_parser import MAX_ROBOTS_BYTES

    small_parser = RobotsTxtParser("User-agent: *\nAllow: /\n")
    assert small_parser.truncated is False
    assert small_parser.byte_length == len(b"User-agent: *\nAllow: /\n")

    header = "User-agent: *\nAllow: /docs/\n"
    # Pad past 512 KiB with comments so trailing Disallow is beyond MAX_ROBOTS_BYTES
    padding_line = "# " + ("x" * 1000) + "\n"
    repetitions = (MAX_ROBOTS_BYTES // len(padding_line.encode("utf-8"))) + 5
    robots_txt = header + (padding_line * repetitions) + "Disallow: /docs/\n"
    expected_bytes = len(robots_txt.encode("utf-8"))
    assert expected_bytes > MAX_ROBOTS_BYTES

    parser = RobotsTxtParser(robots_txt)
    assert parser.truncated is True
    assert parser.byte_length == expected_bytes
    res = parser.evaluate("OAI-SearchBot", "https://example.com/docs/guide")
    assert res.allowed is True
    assert res.matched_rule == "Allow: /docs/"
    assert res.matched_group == "*"


def test_license_directive_extraction_preserves_rfc9309_groups():
    robots_txt = (
        "License: https://example.com/rsl/site.xml\n"
        "Sitemap: https://example.com/sitemap.xml\n"
        "User-agent: GPTBot\n"
        "License: /rsl/ai.xml # inline comment\n"
        "User-agent: ClaudeBot\n"
        "Crawl-delay: 3\n"
        "Disallow: /private/\n"
        "Allow: /private/public/\n"
        "License:   \n"
    )
    parser = RobotsTxtParser(robots_txt)

    assert parser.licenses == [
        "https://example.com/rsl/site.xml",
        "/rsl/ai.xml",
    ]
    assert parser.sitemaps == ["https://example.com/sitemap.xml"]

    # License between consecutive User-agent lines must not split the group
    gpt_private = parser.evaluate("GPTBot", "https://example.com/private/doc")
    assert gpt_private.allowed is False
    assert gpt_private.matched_group == "GPTBot"
    assert gpt_private.crawl_delay == 3.0

    claude_public = parser.evaluate("ClaudeBot", "https://example.com/private/public/doc")
    assert claude_public.allowed is True
    assert claude_public.matched_group == "ClaudeBot"
    assert claude_public.crawl_delay == 3.0


