from urllib.parse import urljoin, urlsplit

from bs4 import Tag

from .config import Settings, settings
from .dom_snapshot import (
    DOMSnapshot,
    HEADING_TAGS,
    LANDMARK_TAGS,
    PRIMARY_LANDMARK_TAGS,
    build_dom_snapshot,
    count_visible_words,
    get_visible_text,
    is_excluded_node,
)
from .models import ContentStructureFinding, ContentStructureReport, OversizedSectionInfo
from .token_budget import BPE_ENCODING_NAME, count_bpe_tokens

LIST_TAGS = ("ul", "ol", "dl")
DECORATIVE_IMAGE_ROLES = frozenset({"presentation", "none"})
CAPTION_TRACK_KINDS = frozenset({"", "captions", "subtitles", "descriptions"})
EXCLUDED_LINK_RELS = frozenset({"nofollow", "ugc", "sponsored"})
MAX_OVERSIZED_SECTIONS_REPORTED = 5
MAX_SECTION_HEADING_PREVIEW_CHARS = 120

# Weighted deterministic RAG chunkability scorecard (total = 100 points).
#
# Group 1 — Semantic structure (40 pts):
#   - Primary landmark (<main> or <article>): 10 pts
#   - Single visible <h1>: 10 pts (4 pts if multiple <h1>, 0 if missing)
#   - Heading hierarchy without skipped levels: 5 pts (2 pts for 1 skip, 0 for 2+)
#   - Content density & readable primary text: 10 pts (proportional below threshold, 0 if empty)
#   - Structured content & table semantics: up to 5 pts
#       (+2 lists, +2 data tables with <th>/<thead>, +2 FAQs, +1 captioned tables; capped at 5)
#       minus headerless non-decorative table penalty (3 pts per table, up to -6 pts)
#
# Group 2 — Chunkability (30 pts):
#   - Paragraph length (<= max_paragraph_words): 10 pts
#       (5 pts for 1 borderline paragraph <= 1.25x limit,
#        3 pts if max <= 1.5x limit, 0 pts for severe walls of text)
#   - Words per heading (<= max_words_per_heading, exempt below min_words_for_heading_density):
#       10 pts (0 pts if long content has no headings, exceeds max_words_per_heading, or is gated)
#   - Per-section BPE token compliance (<= max_section_bpe_tokens, cl100k_base):
#       10 pts (5 pts for 1 borderline section <= 1.25x limit,
#        3 pts if max <= 1.5x limit, 0 pts for severe oversized sections;
#        capped at 5 pts if gated below min_words_for_heading_density)
#   - Scaled proportionally by main_content_word_count / min_primary_words when below min_primary_words
#
# Group 3 — Page metadata (15 pts):
#   - Non-empty <title> in <head>: 9 pts
#   - Non-empty <meta name="description"> in <head>: 6 pts
#
# Group 4 — Citation & media readiness (15 pts):
#   - Primary-content media parseability coverage: 10 pts (full credit if 0 non-decorative media)
#   - Citation & reference signals (<blockquote>, <cite>, external editorial <a>, <pre><code>):
#       5 pts (5 if 2+ distinct signal types or 2+ external citation links, 3 if 1 signal type, 0 if none)
#   - Subheading anchor & heading ID penalties (exempt on single-h1 pages without subheadings):
#       up to -4 pts for missing h2-h6 anchor coverage, -2 pts per duplicate heading ID (max -4),
#       -1 pt per empty heading ID (max -2)
SCORECARD_WEIGHTS: dict[str, int] = {
    "semantic_structure": 40,
    "chunkability": 30,
    "page_metadata": 15,
    "citation_media": 15,
}
assert sum(SCORECARD_WEIGHTS.values()) == 100


def _role_tokens(tag: Tag) -> set[str]:
    raw_role = tag.get("role")
    if isinstance(raw_role, str):
        return {token.lower() for token in raw_role.split()}
    if isinstance(raw_role, list):
        return {str(token).strip().lower() for token in raw_role}
    return set()


def _is_decorative_image(img: Tag) -> bool:
    if img.has_attr("alt"):
        raw_alt = img.get("alt")
        if isinstance(raw_alt, str) and raw_alt == "":
            return True
    return bool(_role_tokens(img) & DECORATIVE_IMAGE_ROLES)


def _is_decorative_media(tag: Tag) -> bool:
    return bool(_role_tokens(tag) & DECORATIVE_IMAGE_ROLES)


def _has_non_empty_attr(tag: Tag, attr: str) -> bool:
    val = tag.get(attr)
    if isinstance(val, str):
        return bool(val.strip())
    if isinstance(val, list):
        return any(isinstance(item, str) and bool(item.strip()) for item in val)
    return False


def _is_accessible_svg(svg: Tag) -> bool:
    if _has_non_empty_attr(svg, "aria-label") or _has_non_empty_attr(svg, "aria-labelledby"):
        return True
    if "img" in _role_tokens(svg):
        return True
    for child in svg.find_all(("title", "desc", "text")):
        if child.get_text(" ", strip=True):
            return True
    return False


def _has_caption_track(media: Tag, excluded_tags: frozenset[str]) -> bool:
    for track in media.find_all("track"):
        if is_excluded_node(track, excluded_tags=excluded_tags):
            continue
        raw_kind = track.get("kind")
        kind = raw_kind.strip().lower() if isinstance(raw_kind, str) else ""
        if kind in CAPTION_TRACK_KINDS:
            return True
    return False


def _is_accessible_canvas(canvas: Tag, excluded_tags: frozenset[str]) -> bool:
    if _has_non_empty_attr(canvas, "aria-label") or _has_non_empty_attr(canvas, "aria-labelledby"):
        return True
    if count_visible_words(canvas, excluded_tags) > 0:
        return True
    for img in canvas.find_all("img"):
        if is_excluded_node(img, excluded_tags=excluded_tags):
            continue
        if not _is_decorative_image(img) and _has_non_empty_attr(img, "alt"):
            return True
    return False


def _is_lazy_image_placeholder(img: Tag) -> bool:
    return (
        _has_non_empty_attr(img, "data-src")
        and not _has_non_empty_attr(img, "src")
        and not _has_non_empty_attr(img, "srcset")
    )


def _has_language_tag(tag: Tag) -> bool:
    if _has_non_empty_attr(tag, "data-language") or _has_non_empty_attr(tag, "data-lang"):
        return True
    raw_classes = tag.get("class")
    if isinstance(raw_classes, str):
        classes = raw_classes.split()
    elif isinstance(raw_classes, list):
        classes = [str(item) for item in raw_classes]
    else:
        classes = []
    for cls in classes:
        lowered = cls.strip().lower()
        if (lowered.startswith("language-") and len(lowered) > len("language-")) or (
            lowered.startswith("lang-") and len(lowered) > len("lang-")
        ):
            return True
    return False


def _rel_tokens(tag: Tag) -> set[str]:
    raw_rel = tag.get("rel")
    if isinstance(raw_rel, str):
        return {token.lower() for token in raw_rel.split()}
    if isinstance(raw_rel, list):
        return {token.lower() for item in raw_rel for token in str(item).split()}
    return set()


def _normalize_host(url: str) -> str | None:
    try:
        parsed = urlsplit(url)
    except ValueError:
        return None
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
        return None
    return parsed.hostname.lower().rstrip(".")


def _count_external_citation_links(links: list[Tag], page_url: str | None) -> int:
    if not page_url:
        return 0
    page_host = _normalize_host(page_url)
    if page_host is None:
        return 0
    count = 0
    for link in links:
        raw_href = link.get("href")
        if not isinstance(raw_href, str):
            continue
        href = raw_href.strip()
        if not href:
            continue
        if _rel_tokens(link) & EXCLUDED_LINK_RELS:
            continue
        try:
            resolved = urljoin(page_url, href)
        except ValueError:
            continue
        target_host = _normalize_host(resolved)
        if target_host is None or target_host == page_host:
            continue
        count += 1
    return count


def _score_semantic_structure(
    *,
    has_primary_landmark: bool,
    h1_count: int,
    skipped_heading_count: int,
    total_word_count: int,
    main_content_word_count: int,
    content_density: float,
    min_content_density: float,
    list_count: int = 0,
    data_table_count: int = 0,
    faq_count: int = 0,
    tables_with_caption_count: int = 0,
    headerless_table_count: int = 0,
) -> int:
    score = 0
    if has_primary_landmark:
        score += 10

    if h1_count == 1:
        score += 10
    elif h1_count > 1:
        score += 4

    if skipped_heading_count == 0:
        score += 5
    elif skipped_heading_count == 1:
        score += 2

    if total_word_count > 0 and main_content_word_count > 0:
        if min_content_density <= 0 or content_density >= min_content_density:
            score += 10
        else:
            score += round(10 * (content_density / min_content_density))

    structured_bonus = 0
    if list_count > 0:
        structured_bonus += 2
    if data_table_count > 0:
        structured_bonus += 2
    if faq_count > 0:
        structured_bonus += 2
    if tables_with_caption_count > 0:
        structured_bonus += 1
    score += min(structured_bonus, 5)

    if headerless_table_count > 0:
        score -= min(headerless_table_count * 3, 6)

    return max(0, min(score, SCORECARD_WEIGHTS["semantic_structure"]))


def _score_chunkability(
    *,
    oversized_paragraph_count: int,
    max_paragraph_word_count: int,
    max_paragraph_words: int,
    main_content_word_count: int,
    min_primary_words: int = 50,
    min_words_for_heading_density: int,
    total_heading_count: int,
    words_per_heading: float | None,
    max_words_per_heading: int,
    oversized_section_count: int = 0,
    max_section_bpe_tokens: int = 0,
    max_section_bpe_tokens_limit: int = 512,
    is_gated: bool = False,
) -> int:
    if oversized_paragraph_count == 0:
        paragraph_score = 10
    elif (
        oversized_paragraph_count == 1
        and max_paragraph_word_count <= int(max_paragraph_words * 1.25)
    ):
        paragraph_score = 5
    elif max_paragraph_word_count <= int(max_paragraph_words * 1.5):
        paragraph_score = 3
    else:
        paragraph_score = 0

    if main_content_word_count < min_words_for_heading_density:
        heading_density_score = 0 if is_gated else 10
    elif total_heading_count == 0:
        heading_density_score = 0
    elif words_per_heading is not None and words_per_heading <= max_words_per_heading:
        heading_density_score = 10
    else:
        heading_density_score = 0

    if oversized_section_count == 0:
        section_token_score = 10
    elif (
        oversized_section_count == 1
        and max_section_bpe_tokens <= int(max_section_bpe_tokens_limit * 1.25)
    ):
        section_token_score = 5
    elif max_section_bpe_tokens <= int(max_section_bpe_tokens_limit * 1.5):
        section_token_score = 3
    else:
        section_token_score = 0

    if is_gated and main_content_word_count < min_words_for_heading_density:
        section_token_score = min(section_token_score, 5)

    if min_primary_words > 0 and main_content_word_count < min_primary_words:
        scale = max(0.0, main_content_word_count / min_primary_words)
        paragraph_score = round(paragraph_score * scale)
        heading_density_score = round(heading_density_score * scale)
        section_token_score = round(section_token_score * scale)

    return min(
        paragraph_score + heading_density_score + section_token_score,
        SCORECARD_WEIGHTS["chunkability"],
    )


def _score_page_metadata(*, has_title: bool, has_meta_description: bool) -> int:
    score = 0
    if has_title:
        score += 9
    if has_meta_description:
        score += 6
    return min(score, SCORECARD_WEIGHTS["page_metadata"])


def _score_citation_media(
    *,
    image_count: int,
    image_alt_coverage: float | None,
    blockquote_count: int,
    cite_count: int,
    external_citation_link_count: int = 0,
    code_block_count: int = 0,
    parseable_image_count: int | None = None,
    svg_count: int = 0,
    accessible_svg_count: int = 0,
    video_count: int = 0,
    captioned_video_count: int = 0,
    audio_count: int = 0,
    captioned_audio_count: int = 0,
    canvas_count: int = 0,
    accessible_canvas_count: int = 0,
    subheading_count: int = 0,
    heading_anchor_coverage: float | None = None,
    duplicate_heading_id_count: int = 0,
    empty_heading_id_count: int = 0,
) -> int:
    total_media = image_count + svg_count + video_count + audio_count + canvas_count
    if total_media == 0:
        media_score = 10
    else:
        if parseable_image_count is not None:
            effective_images = parseable_image_count
        else:
            effective_images = round(image_count * (image_alt_coverage or 0.0))
        parseable_media = (
            effective_images
            + accessible_svg_count
            + captioned_video_count
            + captioned_audio_count
            + accessible_canvas_count
        )
        media_score = round(10 * (parseable_media / total_media))
        if parseable_media < total_media and media_score >= 10:
            media_score = 9

    citation_signal_types = (
        int(blockquote_count > 0)
        + int(cite_count > 0)
        + int(external_citation_link_count > 0)
        + int(code_block_count > 0)
    )
    if citation_signal_types >= 2 or external_citation_link_count >= 2:
        citation_score = 5
    elif citation_signal_types == 1:
        citation_score = 3
    else:
        citation_score = 0

    anchor_penalty = 0
    if subheading_count > 0 and heading_anchor_coverage is not None and heading_anchor_coverage < 1.0:
        anchor_penalty += max(1, round(4 * (1.0 - heading_anchor_coverage)))
    if duplicate_heading_id_count > 0:
        anchor_penalty += min(duplicate_heading_id_count * 2, 4)
    if empty_heading_id_count > 0:
        anchor_penalty += min(empty_heading_id_count, 2)

    return max(0, min(media_score + citation_score - anchor_penalty, SCORECARD_WEIGHTS["citation_media"]))


def analyze_content_structure(
    source: str | DOMSnapshot,
    *,
    config: Settings | None = None,
    is_gated: bool = False,
    page_url: str | None = None,
) -> ContentStructureReport:
    """Deterministically evaluate semantic HTML structure, RAG chunkability scorecard, and severity tiers."""
    cfg = config if config is not None else settings
    snapshot = source if isinstance(source, DOMSnapshot) else build_dom_snapshot(source)
    primary_excluded = snapshot.primary_excluded_tags

    landmarks = {tag: snapshot.landmarks.get(tag, 0) for tag in LANDMARK_TAGS}
    has_primary_landmark = any(landmarks[tag] > 0 for tag in PRIMARY_LANDMARK_TAGS)

    heading_counts = {tag: 0 for tag in HEADING_TAGS}
    skipped_heading_levels: list[str] = []
    prev_level: int | None = None
    for level, _ in snapshot.primary_headings:
        tag_name = f"h{level}"
        heading_counts[tag_name] += 1
        if prev_level is not None and level > prev_level + 1:
            skipped_heading_levels.append(f"h{prev_level} -> h{level}")
        prev_level = level

    h1_count = heading_counts["h1"]
    heading_hierarchy_valid = h1_count == 1 and not skipped_heading_levels

    list_count = len(snapshot.iter_primary_elements(LIST_TAGS))
    primary_tables = [
        table
        for table in snapshot.iter_primary_elements("table")
        if not _is_decorative_media(table)
    ]
    total_table_count = len(primary_tables)
    data_table_count = sum(
        1
        for table in primary_tables
        if any(
            not is_excluded_node(cell, excluded_tags=primary_excluded)
            for cell in table.find_all(["th", "thead"])
        )
    )
    headerless_table_count = total_table_count - data_table_count
    tables_with_caption_count = sum(
        1
        for table in primary_tables
        if any(
            not is_excluded_node(caption, excluded_tags=primary_excluded)
            and bool(get_visible_text(caption, primary_excluded))
            for caption in table.find_all("caption")
        )
    )
    primary_details = snapshot.iter_primary_elements("details")
    faq_count = sum(
        1
        for details in primary_details
        if any(
            not is_excluded_node(
                summary,
                excluded_tags=primary_excluded,
                exclude_modal_overlays=True,
            )
            for summary in details.find_all("summary")
        )
    )
    open_details_count = sum(1 for details in primary_details if details.has_attr("open"))
    collapsed_details = [details for details in primary_details if not details.has_attr("open")]
    collapsed_details_count = len(collapsed_details)
    collapsed_details_word_count = sum(
        count_visible_words(
            details,
            primary_excluded | {"summary"},
            exclude_modal_overlays=True,
        )
        for details in collapsed_details
    )

    total_word_count = snapshot.total_word_count
    main_content_word_count = snapshot.primary_word_count
    content_density = (
        round(main_content_word_count / total_word_count, 3)
        if total_word_count > 0
        else 0.0
    )

    paragraph_word_counts = [
        count
        for p in snapshot.iter_primary_elements("p")
        if (count := count_visible_words(p, primary_excluded)) > 0
    ]
    paragraph_count = len(paragraph_word_counts)
    max_paragraph_word_count = max(paragraph_word_counts, default=0)
    oversized_paragraph_count = sum(
        1 for count in paragraph_word_counts if count > cfg.max_paragraph_words
    )

    total_heading_count = sum(heading_counts.values())
    words_per_heading: float | None = (
        round(main_content_word_count / total_heading_count, 1)
        if main_content_word_count > 0 and total_heading_count > 0
        else None
    )

    primary_bpe_token_count = (
        count_bpe_tokens(snapshot.primary_text) if snapshot.primary_text else 0
    )
    section_token_counts: list[int] = []
    oversized_section_count = 0
    oversized_sections: list[OversizedSectionInfo] = []
    for section in snapshot.primary_sections:
        section_tokens = count_bpe_tokens(section.text) if section.text else 0
        section_token_counts.append(section_tokens)
        if section_tokens > cfg.max_section_bpe_tokens:
            oversized_section_count += 1
            if len(oversized_sections) < MAX_OVERSIZED_SECTIONS_REPORTED:
                heading_text = section.heading.text if section.heading is not None else ""
                if len(heading_text) > MAX_SECTION_HEADING_PREVIEW_CHARS:
                    heading_text = heading_text[: MAX_SECTION_HEADING_PREVIEW_CHARS - 3].rstrip() + "..."
                oversized_sections.append(
                    OversizedSectionInfo(
                        heading=heading_text,
                        level=section.heading.level if section.heading is not None else 0,
                        heading_id=(
                            section.heading.effective_anchor_id
                            if section.heading is not None
                            else None
                        ),
                        token_count=section_tokens,
                    )
                )

    section_count = len(section_token_counts)
    max_section_bpe_tokens = max(section_token_counts, default=0)
    avg_section_bpe_tokens: float | None = (
        round(sum(section_token_counts) / section_count, 1) if section_count > 0 else None
    )

    subheadings = [h for h in snapshot.primary_heading_details if h.level >= 2]
    subheading_count = len(subheadings)
    anchored_subheading_count = sum(1 for h in subheadings if h.has_anchor)
    heading_anchor_coverage: float | None = (
        round(anchored_subheading_count / subheading_count, 3)
        if subheading_count > 0
        else None
    )
    empty_heading_id_count = sum(
        1 for h in snapshot.primary_heading_details if h.has_empty_id
    )
    seen_heading_ids: set[str] = set()
    duplicate_heading_ids: list[str] = []
    for h in snapshot.primary_heading_details:
        anchor_id = h.effective_anchor_id
        if anchor_id is None:
            continue
        if anchor_id in seen_heading_ids:
            if anchor_id not in duplicate_heading_ids:
                duplicate_heading_ids.append(anchor_id)
        else:
            seen_heading_ids.add(anchor_id)

    has_title = snapshot.head_metadata.has_title
    has_meta_description = snapshot.head_metadata.has_meta_description

    primary_images = [
        img
        for img in snapshot.iter_primary_elements("img")
        if not _is_decorative_image(img)
    ]
    image_count = len(primary_images)
    images_with_alt_count = sum(
        1
        for img in primary_images
        if isinstance(img.get("alt"), str) and bool(img.get("alt").strip())
    )
    image_alt_coverage: float | None = (
        round(images_with_alt_count / image_count, 3) if image_count > 0 else None
    )
    lazy_image_placeholder_count = sum(
        1 for img in primary_images if _is_lazy_image_placeholder(img)
    )
    parseable_image_count = sum(
        1
        for img in primary_images
        if isinstance(img.get("alt"), str)
        and bool(img.get("alt").strip())
        and not _is_lazy_image_placeholder(img)
    )

    primary_svgs = [
        svg
        for svg in snapshot.iter_primary_elements("svg")
        if not _is_decorative_media(svg)
        and not any(isinstance(parent, Tag) and parent.name == "svg" for parent in svg.parents)
    ]
    svg_count = len(primary_svgs)
    accessible_svg_count = sum(1 for svg in primary_svgs if _is_accessible_svg(svg))
    svg_accessibility_coverage: float | None = (
        round(accessible_svg_count / svg_count, 3) if svg_count > 0 else None
    )

    primary_videos = snapshot.iter_primary_elements("video")
    video_count = len(primary_videos)
    captioned_video_count = sum(
        1 for video in primary_videos if _has_caption_track(video, primary_excluded)
    )

    primary_audios = snapshot.iter_primary_elements("audio")
    audio_count = len(primary_audios)
    captioned_audio_count = sum(
        1 for audio in primary_audios if _has_caption_track(audio, primary_excluded)
    )

    primary_canvases = [
        canvas
        for canvas in snapshot.iter_primary_elements("canvas")
        if not _is_decorative_media(canvas)
    ]
    canvas_count = len(primary_canvases)
    accessible_canvas_count = sum(
        1 for canvas in primary_canvases if _is_accessible_canvas(canvas, primary_excluded)
    )

    primary_figures = snapshot.iter_primary_elements("figure")
    figure_count = len(primary_figures)
    figures_with_caption_count = sum(
        1
        for figure in primary_figures
        if any(
            not is_excluded_node(figcaption, excluded_tags=primary_excluded)
            and bool(get_visible_text(figcaption, primary_excluded))
            for figcaption in figure.find_all("figcaption")
        )
    )

    code_block_count = 0
    code_blocks_with_language_count = 0
    for pre in snapshot.iter_primary_elements("pre"):
        code_nodes = [
            code
            for code in pre.find_all("code")
            if not is_excluded_node(code, excluded_tags=primary_excluded)
        ]
        if not code_nodes:
            continue
        code_block_count += 1
        if _has_language_tag(pre) or any(_has_language_tag(code) for code in code_nodes):
            code_blocks_with_language_count += 1

    blockquote_count = len(snapshot.iter_primary_elements("blockquote"))
    cite_count = len(snapshot.iter_primary_elements("cite"))
    external_citation_link_count = _count_external_citation_links(
        snapshot.iter_primary_elements("a"),
        page_url,
    )

    data_nosnippet_count = snapshot.data_nosnippet_element_count
    data_nosnippet_word_count = snapshot.data_nosnippet_primary_word_count
    data_nosnippet_word_ratio = (
        round(data_nosnippet_word_count / main_content_word_count, 3)
        if main_content_word_count > 0
        else 0.0
    )
    iframe_count = snapshot.iframe_count
    primary_iframe_count = snapshot.primary_iframe_count
    hidden_element_count = snapshot.hidden_element_count
    hidden_primary_element_count = snapshot.hidden_primary_element_count
    hidden_primary_word_count = snapshot.hidden_primary_word_count
    modal_overlay_count = snapshot.modal_overlay_count
    modal_overlay_word_count = snapshot.modal_overlay_word_count

    findings: list[ContentStructureFinding] = []
    if not has_primary_landmark:
        findings.append(
            ContentStructureFinding(
                code="missing_primary_landmark",
                severity="error",
                message="Missing primary semantic landmark (<main> or <article>).",
            )
        )
    if h1_count == 0:
        findings.append(
            ContentStructureFinding(
                code="missing_h1",
                severity="error",
                message="Missing an <h1> heading to define the main page topic.",
            )
        )
    elif h1_count > 1:
        findings.append(
            ContentStructureFinding(
                code="multiple_h1",
                severity="warning",
                message=(
                    f"Found {h1_count} <h1> headings; use a single <h1> for the primary page title."
                ),
            )
        )
    if skipped_heading_levels:
        findings.append(
            ContentStructureFinding(
                code="skipped_heading_levels",
                severity="warning",
                message=f"Skipped heading level(s) detected: {', '.join(skipped_heading_levels)}.",
            )
        )
    if total_word_count == 0:
        findings.append(
            ContentStructureFinding(
                code="no_readable_text",
                severity="error",
                message="No readable body text was found in the raw HTML.",
            )
        )
    elif main_content_word_count == 0:
        findings.append(
            ContentStructureFinding(
                code="empty_primary_content",
                severity="error",
                message="Primary content scope (<main>/<article>) contains no readable text.",
            )
        )
    elif content_density < cfg.min_content_density:
        findings.append(
            ContentStructureFinding(
                code="low_content_density",
                severity="warning",
                message=(
                    f"Low main-content word density ({round(content_density * 100)}%); "
                    "reduce boilerplate outside <main> or <article>."
                ),
            )
        )
    if 0 < main_content_word_count < cfg.min_primary_words:
        findings.append(
            ContentStructureFinding(
                code="thin_primary_content",
                severity="warning",
                message=(
                    f"Thin primary content ({main_content_word_count} words, below minimum "
                    f"{cfg.min_primary_words}); add substantive text for reliable AI retrieval."
                ),
            )
        )
    if headerless_table_count > 0:
        findings.append(
            ContentStructureFinding(
                code="headerless_table",
                severity="warning",
                message=(
                    f"Found {headerless_table_count} primary-content <table> element(s) without "
                    '<th> or <thead> headers; add table headers or mark layout tables with role="presentation".'
                ),
            )
        )
    if oversized_paragraph_count > 0:
        findings.append(
            ContentStructureFinding(
                code="oversized_paragraphs",
                severity="warning",
                message=(
                    f"Found {oversized_paragraph_count} oversized paragraph(s) exceeding "
                    f"{cfg.max_paragraph_words} words (max {max_paragraph_word_count} words); "
                    "break walls of text into shorter chunks."
                ),
            )
        )
    if is_gated and main_content_word_count < cfg.min_words_for_heading_density:
        findings.append(
            ContentStructureFinding(
                code="paywall_truncated_teaser",
                severity="warning",
                message=(
                    f"Gated or paywalled page exposes only {main_content_word_count} primary words "
                    f"(below {cfg.min_words_for_heading_density}); crawlers may only see a truncated teaser."
                ),
            )
        )
    if main_content_word_count >= cfg.min_words_for_heading_density:
        if total_heading_count == 0:
            findings.append(
                ContentStructureFinding(
                    code="missing_headings_in_long_content",
                    severity="warning",
                    message=(
                        f"Long primary content ({main_content_word_count} words) has no headings; "
                        f"add section headings at least every {cfg.max_words_per_heading} words."
                    ),
                )
            )
        elif words_per_heading is not None and words_per_heading > cfg.max_words_per_heading:
            findings.append(
                ContentStructureFinding(
                    code="high_words_per_heading",
                    severity="warning",
                    message=(
                        f"High words-per-heading ratio ({words_per_heading} words/heading, "
                        f"target <= {cfg.max_words_per_heading}); add subheadings to improve RAG chunkability."
                    ),
                )
            )
    if oversized_section_count > 0:
        findings.append(
            ContentStructureFinding(
                code="oversized_section_tokens",
                severity="warning",
                message=(
                    f"Found {oversized_section_count} heading-delimited section(s) exceeding "
                    f"{cfg.max_section_bpe_tokens} {BPE_ENCODING_NAME} BPE tokens "
                    f"(max {max_section_bpe_tokens} tokens); split monolithic sections with subheadings "
                    "to fit standard RAG chunk windows."
                ),
            )
        )
    if (
        subheading_count > 0
        and heading_anchor_coverage is not None
        and heading_anchor_coverage < cfg.min_heading_anchor_coverage
    ):
        unanchored_count = subheading_count - anchored_subheading_count
        findings.append(
            ContentStructureFinding(
                code="missing_heading_anchors",
                severity="warning",
                message=(
                    f"{unanchored_count} of {subheading_count} subheading(s) (h2-h6) lack fragment "
                    f"anchor IDs ({round(heading_anchor_coverage * 100)}% coverage, "
                    f"target >= {round(cfg.min_heading_anchor_coverage * 100)}%); add stable id attributes "
                    "for deep-linked AI passage citations."
                ),
            )
        )
    if empty_heading_id_count > 0:
        findings.append(
            ContentStructureFinding(
                code="empty_heading_id",
                severity="warning",
                message=(
                    f"Found {empty_heading_id_count} primary heading(s) with an empty or "
                    "whitespace-only id attribute."
                ),
            )
        )
    if duplicate_heading_ids:
        preview_dups = ", ".join(duplicate_heading_ids[:MAX_OVERSIZED_SECTIONS_REPORTED])
        findings.append(
            ContentStructureFinding(
                code="duplicate_heading_ids",
                severity="warning",
                message=(
                    f"Found duplicate primary heading anchor ID(s): {preview_dups}; "
                    "ensure every heading anchor ID is unique for reliable fragment citations."
                ),
            )
        )
    if not has_title:
        findings.append(
            ContentStructureFinding(
                code="missing_title",
                severity="error",
                message="Missing a non-empty <title> element in <head>.",
            )
        )
    if not has_meta_description:
        findings.append(
            ContentStructureFinding(
                code="missing_meta_description",
                severity="warning",
                message='Missing a non-empty <meta name="description"> tag in <head>.',
            )
        )
    if image_count > 0 and images_with_alt_count < image_count:
        missing_alt = image_count - images_with_alt_count
        findings.append(
            ContentStructureFinding(
                code="missing_image_alt",
                severity="warning",
                message=(
                    f"{missing_alt} of {image_count} primary-content image(s) are missing non-empty alt text."
                ),
            )
        )
    if lazy_image_placeholder_count > 0:
        findings.append(
            ContentStructureFinding(
                code="lazy_image_placeholder",
                severity="warning",
                message=(
                    f"{lazy_image_placeholder_count} primary-content <img> element(s) use data-src "
                    "without a src or srcset attribute."
                ),
            )
        )
    if svg_count > 0 and accessible_svg_count < svg_count:
        unlabeled_svgs = svg_count - accessible_svg_count
        findings.append(
            ContentStructureFinding(
                code="unlabeled_svg",
                severity="warning",
                message=(
                    f"{unlabeled_svgs} of {svg_count} primary-content inline <svg> element(s) lack "
                    'accessible labels (<title>, <desc>, <text>, aria-label, aria-labelledby, or role="img").'
                ),
            )
        )
    if video_count > 0 and captioned_video_count < video_count:
        uncaptioned_videos = video_count - captioned_video_count
        findings.append(
            ContentStructureFinding(
                code="uncaptioned_video",
                severity="warning",
                message=(
                    f"{uncaptioned_videos} of {video_count} primary-content <video> element(s) "
                    "are missing caption or subtitle <track> elements."
                ),
            )
        )
    if audio_count > 0 and captioned_audio_count < audio_count:
        uncaptioned_audios = audio_count - captioned_audio_count
        findings.append(
            ContentStructureFinding(
                code="uncaptioned_audio",
                severity="warning",
                message=(
                    f"{uncaptioned_audios} of {audio_count} primary-content <audio> element(s) "
                    "are missing caption or subtitle <track> elements."
                ),
            )
        )
    if canvas_count > 0 and accessible_canvas_count < canvas_count:
        missing_canvases = canvas_count - accessible_canvas_count
        findings.append(
            ContentStructureFinding(
                code="missing_canvas_fallback",
                severity="warning",
                message=(
                    f"{missing_canvases} of {canvas_count} primary-content <canvas> element(s) "
                    "lack fallback text or aria-label attributes."
                ),
            )
        )
    if iframe_count > 0 and main_content_word_count < cfg.iframe_sparse_primary_word_threshold:
        if main_content_word_count == 0:
            iframe_message = (
                f"Found {iframe_count} visible <iframe> element(s) with no readable primary text; "
                "content embedded in iframes may be invisible to AI crawlers."
            )
        else:
            iframe_message = (
                f"Found {iframe_count} visible <iframe> element(s) alongside sparse primary text "
                f"({main_content_word_count} words); primary content trapped inside iframes "
                "may be missed by AI crawlers."
            )
        findings.append(
            ContentStructureFinding(
                code="iframe_content_trap",
                severity="warning",
                message=iframe_message,
            )
        )
    if data_nosnippet_word_count > 0:
        excluded_pct = round(data_nosnippet_word_ratio * 100)
        if data_nosnippet_word_ratio >= cfg.data_nosnippet_error_ratio:
            findings.append(
                ContentStructureFinding(
                    code="data_nosnippet_blocks_primary_content",
                    severity="error",
                    message=(
                        f"data-nosnippet attributes exclude {excluded_pct}% of primary content "
                        f"({data_nosnippet_word_count} of {main_content_word_count} words across "
                        f"{data_nosnippet_count} element(s)), blocking AI snippet grounding."
                    ),
                )
            )
        else:
            findings.append(
                ContentStructureFinding(
                    code="data_nosnippet_hides_primary_content",
                    severity="warning",
                    message=(
                        f"data-nosnippet attributes exclude {excluded_pct}% of primary content "
                        f"({data_nosnippet_word_count} of {main_content_word_count} words across "
                        f"{data_nosnippet_count} element(s)) from AI snippets."
                    ),
                )
            )
    if hidden_primary_word_count >= cfg.hidden_primary_words_warning_threshold:
        findings.append(
            ContentStructureFinding(
                code="hidden_primary_content",
                severity="warning",
                message=(
                    f"Found {hidden_primary_word_count} hidden primary word(s) across "
                    f"{hidden_primary_element_count} hidden element(s) (e.g., inactive tabs, "
                    "CSS-hidden panels, or inert subtrees) that may be missed by AI retrievers."
                ),
            )
        )
    if (
        collapsed_details_count >= cfg.collapsed_details_warning_threshold
        or collapsed_details_word_count >= cfg.collapsed_details_words_warning_threshold
    ):
        findings.append(
            ContentStructureFinding(
                code="collapsed_disclosures",
                severity="warning",
                message=(
                    f"Found {collapsed_details_count} collapsed <details> disclosure(s) containing "
                    f"{collapsed_details_word_count} hidden word(s); consider expanding key FAQ or "
                    "documentation answers so crawlers see them immediately."
                ),
            )
        )
    if modal_overlay_count >= cfg.modal_overlay_warning_threshold:
        findings.append(
            ContentStructureFinding(
                code="modal_overlay_pollution",
                severity="warning",
                message=(
                    f"Found {modal_overlay_count} visible modal/dialog overlay(s) contributing "
                    f"{modal_overlay_word_count} boilerplate word(s); ensure consent banners or "
                    "dialogs do not obscure primary content."
                ),
            )
        )

    score_breakdown = {
        "semantic_structure": _score_semantic_structure(
            has_primary_landmark=has_primary_landmark,
            h1_count=h1_count,
            skipped_heading_count=len(skipped_heading_levels),
            total_word_count=total_word_count,
            main_content_word_count=main_content_word_count,
            content_density=content_density,
            min_content_density=cfg.min_content_density,
            list_count=list_count,
            data_table_count=data_table_count,
            faq_count=faq_count,
            tables_with_caption_count=tables_with_caption_count,
            headerless_table_count=headerless_table_count,
        ),
        "chunkability": _score_chunkability(
            oversized_paragraph_count=oversized_paragraph_count,
            max_paragraph_word_count=max_paragraph_word_count,
            max_paragraph_words=cfg.max_paragraph_words,
            main_content_word_count=main_content_word_count,
            min_primary_words=cfg.min_primary_words,
            min_words_for_heading_density=cfg.min_words_for_heading_density,
            total_heading_count=total_heading_count,
            words_per_heading=words_per_heading,
            max_words_per_heading=cfg.max_words_per_heading,
            oversized_section_count=oversized_section_count,
            max_section_bpe_tokens=max_section_bpe_tokens,
            max_section_bpe_tokens_limit=cfg.max_section_bpe_tokens,
            is_gated=is_gated,
        ),
        "page_metadata": _score_page_metadata(
            has_title=has_title,
            has_meta_description=has_meta_description,
        ),
        "citation_media": _score_citation_media(
            image_count=image_count,
            image_alt_coverage=image_alt_coverage,
            parseable_image_count=parseable_image_count,
            svg_count=svg_count,
            accessible_svg_count=accessible_svg_count,
            video_count=video_count,
            captioned_video_count=captioned_video_count,
            audio_count=audio_count,
            captioned_audio_count=captioned_audio_count,
            canvas_count=canvas_count,
            accessible_canvas_count=accessible_canvas_count,
            blockquote_count=blockquote_count,
            cite_count=cite_count,
            external_citation_link_count=external_citation_link_count,
            code_block_count=code_block_count,
            subheading_count=subheading_count,
            heading_anchor_coverage=heading_anchor_coverage,
            duplicate_heading_id_count=len(duplicate_heading_ids),
            empty_heading_id_count=empty_heading_id_count,
        ),
    }
    chunkability_score = sum(score_breakdown.values())

    has_errors = any(finding.severity == "error" for finding in findings)
    passed = (not has_errors) and (chunkability_score >= cfg.min_content_structure_score)
    issues = [finding.message for finding in findings]

    return ContentStructureReport(
        landmarks=landmarks,
        has_primary_landmark=has_primary_landmark,
        heading_counts=heading_counts,
        h1_count=h1_count,
        skipped_heading_levels=skipped_heading_levels,
        heading_hierarchy_valid=heading_hierarchy_valid,
        list_count=list_count,
        data_table_count=data_table_count,
        faq_count=faq_count,
        total_word_count=total_word_count,
        main_content_word_count=main_content_word_count,
        content_density=content_density,
        passed=passed,
        issues=issues,
        chunkability_score=chunkability_score,
        score_breakdown=score_breakdown,
        findings=findings,
        paragraph_count=paragraph_count,
        max_paragraph_word_count=max_paragraph_word_count,
        oversized_paragraph_count=oversized_paragraph_count,
        words_per_heading=words_per_heading,
        has_title=has_title,
        has_meta_description=has_meta_description,
        image_count=image_count,
        images_with_alt_count=images_with_alt_count,
        image_alt_coverage=image_alt_coverage,
        svg_count=svg_count,
        accessible_svg_count=accessible_svg_count,
        svg_accessibility_coverage=svg_accessibility_coverage,
        video_count=video_count,
        captioned_video_count=captioned_video_count,
        audio_count=audio_count,
        captioned_audio_count=captioned_audio_count,
        canvas_count=canvas_count,
        accessible_canvas_count=accessible_canvas_count,
        figure_count=figure_count,
        figures_with_caption_count=figures_with_caption_count,
        lazy_image_placeholder_count=lazy_image_placeholder_count,
        code_block_count=code_block_count,
        code_blocks_with_language_count=code_blocks_with_language_count,
        blockquote_count=blockquote_count,
        cite_count=cite_count,
        total_table_count=total_table_count,
        headerless_table_count=headerless_table_count,
        tables_with_caption_count=tables_with_caption_count,
        external_citation_link_count=external_citation_link_count,
        data_nosnippet_count=data_nosnippet_count,
        data_nosnippet_word_count=data_nosnippet_word_count,
        data_nosnippet_word_ratio=data_nosnippet_word_ratio,
        iframe_count=iframe_count,
        primary_iframe_count=primary_iframe_count,
        primary_bpe_token_count=primary_bpe_token_count,
        section_count=section_count,
        max_section_bpe_tokens=max_section_bpe_tokens,
        avg_section_bpe_tokens=avg_section_bpe_tokens,
        oversized_section_count=oversized_section_count,
        oversized_sections=oversized_sections,
        subheading_count=subheading_count,
        anchored_subheading_count=anchored_subheading_count,
        heading_anchor_coverage=heading_anchor_coverage,
        empty_heading_id_count=empty_heading_id_count,
        duplicate_heading_ids=duplicate_heading_ids,
        hidden_element_count=hidden_element_count,
        hidden_primary_element_count=hidden_primary_element_count,
        hidden_primary_word_count=hidden_primary_word_count,
        open_details_count=open_details_count,
        collapsed_details_count=collapsed_details_count,
        collapsed_details_word_count=collapsed_details_word_count,
        modal_overlay_count=modal_overlay_count,
        modal_overlay_word_count=modal_overlay_word_count,
    )
