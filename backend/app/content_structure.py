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
from .models import ContentStructureFinding, ContentStructureReport

LIST_TAGS = ("ul", "ol", "dl")
DECORATIVE_IMAGE_ROLES = frozenset({"presentation", "none"})
CAPTION_TRACK_KINDS = frozenset({"", "captions", "subtitles", "descriptions"})

# Weighted deterministic RAG chunkability scorecard (total = 100 points).
#
# Group 1 — Semantic structure (35 pts):
#   - Primary landmark (<main> or <article>): 10 pts
#   - Single visible <h1>: 10 pts (4 pts if multiple <h1>, 0 if missing)
#   - Heading hierarchy without skipped levels: 5 pts (2 pts for 1 skip, 0 for 2+)
#   - Content density & readable primary text: 10 pts (proportional below threshold, 0 if empty)
#
# Group 2 — Chunkability (30 pts):
#   - Paragraph length (<= max_paragraph_words): 15 pts
#       (7 pts for 1 borderline paragraph <= 1.25x limit,
#        4 pts if max <= 1.5x limit, 0 pts for severe walls of text)
#   - Words per heading (<= max_words_per_heading, exempt below min_words_for_heading_density):
#       15 pts (0 pts if long content has no headings or exceeds max_words_per_heading)
#
# Group 3 — Page metadata (20 pts):
#   - Non-empty <title> in <head>: 12 pts
#   - Non-empty <meta name="description"> in <head>: 8 pts
#
# Group 4 — Citation & media readiness (15 pts):
#   - Primary-content <img> alt coverage: 10 pts (full credit if 0 non-decorative images)
#   - Citation elements (<blockquote> / <cite>): 5 pts (5 if both, 3 if either, 0 if neither)
SCORECARD_WEIGHTS: dict[str, int] = {
    "semantic_structure": 35,
    "chunkability": 30,
    "page_metadata": 20,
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


def _score_semantic_structure(
    *,
    has_primary_landmark: bool,
    h1_count: int,
    skipped_heading_count: int,
    total_word_count: int,
    main_content_word_count: int,
    content_density: float,
    min_content_density: float,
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

    return min(score, SCORECARD_WEIGHTS["semantic_structure"])


def _score_chunkability(
    *,
    oversized_paragraph_count: int,
    max_paragraph_word_count: int,
    max_paragraph_words: int,
    main_content_word_count: int,
    min_words_for_heading_density: int,
    total_heading_count: int,
    words_per_heading: float | None,
    max_words_per_heading: int,
    is_gated: bool = False,
) -> int:
    if oversized_paragraph_count == 0:
        paragraph_score = 15
    elif (
        oversized_paragraph_count == 1
        and max_paragraph_word_count <= int(max_paragraph_words * 1.25)
    ):
        paragraph_score = 7
    elif max_paragraph_word_count <= int(max_paragraph_words * 1.5):
        paragraph_score = 4
    else:
        paragraph_score = 0

    if main_content_word_count < min_words_for_heading_density:
        heading_density_score = 0 if is_gated else 15
    elif total_heading_count == 0:
        heading_density_score = 0
    elif words_per_heading is not None and words_per_heading <= max_words_per_heading:
        heading_density_score = 15
    else:
        heading_density_score = 0

    return min(paragraph_score + heading_density_score, SCORECARD_WEIGHTS["chunkability"])


def _score_page_metadata(*, has_title: bool, has_meta_description: bool) -> int:
    score = 0
    if has_title:
        score += 12
    if has_meta_description:
        score += 8
    return min(score, SCORECARD_WEIGHTS["page_metadata"])


def _score_citation_media(
    *,
    image_count: int,
    image_alt_coverage: float | None,
    blockquote_count: int,
    cite_count: int,
    parseable_image_count: int | None = None,
    svg_count: int = 0,
    accessible_svg_count: int = 0,
    video_count: int = 0,
    captioned_video_count: int = 0,
    audio_count: int = 0,
    captioned_audio_count: int = 0,
    canvas_count: int = 0,
    accessible_canvas_count: int = 0,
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

    if blockquote_count > 0 and cite_count > 0:
        citation_score = 5
    elif blockquote_count > 0 or cite_count > 0:
        citation_score = 3
    else:
        citation_score = 0

    return min(media_score + citation_score, SCORECARD_WEIGHTS["citation_media"])


def analyze_content_structure(
    source: str | DOMSnapshot,
    *,
    config: Settings | None = None,
    is_gated: bool = False,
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
    data_table_count = sum(
        1
        for table in snapshot.iter_primary_elements("table")
        if any(
            not is_excluded_node(cell, excluded_tags=primary_excluded)
            for cell in table.find_all(["th", "thead"])
        )
    )
    faq_count = sum(
        1
        for details in snapshot.iter_primary_elements("details")
        if any(
            not is_excluded_node(summary, excluded_tags=primary_excluded)
            for summary in details.find_all("summary")
        )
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

    data_nosnippet_count = snapshot.data_nosnippet_element_count
    data_nosnippet_word_count = snapshot.data_nosnippet_primary_word_count
    data_nosnippet_word_ratio = (
        round(data_nosnippet_word_count / main_content_word_count, 3)
        if main_content_word_count > 0
        else 0.0
    )
    iframe_count = snapshot.iframe_count
    primary_iframe_count = snapshot.primary_iframe_count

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

    score_breakdown = {
        "semantic_structure": _score_semantic_structure(
            has_primary_landmark=has_primary_landmark,
            h1_count=h1_count,
            skipped_heading_count=len(skipped_heading_levels),
            total_word_count=total_word_count,
            main_content_word_count=main_content_word_count,
            content_density=content_density,
            min_content_density=cfg.min_content_density,
        ),
        "chunkability": _score_chunkability(
            oversized_paragraph_count=oversized_paragraph_count,
            max_paragraph_word_count=max_paragraph_word_count,
            max_paragraph_words=cfg.max_paragraph_words,
            main_content_word_count=main_content_word_count,
            min_words_for_heading_density=cfg.min_words_for_heading_density,
            total_heading_count=total_heading_count,
            words_per_heading=words_per_heading,
            max_words_per_heading=cfg.max_words_per_heading,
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
        data_nosnippet_count=data_nosnippet_count,
        data_nosnippet_word_count=data_nosnippet_word_count,
        data_nosnippet_word_ratio=data_nosnippet_word_ratio,
        iframe_count=iframe_count,
        primary_iframe_count=primary_iframe_count,
    )
