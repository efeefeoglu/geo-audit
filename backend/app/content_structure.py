from bs4 import BeautifulSoup, Tag

from .content_extractor import (
    BOILERPLATE_TAGS,
    NON_CONTENT_TAGS,
    PRIMARY_LANDMARK_TAGS,
    WORD_RE,
    count_visible_words,
    extract_primary_content,
    get_visible_text,
    is_excluded_node,
    iter_primary_elements,
)
from .models import ContentStructureReport

LANDMARK_TAGS = ("main", "article", "section", "header", "nav", "footer", "aside")
HEADING_TAGS = ("h1", "h2", "h3", "h4", "h5", "h6")
LIST_TAGS = ("ul", "ol", "dl")
DECORATIVE_IMAGE_ROLES = frozenset({"presentation", "none"})
MIN_CONTENT_DENSITY = 0.3
MAX_PARAGRAPH_WORDS = 150
MIN_WORDS_FOR_HEADING_DENSITY = 300
MAX_WORDS_PER_HEADING = 300


def _is_decorative_image(img: Tag) -> bool:
    raw_role = img.get("role")
    if isinstance(raw_role, str):
        tokens = {token.lower() for token in raw_role.split()}
    elif isinstance(raw_role, list):
        tokens = {str(token).strip().lower() for token in raw_role}
    else:
        return False
    return bool(tokens & DECORATIVE_IMAGE_ROLES)


def _has_head_metadata(soup: BeautifulSoup) -> tuple[bool, bool]:
    head = soup.head
    if head is None:
        return False, False

    has_title = any(
        bool(title.get_text(" ", strip=True))
        for title in head.find_all("title")
    )

    has_meta_description = False
    for meta in head.find_all("meta"):
        name = meta.get("name")
        if isinstance(name, str) and name.strip().lower() == "description":
            content = meta.get("content")
            if isinstance(content, str) and content.strip():
                has_meta_description = True
                break

    return has_title, has_meta_description


def analyze_content_structure(raw_html: str) -> ContentStructureReport:
    """Deterministically evaluate semantic HTML structure, chunkability, and content density."""
    extracted = extract_primary_content(raw_html)
    scope = extracted.body_scope
    primary_excluded = extracted.primary_excluded_tags

    landmarks = {
        tag: sum(
            1
            for node in scope.find_all(tag)
            if not is_excluded_node(node, excluded_tags=NON_CONTENT_TAGS)
        )
        for tag in LANDMARK_TAGS
    }
    has_primary_landmark = any(landmarks[tag] > 0 for tag in PRIMARY_LANDMARK_TAGS)

    heading_counts = {tag: 0 for tag in HEADING_TAGS}
    skipped_heading_levels: list[str] = []
    prev_level: int | None = None
    for heading in iter_primary_elements(extracted, HEADING_TAGS):
        tag_name = heading.name
        if tag_name not in heading_counts:
            continue
        if not get_visible_text(heading, primary_excluded):
            continue
        heading_counts[tag_name] += 1
        level = int(tag_name[1])
        if prev_level is not None and level > prev_level + 1:
            skipped_heading_levels.append(f"h{prev_level} -> h{level}")
        prev_level = level

    h1_count = heading_counts["h1"]
    heading_hierarchy_valid = h1_count == 1 and not skipped_heading_levels

    list_count = len(iter_primary_elements(extracted, LIST_TAGS))
    data_table_count = sum(
        1
        for table in iter_primary_elements(extracted, "table")
        if any(
            not is_excluded_node(cell, excluded_tags=primary_excluded)
            for cell in table.find_all(["th", "thead"])
        )
    )
    faq_count = sum(
        1
        for details in iter_primary_elements(extracted, "details")
        if any(
            not is_excluded_node(summary, excluded_tags=primary_excluded)
            for summary in details.find_all("summary")
        )
    )

    total_word_count = extracted.total_word_count
    main_content_word_count = extracted.primary_word_count
    content_density = (
        round(main_content_word_count / total_word_count, 3)
        if total_word_count > 0
        else 0.0
    )

    paragraph_word_counts = [
        count
        for p in iter_primary_elements(extracted, "p")
        if (count := count_visible_words(p, primary_excluded)) > 0
    ]
    paragraph_count = len(paragraph_word_counts)
    max_paragraph_word_count = max(paragraph_word_counts, default=0)
    oversized_paragraph_count = sum(
        1 for count in paragraph_word_counts if count > MAX_PARAGRAPH_WORDS
    )

    total_heading_count = sum(heading_counts.values())
    words_per_heading: float | None = (
        round(main_content_word_count / total_heading_count, 1)
        if main_content_word_count > 0 and total_heading_count > 0
        else None
    )

    has_title, has_meta_description = _has_head_metadata(extracted.soup)

    primary_images = [
        img
        for img in iter_primary_elements(extracted, "img")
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

    blockquote_count = len(iter_primary_elements(extracted, "blockquote"))
    cite_count = len(iter_primary_elements(extracted, "cite"))

    issues: list[str] = []
    if not has_primary_landmark:
        issues.append("Missing primary semantic landmark (<main> or <article>).")
    if h1_count == 0:
        issues.append("Missing an <h1> heading to define the main page topic.")
    elif h1_count > 1:
        issues.append(
            f"Found {h1_count} <h1> headings; use a single <h1> for the primary page title."
        )
    if skipped_heading_levels:
        issues.append(
            f"Skipped heading level(s) detected: {', '.join(skipped_heading_levels)}."
        )
    if total_word_count == 0:
        issues.append("No readable body text was found in the raw HTML.")
    elif content_density < MIN_CONTENT_DENSITY:
        issues.append(
            f"Low main-content word density ({round(content_density * 100)}%); "
            "reduce boilerplate outside <main> or <article>."
        )
    if oversized_paragraph_count > 0:
        issues.append(
            f"Found {oversized_paragraph_count} oversized paragraph(s) exceeding "
            f"{MAX_PARAGRAPH_WORDS} words (max {max_paragraph_word_count} words); "
            "break walls of text into shorter chunks."
        )
    if main_content_word_count >= MIN_WORDS_FOR_HEADING_DENSITY:
        if total_heading_count == 0:
            issues.append(
                f"Long primary content ({main_content_word_count} words) has no headings; "
                f"add section headings at least every {MAX_WORDS_PER_HEADING} words."
            )
        elif words_per_heading is not None and words_per_heading > MAX_WORDS_PER_HEADING:
            issues.append(
                f"High words-per-heading ratio ({words_per_heading} words/heading, "
                f"target <= {MAX_WORDS_PER_HEADING}); add subheadings to improve RAG chunkability."
            )
    if not has_title:
        issues.append("Missing a non-empty <title> element in <head>.")
    if not has_meta_description:
        issues.append('Missing a non-empty <meta name="description"> tag in <head>.')
    if image_count > 0 and images_with_alt_count < image_count:
        missing_alt = image_count - images_with_alt_count
        issues.append(
            f"{missing_alt} of {image_count} primary-content image(s) are missing non-empty alt text."
        )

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
        passed=len(issues) == 0,
        issues=issues,
        paragraph_count=paragraph_count,
        max_paragraph_word_count=max_paragraph_word_count,
        oversized_paragraph_count=oversized_paragraph_count,
        words_per_heading=words_per_heading,
        has_title=has_title,
        has_meta_description=has_meta_description,
        image_count=image_count,
        images_with_alt_count=images_with_alt_count,
        image_alt_coverage=image_alt_coverage,
        blockquote_count=blockquote_count,
        cite_count=cite_count,
    )
