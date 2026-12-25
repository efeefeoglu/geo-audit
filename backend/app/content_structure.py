import re

from bs4 import BeautifulSoup, NavigableString, Tag

from .models import ContentStructureReport

LANDMARK_TAGS = ("main", "article", "section", "header", "nav", "footer", "aside")
PRIMARY_LANDMARK_TAGS = ("main", "article")
HEADING_TAGS = ("h1", "h2", "h3", "h4", "h5", "h6")
LIST_TAGS = ("ul", "ol", "dl")
NON_CONTENT_TAGS = frozenset({"script", "style", "noscript", "template", "head"})
BOILERPLATE_TAGS = frozenset({"header", "nav", "footer", "aside"})
WORD_RE = re.compile(r"\b[\w'-]+\b")
MIN_CONTENT_DENSITY = 0.3


def _count_words(root: Tag | BeautifulSoup, excluded_tags: frozenset[str]) -> int:
    total = 0
    for node in root.descendants:
        if type(node) is not NavigableString:
            continue
        if any(
            isinstance(parent, Tag) and parent.name in excluded_tags
            for parent in node.parents
        ):
            continue
        total += len(WORD_RE.findall(str(node)))
    return total


def _top_level_primary_landmarks(scope: Tag | BeautifulSoup) -> list[Tag]:
    primary_nodes = scope.find_all(PRIMARY_LANDMARK_TAGS)
    top_level: list[Tag] = []
    for node in primary_nodes:
        if any(
            isinstance(parent, Tag) and parent.name in PRIMARY_LANDMARK_TAGS
            for parent in node.parents
            if parent is not scope
        ):
            continue
        top_level.append(node)
    return top_level


def analyze_content_structure(raw_html: str) -> ContentStructureReport:
    """Deterministically evaluate semantic HTML structure and content density."""
    soup = BeautifulSoup(raw_html or "", "html.parser")
    scope: Tag | BeautifulSoup = soup.body if soup.body is not None else soup

    landmarks = {tag: len(scope.find_all(tag)) for tag in LANDMARK_TAGS}
    has_primary_landmark = any(landmarks[tag] > 0 for tag in PRIMARY_LANDMARK_TAGS)

    heading_counts = {tag: 0 for tag in HEADING_TAGS}
    skipped_heading_levels: list[str] = []
    prev_level: int | None = None
    for heading in scope.find_all(HEADING_TAGS):
        tag_name = heading.name
        if tag_name not in heading_counts:
            continue
        heading_counts[tag_name] += 1
        level = int(tag_name[1])
        if prev_level is not None and level > prev_level + 1:
            skipped_heading_levels.append(f"h{prev_level} -> h{level}")
        prev_level = level

    h1_count = heading_counts["h1"]
    heading_hierarchy_valid = h1_count == 1 and not skipped_heading_levels

    list_count = len(scope.find_all(LIST_TAGS))
    data_table_count = sum(
        1 for table in scope.find_all("table") if table.find(["th", "thead"]) is not None
    )
    faq_count = sum(
        1 for details in scope.find_all("details") if details.find("summary") is not None
    )

    total_word_count = _count_words(scope, NON_CONTENT_TAGS)
    primary_nodes = _top_level_primary_landmarks(scope)
    if primary_nodes:
        main_content_word_count = sum(
            _count_words(node, NON_CONTENT_TAGS) for node in primary_nodes
        )
    else:
        main_content_word_count = _count_words(scope, NON_CONTENT_TAGS | BOILERPLATE_TAGS)

    if total_word_count > 0:
        main_content_word_count = min(main_content_word_count, total_word_count)
        content_density = round(main_content_word_count / total_word_count, 3)
    else:
        main_content_word_count = 0
        content_density = 0.0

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
    )
