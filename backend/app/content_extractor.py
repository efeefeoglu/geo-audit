from collections.abc import Iterable

from bs4 import Tag

from .dom_snapshot import (
    BOILERPLATE_TAGS,
    COMPUTED_HIDDEN_ATTR,
    DOMSnapshot,
    HEADING_TAGS,
    LANDMARK_TAGS,
    NESTED_BOILERPLATE_TAGS,
    NON_CONTENT_TAGS,
    PRIMARY_LANDMARK_TAGS,
    WORD_RE,
    build_dom_snapshot,
    count_visible_words,
    get_visible_text,
    is_excluded_node,
    is_hidden_element,
    is_modal_overlay,
)

# Backwards-compatible alias for callers importing ExtractedContent.
ExtractedContent = DOMSnapshot


def extract_primary_content(raw_html: str) -> DOMSnapshot:
    """Parse HTML and resolve visible body and primary-content scopes."""
    return build_dom_snapshot(raw_html)


def iter_primary_elements(
    extracted: DOMSnapshot,
    names: str | Iterable[str],
) -> list[Tag]:
    """Return visible elements matching `names` within the extracted primary scope."""
    return extracted.iter_primary_elements(names)


__all__ = [
    "BOILERPLATE_TAGS",
    "COMPUTED_HIDDEN_ATTR",
    "DOMSnapshot",
    "ExtractedContent",
    "HEADING_TAGS",
    "LANDMARK_TAGS",
    "NESTED_BOILERPLATE_TAGS",
    "NON_CONTENT_TAGS",
    "PRIMARY_LANDMARK_TAGS",
    "WORD_RE",
    "build_dom_snapshot",
    "count_visible_words",
    "extract_primary_content",
    "get_visible_text",
    "is_excluded_node",
    "is_hidden_element",
    "is_modal_overlay",
    "iter_primary_elements",
]
