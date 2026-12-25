from collections.abc import Iterable
from dataclasses import dataclass
import re

from bs4 import BeautifulSoup, NavigableString, Tag

PRIMARY_LANDMARK_TAGS = ("main", "article")
NON_CONTENT_TAGS = frozenset({"script", "style", "noscript", "template", "head", "svg"})
BOILERPLATE_TAGS = frozenset({"header", "nav", "footer", "aside"})
WORD_RE = re.compile(r"\b[\w'-]+\b")


@dataclass(frozen=True)
class ExtractedContent:
    soup: BeautifulSoup
    body_scope: Tag | BeautifulSoup
    primary_nodes: tuple[Tag, ...]
    uses_primary_landmarks: bool
    total_word_count: int
    primary_word_count: int

    @property
    def primary_excluded_tags(self) -> frozenset[str]:
        if self.uses_primary_landmarks:
            return NON_CONTENT_TAGS
        return NON_CONTENT_TAGS | BOILERPLATE_TAGS


def is_hidden_element(tag: Tag) -> bool:
    if tag.has_attr("hidden"):
        return True
    aria_hidden = tag.get("aria-hidden")
    if isinstance(aria_hidden, str) and aria_hidden.strip().lower() == "true":
        return True
    return False


def is_excluded_node(
    node: Tag | NavigableString,
    *,
    excluded_tags: frozenset[str] = NON_CONTENT_TAGS,
) -> bool:
    if isinstance(node, Tag) and (node.name in excluded_tags or is_hidden_element(node)):
        return True
    for parent in node.parents:
        if isinstance(parent, Tag) and (
            parent.name in excluded_tags or is_hidden_element(parent)
        ):
            return True
    return False


def get_visible_text(
    root: Tag | BeautifulSoup,
    excluded_tags: frozenset[str] = NON_CONTENT_TAGS,
) -> str:
    if isinstance(root, Tag) and is_excluded_node(root, excluded_tags=excluded_tags):
        return ""
    parts: list[str] = []
    for node in root.descendants:
        if type(node) is not NavigableString:
            continue
        if is_excluded_node(node, excluded_tags=excluded_tags):
            continue
        text = str(node).strip()
        if text:
            parts.append(text)
    return " ".join(parts)


def count_visible_words(
    root: Tag | BeautifulSoup,
    excluded_tags: frozenset[str] = NON_CONTENT_TAGS,
) -> int:
    if isinstance(root, Tag) and is_excluded_node(root, excluded_tags=excluded_tags):
        return 0
    total = 0
    for node in root.descendants:
        if type(node) is not NavigableString:
            continue
        if is_excluded_node(node, excluded_tags=excluded_tags):
            continue
        total += len(WORD_RE.findall(str(node)))
    return total


def _top_level_primary_landmarks(scope: Tag | BeautifulSoup) -> list[Tag]:
    primary_nodes = scope.find_all(PRIMARY_LANDMARK_TAGS)
    top_level: list[Tag] = []
    for node in primary_nodes:
        if is_excluded_node(node, excluded_tags=NON_CONTENT_TAGS):
            continue
        if any(
            isinstance(parent, Tag)
            and parent.name in PRIMARY_LANDMARK_TAGS
            and not is_excluded_node(parent, excluded_tags=NON_CONTENT_TAGS)
            for parent in node.parents
            if parent is not scope
        ):
            continue
        top_level.append(node)
    return top_level


def extract_primary_content(raw_html: str) -> ExtractedContent:
    """Parse HTML and resolve visible body and primary-content scopes."""
    soup = BeautifulSoup(raw_html or "", "html.parser")
    body_scope: Tag | BeautifulSoup = soup.body if soup.body is not None else soup

    total_word_count = count_visible_words(body_scope, NON_CONTENT_TAGS)
    primary_nodes = tuple(_top_level_primary_landmarks(body_scope))
    uses_primary_landmarks = len(primary_nodes) > 0

    if uses_primary_landmarks:
        primary_word_count = sum(
            count_visible_words(node, NON_CONTENT_TAGS) for node in primary_nodes
        )
    else:
        primary_word_count = count_visible_words(
            body_scope, NON_CONTENT_TAGS | BOILERPLATE_TAGS
        )

    if total_word_count > 0:
        primary_word_count = min(primary_word_count, total_word_count)
    else:
        primary_word_count = 0

    return ExtractedContent(
        soup=soup,
        body_scope=body_scope,
        primary_nodes=primary_nodes,
        uses_primary_landmarks=uses_primary_landmarks,
        total_word_count=total_word_count,
        primary_word_count=primary_word_count,
    )


def iter_primary_elements(
    extracted: ExtractedContent,
    names: str | Iterable[str],
) -> list[Tag]:
    """Return visible elements matching `names` within the extracted primary scope."""
    excluded_tags = extracted.primary_excluded_tags
    roots: Iterable[Tag | BeautifulSoup] = (
        extracted.primary_nodes if extracted.uses_primary_landmarks else (extracted.body_scope,)
    )
    results: list[Tag] = []
    for root in roots:
        for tag in root.find_all(names):
            if not is_excluded_node(tag, excluded_tags=excluded_tags):
                results.append(tag)
    return results
