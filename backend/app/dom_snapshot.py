from collections.abc import Iterable
from dataclasses import dataclass
import re

from bs4 import BeautifulSoup, NavigableString, Tag
from bs4.element import TemplateString

LANDMARK_TAGS = ("main", "article", "section", "header", "nav", "footer", "aside")
PRIMARY_LANDMARK_TAGS = ("main", "article")
HEADING_TAGS = ("h1", "h2", "h3", "h4", "h5", "h6")
NON_CONTENT_TAGS = frozenset({"script", "style", "noscript", "template", "head", "svg"})
STRIPPED_NON_CONTENT_TAGS = frozenset({"script", "style", "noscript", "template", "head"})
BOILERPLATE_TAGS = frozenset({"header", "nav", "footer", "aside"})
SPA_MOUNT_SHELL_IDS = ("root", "app", "__next", "__nuxt")
SPA_MOUNT_SHELL_ID_SET = frozenset(SPA_MOUNT_SHELL_IDS)
WORD_RE = re.compile(r"\b[\w'-]+\b")


@dataclass(frozen=True)
class HeadMetadata:
    title: str | None
    meta_description: str | None

    @property
    def has_title(self) -> bool:
        return bool(self.title)

    @property
    def has_meta_description(self) -> bool:
        return bool(self.meta_description)


@dataclass(frozen=True)
class DOMSnapshot:
    soup: BeautifulSoup
    head_metadata: HeadMetadata
    body_scope: Tag | BeautifulSoup
    landmarks: dict[str, int]
    primary_nodes: tuple[Tag, ...]
    boilerplate_nodes: tuple[Tag, ...]
    uses_primary_landmarks: bool
    total_word_count: int
    primary_word_count: int
    boilerplate_word_count: int
    primary_headings: tuple[tuple[int, str], ...]
    data_nosnippet_element_count: int = 0
    data_nosnippet_primary_word_count: int = 0
    iframe_count: int = 0
    primary_iframe_count: int = 0
    hydration_frameworks: tuple[str, ...] = ()
    hydration_markers: tuple[str, ...] = ()
    empty_spa_shell_ids: tuple[str, ...] = ()

    @property
    def primary_excluded_tags(self) -> frozenset[str]:
        if self.uses_primary_landmarks:
            return NON_CONTENT_TAGS
        return NON_CONTENT_TAGS | BOILERPLATE_TAGS

    @property
    def primary_heading_count(self) -> int:
        return len(self.primary_headings)

    @property
    def primary_h1_count(self) -> int:
        return sum(1 for level, _ in self.primary_headings if level == 1)

    def iter_primary_elements(self, names: str | Iterable[str]) -> list[Tag]:
        """Return visible elements matching `names` within the primary-content scope."""
        target_names = {names} if isinstance(names, str) else set(names)
        excluded_tags = self.primary_excluded_tags
        if "svg" in target_names:
            excluded_tags = excluded_tags - {"svg"}
        roots: Iterable[Tag | BeautifulSoup] = (
            self.primary_nodes if self.uses_primary_landmarks else (self.body_scope,)
        )
        results: list[Tag] = []
        for root in roots:
            for tag in root.find_all(names):
                if not is_excluded_node(tag, excluded_tags=excluded_tags):
                    results.append(tag)
        return results


def is_hidden_element(tag: Tag) -> bool:
    if tag.attrs is None:
        return True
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


def has_data_nosnippet(node: Tag | NavigableString) -> bool:
    if isinstance(node, Tag) and node.attrs is not None and node.has_attr("data-nosnippet"):
        return True
    for parent in node.parents:
        if isinstance(parent, Tag) and parent.attrs is not None and parent.has_attr("data-nosnippet"):
            return True
    return False


def count_data_nosnippet_words(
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
        if has_data_nosnippet(node):
            total += len(WORD_RE.findall(str(node)))
    return total


def _count_data_nosnippet_elements(scope: Tag | BeautifulSoup) -> int:
    count = 0
    if (
        isinstance(scope, Tag)
        and scope.attrs is not None
        and scope.has_attr("data-nosnippet")
        and not is_excluded_node(scope, excluded_tags=NON_CONTENT_TAGS)
    ):
        count += 1
    for tag in scope.find_all(True):
        if (
            tag.attrs is not None
            and tag.has_attr("data-nosnippet")
            and not is_excluded_node(tag, excluded_tags=NON_CONTENT_TAGS)
        ):
            count += 1
    return count


def _extract_head_metadata(soup: BeautifulSoup) -> HeadMetadata:
    head = soup.head
    if head is None:
        return HeadMetadata(title=None, meta_description=None)

    title_text: str | None = None
    for title in head.find_all("title"):
        text = title.get_text(" ", strip=True)
        if text:
            title_text = text
            break

    meta_description: str | None = None
    for meta in head.find_all("meta"):
        name = meta.get("name")
        if isinstance(name, str) and name.strip().lower() == "description":
            content = meta.get("content")
            if isinstance(content, str) and content.strip():
                meta_description = content.strip()
                break

    return HeadMetadata(title=title_text, meta_description=meta_description)


def _extract_hydration_signals(soup: BeautifulSoup) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Detect common framework hydration payloads before <script> nodes are stripped."""
    frameworks: list[str] = []
    markers: list[str] = []

    def _record(framework: str, marker: str) -> None:
        if framework not in frameworks:
            frameworks.append(framework)
        if marker not in markers:
            markers.append(marker)

    for script in soup.find_all("script"):
        if script.attrs is None:
            continue
        script_id = script.get("id")
        if isinstance(script_id, str):
            cleaned_id = script_id.strip()
            if cleaned_id == "__NEXT_DATA__":
                _record("nextjs", "__NEXT_DATA__")
            elif cleaned_id == "__NUXT_DATA__":
                _record("nuxt", "__NUXT_DATA__")

        script_type = script.get("type")
        if isinstance(script_type, str) and script_type.strip().lower() == "qwik/json":
            _record("qwik", "qwik/json")

        if script.has_attr("data-sveltekit-fetched"):
            _record("sveltekit", "data-sveltekit-fetched")

        body = script.string if isinstance(script.string, str) else script.get_text()
        if not body:
            continue
        if "self.__next_f" in body or "window.__next_f" in body:
            _record("nextjs", "self.__next_f")
        if "__NUXT__" in body:
            _record("nuxt", "__NUXT__")
        if "__remixContext" in body:
            _record("remix", "__remixContext")
        if "__sveltekit_" in body or "data-sveltekit-hydrate" in body:
            _record("sveltekit", "__sveltekit")

    if soup.find("astro-island") is not None:
        _record("astro", "astro-island")

    for tag in soup.find_all(True):
        if tag.attrs is None:
            continue
        if tag.has_attr("data-sveltekit-hydrate"):
            _record("sveltekit", "data-sveltekit-hydrate")
        if tag.has_attr("q:container"):
            _record("qwik", "q:container")

    return tuple(frameworks), tuple(markers)


def _find_empty_spa_shell_ids(body_scope: Tag | BeautifulSoup) -> tuple[str, ...]:
    """Identify common SPA mount containers (#root, #app, #__next, #__nuxt) with no visible words."""
    found: list[str] = []
    for tag in body_scope.find_all(True):
        if tag.attrs is None:
            continue
        raw_id = tag.get("id")
        if not isinstance(raw_id, str):
            continue
        cleaned_id = raw_id.strip()
        if cleaned_id not in SPA_MOUNT_SHELL_ID_SET:
            continue
        if is_excluded_node(tag, excluded_tags=NON_CONTENT_TAGS):
            continue
        if count_visible_words(tag, NON_CONTENT_TAGS) == 0 and cleaned_id not in found:
            found.append(cleaned_id)
    return tuple(found)


def _is_open_shadow_template(tag: Tag) -> bool:
    if tag.name != "template" or tag.attrs is None:
        return False
    mode = tag.get("shadowrootmode")
    return isinstance(mode, str) and mode.strip().lower() == "open"


def _strip_non_content_nodes(soup: BeautifulSoup) -> None:
    """Remove non-content and hidden elements in-place after metadata extraction."""
    for tag in list(soup.find_all(True)):
        if tag.decomposed or tag.attrs is None:
            continue
        if is_hidden_element(tag):
            tag.decompose()
            continue
        if _is_open_shadow_template(tag):
            for descendant in list(tag.descendants):
                if type(descendant) is TemplateString:
                    descendant.replace_with(NavigableString(str(descendant)))
            tag.unwrap()
            continue
        if tag.name in STRIPPED_NON_CONTENT_TAGS:
            tag.decompose()


def _top_level_tags(scope: Tag | BeautifulSoup, tag_names: Iterable[str]) -> list[Tag]:
    tag_set = frozenset(tag_names)
    matches = scope.find_all(tag_set)
    top_level: list[Tag] = []
    for node in matches:
        if any(
            isinstance(parent, Tag) and parent.name in tag_set
            for parent in node.parents
            if parent is not scope
        ):
            continue
        top_level.append(node)
    return top_level


def _is_descendant_of_any(node: Tag, ancestors: set[int]) -> bool:
    if not ancestors:
        return False
    return any(id(parent) in ancestors for parent in node.parents)


def build_dom_snapshot(raw_html: str) -> DOMSnapshot:
    """Parse HTML once into a normalized DOM snapshot with head metadata and scoped content."""
    soup = BeautifulSoup(raw_html or "", "html.parser")
    head_metadata = _extract_head_metadata(soup)
    hydration_frameworks, hydration_markers = _extract_hydration_signals(soup)
    _strip_non_content_nodes(soup)

    body_scope: Tag | BeautifulSoup = soup.body if soup.body is not None else soup
    empty_spa_shell_ids = _find_empty_spa_shell_ids(body_scope)

    landmarks = {tag: len(body_scope.find_all(tag)) for tag in LANDMARK_TAGS}
    primary_nodes = tuple(_top_level_tags(body_scope, PRIMARY_LANDMARK_TAGS))
    uses_primary_landmarks = len(primary_nodes) > 0

    primary_node_ids = {id(node) for node in primary_nodes}
    boilerplate_nodes = tuple(
        node
        for node in _top_level_tags(body_scope, BOILERPLATE_TAGS)
        if not (uses_primary_landmarks and _is_descendant_of_any(node, primary_node_ids))
    )

    total_word_count = count_visible_words(body_scope, NON_CONTENT_TAGS)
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
    boilerplate_word_count = max(0, total_word_count - primary_word_count)

    primary_excluded = (
        NON_CONTENT_TAGS if uses_primary_landmarks else (NON_CONTENT_TAGS | BOILERPLATE_TAGS)
    )
    heading_roots: Iterable[Tag | BeautifulSoup] = (
        primary_nodes if uses_primary_landmarks else (body_scope,)
    )
    primary_headings: list[tuple[int, str]] = []
    for root in heading_roots:
        for heading in root.find_all(HEADING_TAGS):
            if is_excluded_node(heading, excluded_tags=primary_excluded):
                continue
            text = get_visible_text(heading, primary_excluded)
            if not text:
                continue
            primary_headings.append((int(heading.name[1]), text))

    data_nosnippet_element_count = _count_data_nosnippet_elements(body_scope)
    if uses_primary_landmarks:
        data_nosnippet_primary_word_count = sum(
            count_data_nosnippet_words(node, NON_CONTENT_TAGS) for node in primary_nodes
        )
    else:
        data_nosnippet_primary_word_count = count_data_nosnippet_words(
            body_scope, NON_CONTENT_TAGS | BOILERPLATE_TAGS
        )
    data_nosnippet_primary_word_count = min(
        data_nosnippet_primary_word_count, primary_word_count
    )

    iframe_count = sum(
        1
        for tag in body_scope.find_all("iframe")
        if not is_excluded_node(tag, excluded_tags=NON_CONTENT_TAGS)
    )
    primary_iframe_count = sum(
        1
        for root in heading_roots
        for tag in root.find_all("iframe")
        if not is_excluded_node(tag, excluded_tags=primary_excluded)
    )

    return DOMSnapshot(
        soup=soup,
        head_metadata=head_metadata,
        body_scope=body_scope,
        landmarks=landmarks,
        primary_nodes=primary_nodes,
        boilerplate_nodes=boilerplate_nodes,
        uses_primary_landmarks=uses_primary_landmarks,
        total_word_count=total_word_count,
        primary_word_count=primary_word_count,
        boilerplate_word_count=boilerplate_word_count,
        primary_headings=tuple(primary_headings),
        data_nosnippet_element_count=data_nosnippet_element_count,
        data_nosnippet_primary_word_count=data_nosnippet_primary_word_count,
        iframe_count=iframe_count,
        primary_iframe_count=primary_iframe_count,
        hydration_frameworks=hydration_frameworks,
        hydration_markers=hydration_markers,
        empty_spa_shell_ids=empty_spa_shell_ids,
    )
