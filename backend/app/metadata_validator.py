"""Unified metadata normalization and entity graph validation.

Normalizes structured metadata extracted by ``extruct`` (JSON-LD, Microdata,
RDFa, OpenGraph, Dublin Core) alongside supplementary ``<meta>`` signals
(Twitter Cards and Google Scholar ``citation_*`` tags) into a common entity
graph representation and validates:

- Page-wide ``@id`` indexing and dangling/empty/cyclic ``@id`` reference detection
- Primary vs. nested entity separation so nested stubs cannot mask incomplete
  primary entities
- Required property completeness across all 14 tracked Schema.org key entities
- Cross-format URL and title/headline consistency checks
- Multi-format provenance signal aggregation for ``ProvenanceReport``
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Literal
from urllib.parse import urlsplit

from bs4 import BeautifulSoup
import soupsieve

from .models import (
    EntityCheck,
    PaywallSelectorCheck,
    SameAsLink,
    SchemaReport,
    TopicEntity,
    ValidationFinding,
)
from .provenance import (
    _build_merged_id_maps,
    _is_non_stub_node,
    _is_valid_grounding_ref,
    _lookup_id_nodes_in_index,
    _node_has_author_grounding,
    classify_same_as_url,
    normalize_http_url,
    normalize_url_for_comparison,
    parse_iso_date,
)

KEY_ENTITIES = (
    "Organization",
    "WebSite",
    "Article",
    "NewsArticle",
    "TechArticle",
    "BlogPosting",
    "ScholarlyArticle",
    "Product",
    "FAQPage",
    "HowTo",
    "Person",
    "SoftwareApplication",
    "Dataset",
    "BreadcrumbList",
    "ImageObject",
    "VideoObject",
    "AudioObject",
    "MediaObject",
    "LocalBusiness",
    "Event",
    "Course",
    "ClaimReview",
    "Recipe",
    "QAPage",
    "WebApplication",
    "NewsMediaOrganization",
    "Review",
    "WebPage",
    "ProfilePage",
    "ItemList",
)

ENTITY_REQUIRED_PROPERTIES: dict[str, tuple[str, ...]] = {
    "Organization": ("name", "url"),
    "WebSite": ("name", "url"),
    "Article": ("headline", "author", "datePublished"),
    "NewsArticle": ("headline", "author", "datePublished"),
    "TechArticle": ("headline", "author", "datePublished"),
    "BlogPosting": ("headline", "author", "datePublished"),
    "ScholarlyArticle": ("headline", "author", "datePublished"),
    "Product": ("name", "offers"),
    "FAQPage": ("mainEntity",),
    "HowTo": ("name", "step"),
    "Person": ("name",),
    "SoftwareApplication": ("name", "applicationCategory"),
    "Dataset": ("name", "description"),
    "BreadcrumbList": ("itemListElement",),
    "ImageObject": ("contentUrl",),
    "VideoObject": ("name", "contentUrl"),
    "AudioObject": ("name", "contentUrl"),
    "MediaObject": ("contentUrl",),
    "LocalBusiness": ("name", "address"),
    "Event": ("name", "startDate", "location"),
    "Course": ("name", "description"),
    "ClaimReview": ("claimReviewed", "reviewRating"),
    "Recipe": ("name", "recipeIngredient", "recipeInstructions"),
    "QAPage": ("mainEntity",),
    "WebApplication": ("name", "applicationCategory"),
    "NewsMediaOrganization": ("name", "url"),
    "Review": ("itemReviewed", "reviewRating"),
    "WebPage": ("name",),
    "ProfilePage": ("mainEntity",),
    "ItemList": ("itemListElement",),
}

SCHEMA_SUBTYPE_PARENTS: dict[str, str] = {
    # Article hierarchy
    "NewsArticle": "Article",
    "TechArticle": "Article",
    "BlogPosting": "Article",
    "ScholarlyArticle": "Article",
    "SocialMediaPosting": "Article",
    "LiveBlogPosting": "BlogPosting",
    "Report": "Article",
    "SatiricalArticle": "Article",
    "AdvertiserContentArticle": "Article",
    "AnalysisNewsArticle": "NewsArticle",
    "OpinionNewsArticle": "NewsArticle",
    "ReportageNewsArticle": "NewsArticle",
    "ReviewNewsArticle": "NewsArticle",
    "MedicalScholarlyArticle": "ScholarlyArticle",
    # Organization hierarchy
    "NewsMediaOrganization": "Organization",
    "Corporation": "Organization",
    "EducationalOrganization": "Organization",
    "CollegeOrUniversity": "EducationalOrganization",
    "School": "EducationalOrganization",
    "GovernmentOrganization": "Organization",
    "NGO": "Organization",
    "SportsOrganization": "Organization",
    "MedicalOrganization": "Organization",
    "FundingScheme": "Organization",
    "OnlineBusiness": "Organization",
    "OnlineStore": "OnlineBusiness",
    # LocalBusiness hierarchy
    "FoodEstablishment": "LocalBusiness",
    "Restaurant": "FoodEstablishment",
    "Bakery": "FoodEstablishment",
    "BarOrPub": "FoodEstablishment",
    "CafeOrCoffeeShop": "FoodEstablishment",
    "FastFoodRestaurant": "FoodEstablishment",
    "Store": "LocalBusiness",
    "AutoDealer": "Store",
    "BookStore": "Store",
    "ClothingStore": "Store",
    "ElectronicsStore": "Store",
    "GroceryStore": "Store",
    "HardwareStore": "Store",
    "HomeGoodsStore": "Store",
    "JewelryStore": "Store",
    "ShoeStore": "Store",
    "SportingGoodsStore": "Store",
    "LodgingBusiness": "LocalBusiness",
    "Hotel": "LodgingBusiness",
    "Motel": "LodgingBusiness",
    "Resort": "LodgingBusiness",
    "MedicalBusiness": "LocalBusiness",
    "Dentist": "MedicalBusiness",
    "Hospital": "MedicalBusiness",
    "Pharmacy": "MedicalBusiness",
    "Physician": "MedicalBusiness",
    "AutomotiveBusiness": "LocalBusiness",
    "AutoRepair": "AutomotiveBusiness",
    "FinancialService": "LocalBusiness",
    "AccountingService": "FinancialService",
    "BankOrCreditUnion": "FinancialService",
    "InsuranceAgency": "FinancialService",
    "HealthAndBeautyBusiness": "LocalBusiness",
    "BeautySalon": "HealthAndBeautyBusiness",
    "DaySpa": "HealthAndBeautyBusiness",
    "HairSalon": "HealthAndBeautyBusiness",
    "HomeAndConstructionBusiness": "LocalBusiness",
    "Electrician": "HomeAndConstructionBusiness",
    "HVACBusiness": "HomeAndConstructionBusiness",
    "Plumber": "HomeAndConstructionBusiness",
    "LegalService": "LocalBusiness",
    "Attorney": "LegalService",
    "RealEstateAgent": "LocalBusiness",
    "SportsActivityLocation": "LocalBusiness",
    "ExerciseGym": "SportsActivityLocation",
    "EntertainmentBusiness": "LocalBusiness",
    "MovieTheater": "EntertainmentBusiness",
    "Library": "LocalBusiness",
    "ProfessionalService": "LocalBusiness",
    "TravelAgency": "LocalBusiness",
    "VeterinaryCare": "LocalBusiness",
    # SoftwareApplication hierarchy
    "WebApplication": "SoftwareApplication",
    "MobileApplication": "SoftwareApplication",
    "VideoGame": "SoftwareApplication",
    # Event hierarchy
    "BusinessEvent": "Event",
    "ChildrensEvent": "Event",
    "ComedyEvent": "Event",
    "CourseInstance": "Event",
    "DanceEvent": "Event",
    "DeliveryEvent": "Event",
    "EducationEvent": "Event",
    "ExhibitionEvent": "Event",
    "Festival": "Event",
    "FoodEvent": "Event",
    "Hackathon": "Event",
    "LiteraryEvent": "Event",
    "MusicEvent": "Event",
    "PublicationEvent": "Event",
    "SaleEvent": "Event",
    "ScreeningEvent": "Event",
    "SocialEvent": "Event",
    "SportsEvent": "Event",
    "TheaterEvent": "Event",
    "VisualArtsEvent": "Event",
    # Product hierarchy
    "IndividualProduct": "Product",
    "ProductCollection": "Product",
    "ProductGroup": "Product",
    "ProductModel": "Product",
    "SomeProducts": "Product",
    "Vehicle": "Product",
    "Car": "Vehicle",
    # WebPage hierarchy
    "AboutPage": "WebPage",
    "CheckoutPage": "WebPage",
    "CollectionPage": "WebPage",
    "ContactPage": "WebPage",
    "ItemPage": "WebPage",
    "MedicalWebPage": "WebPage",
    "SearchResultsPage": "WebPage",
    "RealEstateListing": "WebPage",
    "FAQPage": "WebPage",
    "QAPage": "WebPage",
    "ProfilePage": "WebPage",
    # Review hierarchy
    "ClaimReview": "Review",
    "CriticReview": "Review",
    "EmployerReview": "Review",
    "MediaReview": "Review",
    "Recommendation": "Review",
    "UserReview": "Review",
    # MediaObject hierarchy
    "ImageObject": "MediaObject",
    "VideoObject": "MediaObject",
    "AudioObject": "MediaObject",
    "Barcode": "ImageObject",
    "DataDownload": "MediaObject",
    "MusicVideoObject": "VideoObject",
    "3DModel": "MediaObject",
    # ItemList / HowTo hierarchies
    "BreadcrumbList": "ItemList",
    "OfferCatalog": "ItemList",
    "Recipe": "HowTo",
}

BASELINE_THING_PROPERTIES: tuple[str, ...] = ("name", "headline", "url")
_JSONLD_METADATA_KEYS = frozenset({"@id", "@type", "@context", "@graph"})
_VALID_SCHEMA_TYPE_RE = re.compile(r"^[A-Z0-9][A-Za-z0-9]*$")

MEDIA_ENTITY_TYPES = frozenset({"ImageObject", "VideoObject", "AudioObject", "MediaObject"})
_MEDIA_ATTRIBUTION_FIELDS = (
    "creditText",
    "copyrightNotice",
    "license",
    "acquireLicensePage",
    "copyrightHolder",
)

ENTITY_LINK_FIELDS = ("@id", "sameAs", "publisher", "author")

SITE_WIDE_BOILERPLATE_TYPES = frozenset({"WebSite", "Organization", "BreadcrumbList", "WebPage"})
_TOPIC_RELATION_FIELDS: tuple[Literal["about", "mentions", "knowsAbout"], ...] = (
    "about",
    "mentions",
    "knowsAbout",
)

_SITE_LEVEL_URL_EXEMPT_TYPES = frozenset(
    {
        "WebSite",
        "Organization",
        "NewsMediaOrganization",
        "Person",
        "BreadcrumbList",
    }
)

_MAIN_ENTITY_FIELDS = frozenset({"mainEntity", "mainEntityOfPage"})
_TITLE_NORM_RE = re.compile(r"[^\w\s]")
_SLASH_DATE_RE = re.compile(r"^(\d{4})/(\d{1,2})/(\d{1,2})$")

_CITATION_AUTHOR_KEYS = frozenset(
    {"citation_author", "dc.creator", "dcterms.creator", "dc.contributor"}
)
_CITATION_PUBLISHER_KEYS = frozenset(
    {
        "citation_publisher",
        "dc.publisher",
        "dcterms.publisher",
        "citation_journal_title",
        "citation_conference_title",
    }
)
_CITATION_PUBLISHED_DATE_KEYS = (
    "citation_publication_date",
    "citation_date",
    "citation_online_date",
    "dc.date.issued",
    "dcterms.issued",
    "dc.issued",
    "dcterms.created",
    "dc.date",
)
_CITATION_MODIFIED_DATE_KEYS = (
    "dcterms.modified",
    "dc.date.modified",
)

_FORMAT_ORDER = (
    "json-ld",
    "microdata",
    "rdfa",
    "opengraph",
    "twitter-cards",
    "dublincore",
    "citation",
)


@dataclass
class NormalizedEntity:
    """Common entity representation shared across JSON-LD, Microdata, and RDFa."""

    node: dict[str, object]
    is_primary: bool
    source_format: Literal["json-ld", "microdata", "rdfa"]
    entity_id: str | None = None


@dataclass
class NormalizedMetadataGraph:
    """Unified graph combining all normalized entities and meta-tag formats."""

    entities: list[NormalizedEntity] = field(default_factory=list)
    id_index: dict[str, list[dict[str, object]]] = field(default_factory=dict)
    detected_formats: set[str] = field(default_factory=set)
    opengraph: dict[str, str] = field(default_factory=dict)
    twitter_cards: dict[str, str] = field(default_factory=dict)
    dublin_core: dict[str, list[str]] = field(default_factory=dict)
    scholarly_citation: dict[str, list[str]] = field(default_factory=dict)
    og_authors: list[str] = field(default_factory=list)
    og_publishers: list[str] = field(default_factory=list)
    og_published_date: str | None = None
    og_modified_date: str | None = None
    dc_authors: list[str] = field(default_factory=list)
    dc_publishers: list[str] = field(default_factory=list)
    dc_published_date: str | None = None
    dc_modified_date: str | None = None
    twitter_authors: list[str] = field(default_factory=list)
    twitter_publishers: list[str] = field(default_factory=list)
    citation_authors: list[str] = field(default_factory=list)
    citation_publishers: list[str] = field(default_factory=list)


@dataclass
class ExtractedMetadata:
    """Validated metadata output consumed by auditor and provenance modules."""

    schema_report: SchemaReport
    detected_formats: list[str] = field(default_factory=list)
    opengraph: dict[str, str] = field(default_factory=dict)
    twitter_cards: dict[str, str] = field(default_factory=dict)
    dublin_core: dict[str, list[str]] = field(default_factory=dict)
    scholarly_citation: dict[str, list[str]] = field(default_factory=dict)
    # Provenance signals extracted from non-JSON-LD formats
    structured_authors: list[str] = field(default_factory=list)
    structured_grounded_authors: list[str] = field(default_factory=list)
    structured_author_profile_urls: list[str] = field(default_factory=list)
    structured_publishers: list[str] = field(default_factory=list)
    structured_published_date: str | None = None
    structured_modified_date: str | None = None
    structured_same_as: list[str] = field(default_factory=list)
    structured_entity_ids: list[str] = field(default_factory=list)
    structured_license_urls: list[str] = field(default_factory=list)
    structured_acquire_license_urls: list[str] = field(default_factory=list)
    structured_credit_texts: list[str] = field(default_factory=list)
    structured_copyright_notices: list[str] = field(default_factory=list)
    structured_transcripts: list[str] = field(default_factory=list)
    structured_digital_source_types: list[str] = field(default_factory=list)
    primary_media_entities_missing_attribution: list[str] = field(default_factory=list)
    meta_authors: list[str] = field(default_factory=list)
    meta_publishers: list[str] = field(default_factory=list)
    meta_published_date: str | None = None
    meta_modified_date: str | None = None
    graph: NormalizedMetadataGraph | None = None


def append_unique(items: list[str], value: str) -> None:
    cleaned = value.strip()
    if cleaned and cleaned not in items:
        items.append(cleaned)


def is_schema_org_url(value: str) -> bool:
    candidate = value.strip()
    if not candidate:
        return False
    parts = urlsplit(candidate)
    valid_scheme = parts.scheme.lower() in ("http", "https") or (
        parts.scheme == "" and candidate.startswith("//")
    )
    return valid_scheme and parts.netloc.lower() in ("schema.org", "www.schema.org")


def has_valid_schema_context(context: object) -> bool:
    if isinstance(context, str):
        return is_schema_org_url(context)
    if isinstance(context, list):
        return any(has_valid_schema_context(item) for item in context)
    if isinstance(context, dict):
        vocab = context.get("@vocab")
        if isinstance(vocab, str) and is_schema_org_url(vocab):
            return True
        for val in context.values():
            if isinstance(val, str) and is_schema_org_url(val):
                return True
            if isinstance(val, dict):
                nested_id = val.get("@id")
                if isinstance(nested_id, str) and is_schema_org_url(nested_id):
                    return True
    return False


def block_has_valid_context(data: object) -> bool:
    if isinstance(data, dict):
        return has_valid_schema_context(data.get("@context"))
    if isinstance(data, list):
        return bool(data) and all(
            isinstance(item, dict) and has_valid_schema_context(item.get("@context"))
            for item in data
        )
    return False


def normalize_schema_term(raw: str) -> str:
    cleaned = raw.strip()
    if not cleaned:
        return ""
    if is_schema_org_url(cleaned):
        path = urlsplit(cleaned).path.strip("/")
        return path.rsplit("/", 1)[-1] if path else ""
    if ":" in cleaned:
        prefix, local = cleaned.split(":", 1)
        if prefix.lower() == "schema" and local:
            return local.strip()
    return cleaned


def node_types(node: Mapping[str, object]) -> list[str]:
    item_type = node.get("@type")
    raw_types: list[str] = []
    if isinstance(item_type, str):
        raw_types = [item_type]
    elif isinstance(item_type, list):
        raw_types = [item for item in item_type if isinstance(item, str)]
    result: list[str] = []
    for raw in raw_types:
        normalized = normalize_schema_term(raw)
        if normalized and normalized not in result:
            result.append(normalized)
    return result


def parse_metadata_date(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    cleaned = value.strip()
    if not cleaned:
        return None
    parsed = parse_iso_date(cleaned)
    if parsed:
        return parsed
    match = _SLASH_DATE_RE.match(cleaned)
    if match:
        year, month, day = match.groups()
        iso_candidate = f"{year}-{int(month):02d}-{int(day):02d}"
        return parse_iso_date(iso_candidate)
    return None


def _is_blank_node_id(value: str | None) -> bool:
    return bool(value and value.strip().startswith("_:"))


def _has_concrete_value(value: object) -> bool:
    """Check whether a value is non-empty without dereferencing @id targets."""
    if value is None:
        return False
    if isinstance(value, str):
        return bool(value.strip())
    if isinstance(value, list):
        return any(_has_concrete_value(item) for item in value)
    if isinstance(value, dict):
        return len(value) > 0
    return True


def resolve_schema_rule_type(entity_type: str) -> str:
    """Resolve a Schema.org type to its nearest supported rule type, or 'Thing'."""
    current = entity_type
    visited: set[str] = set()
    while current and current not in visited:
        if current in ENTITY_REQUIRED_PROPERTIES:
            return current
        visited.add(current)
        parent = SCHEMA_SUBTYPE_PARENTS.get(current)
        if not parent:
            break
        current = parent
    return "Thing"


def is_schema_subtype_of(entity_type: str, ancestor: str) -> bool:
    """Return True if entity_type equals ancestor or inherits from it via SCHEMA_SUBTYPE_PARENTS."""
    current = entity_type
    visited: set[str] = set()
    while current and current not in visited:
        if current == ancestor:
            return True
        visited.add(current)
        parent = SCHEMA_SUBTYPE_PARENTS.get(current)
        if not parent:
            break
        current = parent
    return False


@dataclass(frozen=True)
class NestedBranchSpec:
    """One valid shape for a nested child entity inside a parent property."""

    allowed_types: frozenset[str]
    required_fields: tuple[tuple[str, ...], ...] = ()
    nested_subfields: tuple[tuple[tuple[str, ...], str, str], ...] = ()


@dataclass(frozen=True)
class NestedPropertyRule:
    """Declarative nested validation rule for a compound entity property."""

    property_name: str
    branches: tuple[NestedBranchSpec, ...]
    optional: bool = False
    require_all_matching: bool = False
    fallback_missing_path: str = ""


COMPOUND_ENTITY_RULES: dict[str, tuple[NestedPropertyRule, ...]] = {
    "FAQPage": (
        NestedPropertyRule(
            property_name="mainEntity",
            branches=(
                NestedBranchSpec(
                    allowed_types=frozenset({"Question"}),
                    required_fields=(("name",),),
                    nested_subfields=(
                        (("acceptedAnswer",), "text", "mainEntity.acceptedAnswer.text"),
                    ),
                ),
            ),
            fallback_missing_path="mainEntity.Question",
        ),
    ),
    "QAPage": (
        NestedPropertyRule(
            property_name="mainEntity",
            branches=(
                NestedBranchSpec(
                    allowed_types=frozenset({"Question"}),
                    required_fields=(("name",),),
                    nested_subfields=(
                        (
                            ("acceptedAnswer", "suggestedAnswer"),
                            "text",
                            "mainEntity.acceptedAnswer.text",
                        ),
                    ),
                ),
            ),
            fallback_missing_path="mainEntity.Question",
        ),
    ),
    "Product": (
        NestedPropertyRule(
            property_name="offers",
            branches=(
                NestedBranchSpec(
                    allowed_types=frozenset({"Offer"}),
                    required_fields=(("price",), ("priceCurrency",)),
                ),
                NestedBranchSpec(
                    allowed_types=frozenset({"AggregateOffer"}),
                    required_fields=(("lowPrice",), ("priceCurrency",)),
                ),
            ),
            fallback_missing_path="offers.Offer",
        ),
        NestedPropertyRule(
            property_name="aggregateRating",
            branches=(
                NestedBranchSpec(
                    allowed_types=frozenset({"AggregateRating"}),
                    required_fields=(("ratingValue",), ("reviewCount", "ratingCount")),
                ),
            ),
            optional=True,
            fallback_missing_path="aggregateRating.ratingValue",
        ),
    ),
    "HowTo": (
        NestedPropertyRule(
            property_name="step",
            branches=(
                NestedBranchSpec(
                    allowed_types=frozenset({"HowToStep"}),
                    required_fields=(("text",),),
                ),
                NestedBranchSpec(
                    allowed_types=frozenset({"HowToSection"}),
                    required_fields=(("itemListElement",),),
                ),
            ),
            fallback_missing_path="step.HowToStep",
        ),
    ),
    "BreadcrumbList": (
        NestedPropertyRule(
            property_name="itemListElement",
            branches=(
                NestedBranchSpec(
                    allowed_types=frozenset({"ListItem"}),
                    required_fields=(("position",), ("name", "item")),
                ),
            ),
            require_all_matching=True,
            fallback_missing_path="itemListElement.ListItem",
        ),
    ),
}


def _is_id_only_ref(value: object) -> str | None:
    """Return the referenced @id string if value is a dict with only @id/metadata keys (or empty other keys)."""
    if not isinstance(value, dict):
        return None
    raw_id = value.get("@id")
    if not isinstance(raw_id, str) or not raw_id.strip():
        return None
    for key, val in value.items():
        if key in _JSONLD_METADATA_KEYS:
            continue
        if _has_concrete_value(val):
            return None
    return raw_id.strip()


def index_entity_ids(
    blocks: Iterable[object],
    base_url: str = "",
) -> dict[str, list[dict[str, object]]]:
    """Index all @id definitions across every parsed block and @graph array."""
    id_index: dict[str, list[dict[str, object]]] = {}

    def _visit(value: object) -> None:
        if isinstance(value, dict):
            raw_id = value.get("@id")
            if isinstance(raw_id, str) and raw_id.strip():
                cleaned_id = raw_id.strip()
                id_index.setdefault(cleaned_id, []).append(value)
                if base_url and not _is_blank_node_id(cleaned_id):
                    resolved = normalize_http_url(cleaned_id, base_url=base_url)
                    if resolved and resolved != cleaned_id:
                        id_index.setdefault(resolved, []).append(value)
            for child in value.values():
                _visit(child)
        elif isinstance(value, list):
            for child in value:
                _visit(child)

    for block in blocks:
        _visit(block)
    return id_index


def _lookup_id_targets(
    ref_id: str,
    id_index: Mapping[str, list[dict[str, object]]],
    base_url: str = "",
) -> list[dict[str, object]]:
    targets = list(id_index.get(ref_id, ()))
    if not targets and base_url and not _is_blank_node_id(ref_id):
        resolved = normalize_http_url(ref_id, base_url=base_url)
        if resolved:
            targets = list(id_index.get(resolved, ()))
    return targets


def _node_defines_properties_beyond_id(
    node: Mapping[str, object],
    id_index: Mapping[str, list[dict[str, object]]],
    *,
    base_url: str = "",
    visited_ids: frozenset[str] = frozenset(),
) -> bool:
    for key, val in node.items():
        if key in _JSONLD_METADATA_KEYS:
            continue
        if _validate_property_value(
            val,
            id_index,
            base_url=base_url,
            visited_ids=visited_ids,
        )[0]:
            return True
    return False


def _resolve_id_reference(
    ref_id: str,
    id_index: Mapping[str, list[dict[str, object]]],
    *,
    base_url: str = "",
    visited_ids: frozenset[str] = frozenset(),
) -> tuple[bool, Literal["ok", "unresolved", "empty", "cyclic"]]:
    if ref_id in visited_ids:
        return False, "cyclic"
    targets = _lookup_id_targets(ref_id, id_index, base_url=base_url)
    if not targets:
        return False, "unresolved"

    next_visited = visited_ids | {ref_id}
    saw_non_stub = False
    saw_cycle = False
    for target in targets:
        non_meta_keys = [k for k in target.keys() if k not in _JSONLD_METADATA_KEYS]
        if not non_meta_keys:
            continue
        saw_non_stub = True
        if _node_defines_properties_beyond_id(
            target,
            id_index,
            base_url=base_url,
            visited_ids=next_visited,
        ):
            return True, "ok"
        for key in non_meta_keys:
            val = target.get(key)
            nested_ref = _is_id_only_ref(val)
            if nested_ref and nested_ref in next_visited:
                saw_cycle = True

    if saw_cycle:
        return False, "cyclic"
    if not saw_non_stub:
        return False, "unresolved"
    return False, "empty"


def _validate_property_value(
    value: object,
    id_index: Mapping[str, list[dict[str, object]]],
    *,
    base_url: str = "",
    visited_ids: frozenset[str] = frozenset(),
    dangling_refs: list[tuple[str, str]] | None = None,
) -> tuple[bool, bool]:
    """Validate whether a property value is populated, resolving @id-only targets.

    Returns ``(is_populated, had_dangling_ref)``.
    """
    if value is None:
        return False, False
    if isinstance(value, str):
        return bool(value.strip()), False
    if isinstance(value, dict):
        ref_id = _is_id_only_ref(value)
        if ref_id is not None:
            resolved, status = _resolve_id_reference(
                ref_id,
                id_index,
                base_url=base_url,
                visited_ids=visited_ids,
            )
            if not resolved:
                if dangling_refs is not None:
                    dangling_refs.append((ref_id, status))
                return False, True
            return True, False
        return any(
            _validate_property_value(
                child,
                id_index,
                base_url=base_url,
                visited_ids=visited_ids,
            )[0]
            for key, child in value.items()
            if key not in _JSONLD_METADATA_KEYS
        ), False
    if isinstance(value, list):
        if not value:
            return False, False
        any_valid = False
        any_dangling = False
        for item in value:
            valid, dangling = _validate_property_value(
                item,
                id_index,
                base_url=base_url,
                visited_ids=visited_ids,
                dangling_refs=dangling_refs,
            )
            if valid:
                any_valid = True
            if dangling:
                any_dangling = True
        return any_valid, any_dangling
    return True, False


def _resolve_node_candidates(
    value: object,
    id_index: Mapping[str, list[dict[str, object]]],
    *,
    base_url: str = "",
    visited_ids: frozenset[str] = frozenset(),
) -> list[tuple[dict[str, object], frozenset[str]]]:
    """Expand a property value (inline dict, list, or @id ref) into concrete node dicts with cycle guards."""
    if value is None:
        return []
    if isinstance(value, list):
        results: list[tuple[dict[str, object], frozenset[str]]] = []
        for item in value:
            results.extend(
                _resolve_node_candidates(
                    item,
                    id_index,
                    base_url=base_url,
                    visited_ids=visited_ids,
                )
            )
        return results
    if isinstance(value, dict):
        ref_id = _is_id_only_ref(value)
        if ref_id is not None:
            if ref_id in visited_ids:
                return []
            next_visited = visited_ids | {ref_id}
            targets = _lookup_id_targets(ref_id, id_index, base_url=base_url)
            resolved_nodes: list[tuple[dict[str, object], frozenset[str]]] = []
            for target in targets:
                if any(k not in _JSONLD_METADATA_KEYS for k in target.keys()):
                    resolved_nodes.append((target, next_visited))
            return resolved_nodes
        own_id = value.get("@id")
        next_visited = (
            visited_ids | {own_id.strip()}
            if isinstance(own_id, str) and own_id.strip()
            else visited_ids
        )
        return [(value, next_visited)]
    return []


def _evaluate_nested_branch(
    candidate: Mapping[str, object],
    branch: NestedBranchSpec,
    property_name: str,
    id_index: Mapping[str, list[dict[str, object]]],
    *,
    base_url: str = "",
    visited_ids: frozenset[str] = frozenset(),
) -> list[str]:
    """Return missing dotted property paths for a candidate against a NestedBranchSpec."""
    missing: list[str] = []
    for field_alts in branch.required_fields:
        satisfied = any(
            _validate_property_value(
                candidate.get(field_name),
                id_index,
                base_url=base_url,
                visited_ids=visited_ids,
            )[0]
            for field_name in field_alts
        )
        if not satisfied:
            missing.append(f"{property_name}.{'|'.join(field_alts)}")

    for sub_prop_alts, required_child_field, missing_label in branch.nested_subfields:
        sub_satisfied = False
        for sub_prop in sub_prop_alts:
            sub_candidates = _resolve_node_candidates(
                candidate.get(sub_prop),
                id_index,
                base_url=base_url,
                visited_ids=visited_ids,
            )
            for sub_node, sub_visited in sub_candidates:
                if _validate_property_value(
                    sub_node.get(required_child_field),
                    id_index,
                    base_url=base_url,
                    visited_ids=sub_visited,
                )[0]:
                    sub_satisfied = True
                    break
            if sub_satisfied:
                break
        if not sub_satisfied:
            missing.append(missing_label)

    return missing


def _validate_nested_rule(
    node: Mapping[str, object],
    rule: NestedPropertyRule,
    id_index: Mapping[str, list[dict[str, object]]],
    *,
    base_url: str = "",
    visited_ids: frozenset[str] = frozenset(),
) -> list[str]:
    """Evaluate a declarative NestedPropertyRule on a compound entity node."""
    raw_value = node.get(rule.property_name)
    if raw_value is None:
        return []

    candidates = _resolve_node_candidates(
        raw_value,
        id_index,
        base_url=base_url,
        visited_ids=visited_ids,
    )
    if not candidates:
        return [rule.fallback_missing_path] if rule.fallback_missing_path else []

    matched_evaluations: list[list[str]] = []
    for cand_node, cand_visited in candidates:
        cand_types = set(node_types(cand_node))
        matching_branches = [
            branch for branch in rule.branches if cand_types & branch.allowed_types
        ]
        if not matching_branches:
            continue
        best_branch_missing: list[str] | None = None
        for branch in matching_branches:
            branch_missing = _evaluate_nested_branch(
                cand_node,
                branch,
                rule.property_name,
                id_index,
                base_url=base_url,
                visited_ids=cand_visited,
            )
            if best_branch_missing is None or len(branch_missing) < len(best_branch_missing):
                best_branch_missing = branch_missing
        if best_branch_missing is not None:
            matched_evaluations.append(best_branch_missing)

    if not matched_evaluations:
        return [rule.fallback_missing_path] if rule.fallback_missing_path else []

    if rule.require_all_matching:
        aggregated: list[str] = []
        for eval_missing in matched_evaluations:
            for path in eval_missing:
                if path not in aggregated:
                    aggregated.append(path)
        return aggregated

    if any(len(eval_missing) == 0 for eval_missing in matched_evaluations):
        return []

    return min(matched_evaluations, key=len)


def _is_valid_iso_date_value(value: object) -> bool:
    """Validate that a datePublished value contains at least one valid ISO 8601 date string."""
    if isinstance(value, str):
        return parse_iso_date(value) is not None
    if isinstance(value, list):
        return any(isinstance(item, str) and parse_iso_date(item) is not None for item in value)
    return False


def _add_prop_value(target: dict[str, object], prop_name: str, value: object) -> None:
    if value is None:
        return
    if isinstance(value, str) and not value.strip():
        return
    if prop_name not in target:
        target[prop_name] = value
    else:
        existing = target[prop_name]
        if isinstance(existing, list):
            existing.append(value)
        else:
            target[prop_name] = [existing, value]


def normalize_jsonld_blocks(
    parsed_blocks: list[object],
    base_url: str = "",
) -> list[NormalizedEntity]:
    """Normalize JSON-LD blocks into ``NormalizedEntity`` entries with primacy."""
    referenced_as_sub: set[str] = set()
    main_entity_target_ids: set[str] = set()

    def _collect_refs(value: object, *, via_main_entity: bool = False) -> None:
        if isinstance(value, dict):
            ref_id = _is_id_only_ref(value)
            if ref_id is not None:
                if via_main_entity:
                    main_entity_target_ids.add(ref_id)
                else:
                    referenced_as_sub.add(ref_id)
                if base_url and not _is_blank_node_id(ref_id):
                    resolved = normalize_http_url(ref_id, base_url=base_url)
                    if resolved:
                        if via_main_entity:
                            main_entity_target_ids.add(resolved)
                        else:
                            referenced_as_sub.add(resolved)
                return
            for key, child in value.items():
                if key == "@context":
                    continue
                if key == "@graph":
                    _collect_refs(child, via_main_entity=False)
                else:
                    _collect_refs(child, via_main_entity=(key in _MAIN_ENTITY_FIELDS))
        elif isinstance(value, list):
            for item in value:
                _collect_refs(item, via_main_entity=via_main_entity)

    for block in parsed_blocks:
        _collect_refs(block)

    def _node_matches_id_set(node: Mapping[str, object], id_set: set[str]) -> bool:
        raw_id = node.get("@id")
        if not isinstance(raw_id, str) or not raw_id.strip():
            return False
        cleaned = raw_id.strip()
        if cleaned in id_set:
            return True
        if base_url and not _is_blank_node_id(cleaned):
            resolved = normalize_http_url(cleaned, base_url=base_url)
            if resolved and resolved in id_set:
                return True
        return False

    results: list[NormalizedEntity] = []

    def _walk(value: object, *, is_primary: bool) -> None:
        if isinstance(value, dict):
            if "@graph" in value and not node_types(value):
                graph = value.get("@graph")
                if isinstance(graph, list):
                    graph_dicts = [item for item in graph if isinstance(item, dict)]
                    any_unreferenced = any(
                        _node_matches_id_set(item, main_entity_target_ids)
                        or not _node_matches_id_set(item, referenced_as_sub)
                        for item in graph_dicts
                    )
                    for item in graph_dicts:
                        if _node_matches_id_set(item, main_entity_target_ids):
                            item_primary = True
                        elif not any_unreferenced:
                            item_primary = True
                        else:
                            item_primary = not _node_matches_id_set(item, referenced_as_sub)
                        _walk(item, is_primary=item_primary)
                elif isinstance(graph, dict):
                    _walk(graph, is_primary=True)
                for key, child in value.items():
                    if key not in ("@graph", "@context"):
                        _walk(child, is_primary=False)
                return

            own_id = value.get("@id")
            own_id_str = (
                own_id.strip()
                if isinstance(own_id, str) and own_id.strip() and not _is_blank_node_id(own_id)
                else None
            )
            results.append(
                NormalizedEntity(
                    node=value,
                    is_primary=is_primary,
                    source_format="json-ld",
                    entity_id=own_id_str,
                )
            )
            for key, child in value.items():
                if key == "@context":
                    continue
                if key == "@graph" and isinstance(child, list):
                    for item in child:
                        if isinstance(item, dict):
                            item_primary = (
                                _node_matches_id_set(item, main_entity_target_ids)
                                or not _node_matches_id_set(item, referenced_as_sub)
                            )
                            _walk(item, is_primary=item_primary)
                elif key in _MAIN_ENTITY_FIELDS:
                    _walk(child, is_primary=True)
                else:
                    _walk(child, is_primary=False)
        elif isinstance(value, list):
            for item in value:
                _walk(item, is_primary=is_primary)

    for block in parsed_blocks:
        if isinstance(block, list):
            block_dicts = [item for item in block if isinstance(item, dict)]
            any_unreferenced = any(
                _node_matches_id_set(item, main_entity_target_ids)
                or not _node_matches_id_set(item, referenced_as_sub)
                for item in block_dicts
            )
            for item in block_dicts:
                if _node_matches_id_set(item, main_entity_target_ids):
                    item_primary = True
                elif not any_unreferenced:
                    item_primary = True
                else:
                    item_primary = not _node_matches_id_set(item, referenced_as_sub)
                _walk(item, is_primary=item_primary)
        elif isinstance(block, dict):
            _walk(block, is_primary=True)

    return results


def _normalize_microdata_node(
    raw_item: object,
    base_url: str = "",
) -> dict[str, object] | None:
    if not isinstance(raw_item, dict):
        return None
    raw_type = raw_item.get("type")
    raw_types: list[str] = []
    if isinstance(raw_type, str):
        raw_types = raw_type.split()
    elif isinstance(raw_type, list):
        for entry in raw_type:
            if isinstance(entry, str):
                raw_types.extend(entry.split())

    schema_types: list[str] = []
    for token in raw_types:
        if is_schema_org_url(token):
            norm = normalize_schema_term(token)
            if norm and norm not in schema_types:
                schema_types.append(norm)
    if not schema_types:
        return None

    node: dict[str, object] = {
        "@type": schema_types[0] if len(schema_types) == 1 else schema_types
    }
    raw_id = raw_item.get("id")
    if isinstance(raw_id, str) and raw_id.strip():
        node["@id"] = normalize_http_url(raw_id, base_url=base_url) or raw_id.strip()

    props = raw_item.get("properties")
    if isinstance(props, dict):
        for raw_key, raw_val in props.items():
            if not isinstance(raw_key, str) or not raw_key.strip():
                continue
            prop_name = normalize_schema_term(raw_key)
            if not prop_name:
                continue
            converted = _normalize_microdata_prop_value(raw_val, base_url=base_url)
            if converted is not None:
                _add_prop_value(node, prop_name, converted)

    return node


def _normalize_microdata_prop_value(value: object, base_url: str = "") -> object:
    if value is None:
        return None
    if isinstance(value, str):
        cleaned = value.strip()
        return cleaned or None
    if isinstance(value, dict):
        if "type" in value:
            nested = _normalize_microdata_node(value, base_url=base_url)
            if nested is not None:
                return nested
        if "value" in value and isinstance(value["value"], str):
            return value["value"].strip() or None
        return None
    if isinstance(value, list):
        converted_items = []
        for entry in value:
            conv = _normalize_microdata_prop_value(entry, base_url=base_url)
            if conv is not None:
                converted_items.append(conv)
        if not converted_items:
            return None
        return converted_items[0] if len(converted_items) == 1 else converted_items
    return value


def normalize_microdata_items(
    raw_items: Iterable[object],
    base_url: str = "",
) -> list[NormalizedEntity]:
    """Normalize ``extruct`` Microdata output into ``NormalizedEntity`` entries."""
    entities: list[NormalizedEntity] = []

    def _emit_tree(node: dict[str, object], *, is_primary: bool) -> None:
        raw_id = node.get("@id")
        entity_id = raw_id.strip() if isinstance(raw_id, str) and raw_id.strip() else None
        entities.append(
            NormalizedEntity(
                node=node,
                is_primary=is_primary,
                source_format="microdata",
                entity_id=entity_id,
            )
        )
        for key, val in node.items():
            if key in ("@type", "@id"):
                continue
            if isinstance(val, dict) and "@type" in val:
                _emit_tree(val, is_primary=(key in _MAIN_ENTITY_FIELDS))
            elif isinstance(val, list):
                for item in val:
                    if isinstance(item, dict) and "@type" in item:
                        _emit_tree(item, is_primary=(key in _MAIN_ENTITY_FIELDS))

    for raw_item in raw_items:
        parsed = _normalize_microdata_node(raw_item, base_url=base_url)
        if parsed is not None:
            _emit_tree(parsed, is_primary=True)

    return entities


def _rdfa_item_schema_types(item: Mapping[str, object]) -> list[str]:
    raw_types = item.get("@type")
    candidates: list[str] = []
    if isinstance(raw_types, str):
        candidates = [raw_types]
    elif isinstance(raw_types, list):
        candidates = [t for t in raw_types if isinstance(t, str)]

    schema_types: list[str] = []
    for raw in candidates:
        if is_schema_org_url(raw):
            norm = normalize_schema_term(raw)
            if norm and norm not in schema_types:
                schema_types.append(norm)
    return schema_types


def normalize_rdfa_items(
    raw_items: Iterable[object],
    base_url: str = "",
) -> list[NormalizedEntity]:
    """Normalize ``extruct`` RDFa expanded JSON-LD output into ``NormalizedEntity`` entries.

    Filters out non-Schema.org RDFa triples (such as OpenGraph meta triples or
    ``rdfa#usesVocabulary`` declarations) and resolves internal RDFa blank-node
    and resource links into nested entities with accurate primary classification.
    """
    dict_items = [item for item in raw_items if isinstance(item, dict)]
    if not dict_items:
        return []

    schema_items_by_id: dict[str, dict[str, object]] = {}
    schema_items: list[dict[str, object]] = []
    for item in dict_items:
        if not _rdfa_item_schema_types(item):
            continue
        schema_items.append(item)
        raw_id = item.get("@id")
        if isinstance(raw_id, str) and raw_id.strip():
            schema_items_by_id[raw_id.strip()] = item

    if not schema_items:
        return []

    referenced_as_sub: set[str] = set()
    main_entity_target_ids: set[str] = set()

    for item in schema_items:
        for raw_key, raw_val in item.items():
            if raw_key in ("@id", "@type"):
                continue
            if not is_schema_org_url(raw_key):
                continue
            prop_name = normalize_schema_term(raw_key)
            entries = raw_val if isinstance(raw_val, list) else [raw_val]
            for entry in entries:
                if isinstance(entry, dict) and isinstance(entry.get("@id"), str):
                    target_id = entry["@id"].strip()
                    if target_id in schema_items_by_id:
                        if prop_name in _MAIN_ENTITY_FIELDS:
                            main_entity_target_ids.add(target_id)
                        else:
                            referenced_as_sub.add(target_id)

    def _convert_rdfa_node(
        item: Mapping[str, object],
        visited_ids: frozenset[str],
    ) -> dict[str, object]:
        s_types = _rdfa_item_schema_types(item)
        node: dict[str, object] = {
            "@type": s_types[0] if len(s_types) == 1 else s_types
        }
        raw_id = item.get("@id")
        cleaned_id = raw_id.strip() if isinstance(raw_id, str) and raw_id.strip() else None
        next_visited = visited_ids | ({cleaned_id} if cleaned_id else set())

        if cleaned_id and not _is_blank_node_id(cleaned_id):
            node["@id"] = normalize_http_url(cleaned_id, base_url=base_url) or cleaned_id

        for raw_key, raw_val in item.items():
            if raw_key in ("@id", "@type"):
                continue
            if not is_schema_org_url(raw_key):
                continue
            prop_name = normalize_schema_term(raw_key)
            if not prop_name:
                continue
            entries = raw_val if isinstance(raw_val, list) else [raw_val]
            for entry in entries:
                if isinstance(entry, dict):
                    if "@value" in entry:
                        val = entry["@value"]
                        if isinstance(val, str):
                            val = val.strip()
                        if val is not None and val != "":
                            _add_prop_value(node, prop_name, val)
                    elif isinstance(entry.get("@id"), str):
                        ref_id = entry["@id"].strip()
                        if ref_id in schema_items_by_id and ref_id not in next_visited:
                            nested = _convert_rdfa_node(
                                schema_items_by_id[ref_id],
                                next_visited,
                            )
                            _add_prop_value(node, prop_name, nested)
                        elif not _is_blank_node_id(ref_id):
                            resolved = normalize_http_url(ref_id, base_url=base_url) or ref_id
                            if resolved:
                                _add_prop_value(node, prop_name, resolved)
                elif isinstance(entry, str) and entry.strip():
                    _add_prop_value(node, prop_name, entry.strip())

        return node

    any_unreferenced = any(
        (
            isinstance(item.get("@id"), str)
            and item["@id"].strip() in main_entity_target_ids
        )
        or not (
            isinstance(item.get("@id"), str)
            and item["@id"].strip() in referenced_as_sub
        )
        for item in schema_items
    )

    entities: list[NormalizedEntity] = []
    emitted_item_ids: set[int] = set()

    def _emit_converted(node: dict[str, object], *, is_primary: bool) -> None:
        raw_id = node.get("@id")
        entity_id = (
            raw_id.strip()
            if isinstance(raw_id, str) and raw_id.strip() and not _is_blank_node_id(raw_id)
            else None
        )
        entities.append(
            NormalizedEntity(
                node=node,
                is_primary=is_primary,
                source_format="rdfa",
                entity_id=entity_id,
            )
        )
        for key, val in node.items():
            if key in ("@type", "@id"):
                continue
            if isinstance(val, dict) and "@type" in val:
                _emit_converted(val, is_primary=(key in _MAIN_ENTITY_FIELDS))
            elif isinstance(val, list):
                for child in val:
                    if isinstance(child, dict) and "@type" in child:
                        _emit_converted(child, is_primary=(key in _MAIN_ENTITY_FIELDS))

    # First emit primary roots (which recursively emit their nested children)
    referenced_ids_emitted: set[str] = set()
    for item in schema_items:
        raw_id = item.get("@id")
        cleaned_id = raw_id.strip() if isinstance(raw_id, str) and raw_id.strip() else None
        if cleaned_id and cleaned_id in main_entity_target_ids:
            is_primary = True
        elif not any_unreferenced:
            is_primary = True
        else:
            is_primary = not (cleaned_id and cleaned_id in referenced_as_sub)

        if not is_primary:
            continue

        emitted_item_ids.add(id(item))
        converted = _convert_rdfa_node(item, frozenset())
        _emit_converted(converted, is_primary=True)

        # Track referenced ids covered by this root
        def _mark_referenced(src: Mapping[str, object], seen: set[str]) -> None:
            for k, v in src.items():
                if not is_schema_org_url(k):
                    continue
                entries = v if isinstance(v, list) else [v]
                for entry in entries:
                    if isinstance(entry, dict) and isinstance(entry.get("@id"), str):
                        tid = entry["@id"].strip()
                        if tid in schema_items_by_id and tid not in seen:
                            seen.add(tid)
                            referenced_ids_emitted.add(tid)
                            _mark_referenced(schema_items_by_id[tid], seen)

        _mark_referenced(item, {cleaned_id} if cleaned_id else set())

    # Emit any remaining referenced items that weren't reached from a primary root
    for item in schema_items:
        if id(item) in emitted_item_ids:
            continue
        raw_id = item.get("@id")
        cleaned_id = raw_id.strip() if isinstance(raw_id, str) and raw_id.strip() else None
        if cleaned_id and cleaned_id in referenced_ids_emitted:
            continue
        converted = _convert_rdfa_node(item, frozenset())
        _emit_converted(converted, is_primary=False)

    return entities


def normalize_opengraph_items(
    raw_items: Iterable[object],
    fallback_og: Mapping[str, str] | None = None,
) -> tuple[dict[str, str], list[str], list[str], str | None, str | None]:
    """Normalize ``extruct`` OpenGraph output and merge optional meta fallbacks."""
    opengraph: dict[str, str] = {}
    og_authors: list[str] = []
    og_publishers: list[str] = []
    og_published: str | None = None
    og_modified: str | None = None

    def _record_og(raw_key: object, raw_val: object) -> None:
        nonlocal og_published, og_modified
        if not isinstance(raw_key, str) or not isinstance(raw_val, str):
            return
        key = raw_key.strip().lower()
        val = raw_val.strip()
        if not key or not val:
            return
        if key not in opengraph:
            opengraph[key] = val
        if key == "article:author" and not val.lower().startswith(("http://", "https://")):
            append_unique(og_authors, val)
        elif key in ("article:publisher", "og:site_name") and not val.lower().startswith(
            ("http://", "https://")
        ):
            append_unique(og_publishers, val)
        elif key == "article:published_time" and og_published is None:
            og_published = parse_metadata_date(val)
        elif key == "article:modified_time" and og_modified is None:
            og_modified = parse_metadata_date(val)

    for item in raw_items:
        if not isinstance(item, dict):
            continue
        props = item.get("properties")
        if isinstance(props, list):
            for pair in props:
                if isinstance(pair, (list, tuple)) and len(pair) >= 2:
                    _record_og(pair[0], pair[1])

    if fallback_og:
        for k, v in fallback_og.items():
            _record_og(k, v)

    return opengraph, og_authors, og_publishers, og_published, og_modified


def normalize_dublincore_items(
    raw_items: Iterable[object],
    fallback_dc: Mapping[str, list[str]] | None = None,
) -> tuple[dict[str, list[str]], list[str], list[str], str | None, str | None]:
    """Normalize ``extruct`` Dublin Core output and merge optional meta fallbacks."""
    dublin_core: dict[str, list[str]] = {}
    dc_authors: list[str] = []
    dc_publishers: list[str] = []

    def _record_dc(raw_key: object, raw_val: object) -> None:
        if not isinstance(raw_key, str) or not isinstance(raw_val, str):
            return
        key = raw_key.strip().lower()
        val = raw_val.strip()
        if not key or not val:
            return
        bucket = dublin_core.setdefault(key, [])
        append_unique(bucket, val)
        if key in _CITATION_AUTHOR_KEYS:
            append_unique(dc_authors, val)
        elif key in _CITATION_PUBLISHER_KEYS:
            append_unique(dc_publishers, val)

    for item in raw_items:
        if not isinstance(item, dict):
            continue
        for section in ("elements", "terms"):
            entries = item.get(section)
            if not isinstance(entries, list):
                continue
            for entry in entries:
                if isinstance(entry, dict):
                    _record_dc(entry.get("name"), entry.get("content"))

    if fallback_dc:
        for key, values in fallback_dc.items():
            for val in values:
                _record_dc(key, val)

    dc_published: str | None = None
    for key in _CITATION_PUBLISHED_DATE_KEYS:
        for raw_val in dublin_core.get(key, ()):
            parsed = parse_metadata_date(raw_val)
            if parsed:
                dc_published = parsed
                break
        if dc_published:
            break

    dc_modified: str | None = None
    for key in _CITATION_MODIFIED_DATE_KEYS:
        for raw_val in dublin_core.get(key, ()):
            parsed = parse_metadata_date(raw_val)
            if parsed:
                dc_modified = parsed
                break
        if dc_modified:
            break

    return dublin_core, dc_authors, dc_publishers, dc_published, dc_modified


def _extract_party_names_from_node(value: object) -> Iterable[str]:
    if isinstance(value, str):
        if value.strip():
            yield value.strip()
    elif isinstance(value, dict):
        name = value.get("name")
        if isinstance(name, str) and name.strip():
            yield name.strip()
        elif isinstance(name, list):
            for item in name:
                if isinstance(item, str) and item.strip():
                    yield item.strip()
    elif isinstance(value, list):
        for item in value:
            yield from _extract_party_names_from_node(item)


def _collect_schema_urls(value: object, target: list[str], *, base_url: str) -> None:
    if isinstance(value, str):
        normalized = normalize_http_url(value, base_url=base_url)
        if normalized:
            append_unique(target, normalized)
    elif isinstance(value, dict):
        for field_name in ("url", "@id"):
            raw = value.get(field_name)
            if isinstance(raw, str):
                normalized = normalize_http_url(raw, base_url=base_url)
                if normalized:
                    append_unique(target, normalized)
                    break
    elif isinstance(value, list):
        for item in value:
            _collect_schema_urls(item, target, base_url=base_url)


def _collect_schema_texts(
    value: object,
    target: list[str],
    *,
    dict_fields: tuple[str, ...] = ("text", "name", "url", "@id"),
) -> None:
    if isinstance(value, str):
        append_unique(target, value)
    elif isinstance(value, dict):
        for field_name in dict_fields:
            raw = value.get(field_name)
            if isinstance(raw, str) and raw.strip():
                append_unique(target, raw)
                break
    elif isinstance(value, list):
        for item in value:
            _collect_schema_texts(item, target, dict_fields=dict_fields)


def _extract_structured_provenance(
    entities: Iterable[NormalizedEntity],
    *,
    base_url: str,
    authors: list[str],
    grounded_authors: list[str],
    author_profile_urls: list[str],
    publishers: list[str],
    same_as: list[str],
    entity_ids: list[str],
    dates: dict[str, str | None],
    id_index: Mapping[str, list[dict[str, object]]] | None = None,
    license_urls: list[str] | None = None,
    acquire_license_urls: list[str] | None = None,
    credit_texts: list[str] | None = None,
    copyright_notices: list[str] | None = None,
    transcripts: list[str] | None = None,
    digital_source_types: list[str] | None = None,
) -> None:
    id_nodes_map: dict[str, dict[str, object]] = {}
    if id_index:
        _, id_nodes_map = _build_merged_id_maps(id_index, base_url=base_url)

    for entity in entities:
        node = entity.node
        raw_id = node.get("@id")
        if isinstance(raw_id, str) and raw_id.strip() and not _is_blank_node_id(raw_id):
            append_unique(entity_ids, raw_id)

        if "author" in node:
            author_val = node["author"]
            for name in _extract_party_names_from_node(author_val):
                append_unique(authors, name)
            author_items = author_val if isinstance(author_val, list) else [author_val]
            for item in author_items:
                if isinstance(item, dict):
                    has_grounding = _node_has_author_grounding(
                        item,
                        id_nodes_map,
                        base_url=base_url,
                        id_index=id_index,
                    )
                    for field_name in ("url", "sameAs", "@id"):
                        raw_ref = item.get(field_name)
                        refs = raw_ref if isinstance(raw_ref, list) else [raw_ref]
                        for ref in refs:
                            if not isinstance(ref, str) or ref.strip().startswith("#"):
                                continue
                            normalized = normalize_http_url(ref, base_url=base_url)
                            if normalized:
                                append_unique(author_profile_urls, normalized)
                    if has_grounding:
                        for name in _extract_party_names_from_node(item):
                            append_unique(grounded_authors, name)

        if "publisher" in node:
            for name in _extract_party_names_from_node(node["publisher"]):
                append_unique(publishers, name)

        if dates["published"] is None and "datePublished" in node:
            raw_pub = node["datePublished"]
            candidates = raw_pub if isinstance(raw_pub, list) else [raw_pub]
            for cand in candidates:
                parsed = parse_metadata_date(cand)
                if parsed:
                    dates["published"] = parsed
                    break

        if dates["modified"] is None and "dateModified" in node:
            raw_mod = node["dateModified"]
            candidates = raw_mod if isinstance(raw_mod, list) else [raw_mod]
            for cand in candidates:
                parsed = parse_metadata_date(cand)
                if parsed:
                    dates["modified"] = parsed
                    break

        if "sameAs" in node:
            raw_same_as = node["sameAs"]
            candidates = raw_same_as if isinstance(raw_same_as, list) else [raw_same_as]
            for cand in candidates:
                normalized = normalize_http_url(cand)
                if normalized:
                    append_unique(same_as, normalized)

        if license_urls is not None and "license" in node:
            _collect_schema_urls(node["license"], license_urls, base_url=base_url)

        if acquire_license_urls is not None and "acquireLicensePage" in node:
            _collect_schema_urls(node["acquireLicensePage"], acquire_license_urls, base_url=base_url)

        if credit_texts is not None and "creditText" in node:
            _collect_schema_texts(node["creditText"], credit_texts)

        if copyright_notices is not None and "copyrightNotice" in node:
            _collect_schema_texts(node["copyrightNotice"], copyright_notices)

        if transcripts is not None and "transcript" in node:
            _collect_schema_texts(node["transcript"], transcripts)

        if digital_source_types is not None and "digitalSourceType" in node:
            _collect_schema_texts(
                node["digitalSourceType"],
                digital_source_types,
                dict_fields=("@id", "url", "name"),
            )


def _normalize_title_text(text: str) -> str:
    cleaned = _TITLE_NORM_RE.sub(" ", text.lower())
    return " ".join(cleaned.split())


def _titles_conflict(first: str, second: str) -> bool:
    norm_a = _normalize_title_text(first)
    norm_b = _normalize_title_text(second)
    if not norm_a or not norm_b:
        return False
    if norm_a == norm_b or norm_a in norm_b or norm_b in norm_a:
        return False
    tokens_a = set(norm_a.split())
    tokens_b = set(norm_b.split())
    shorter = min(len(tokens_a), len(tokens_b))
    if shorter == 0:
        return False
    overlap = len(tokens_a & tokens_b)
    return (overlap / shorter) < 0.5


def _extract_primary_entity_url(
    node: Mapping[str, object],
    id_index: Mapping[str, list[dict[str, object]]],
    base_url: str = "",
) -> str | None:
    for field_name in ("url", "mainEntityOfPage"):
        val = node.get(field_name)
        if isinstance(val, str):
            resolved = normalize_http_url(val, base_url=base_url)
            if resolved:
                return resolved
        elif isinstance(val, dict):
            nested_url = val.get("url") or val.get("@id")
            if isinstance(nested_url, str):
                ref_id = _is_id_only_ref(val)
                if ref_id:
                    for target in _lookup_id_targets(ref_id, id_index, base_url=base_url):
                        target_url = target.get("url")
                        if isinstance(target_url, str):
                            resolved = normalize_http_url(target_url, base_url=base_url)
                            if resolved:
                                return resolved
                resolved = normalize_http_url(nested_url, base_url=base_url)
                if resolved:
                    return resolved
    return None


def _extract_primary_entity_headline(node: Mapping[str, object]) -> str | None:
    headline = node.get("headline")
    if isinstance(headline, str) and headline.strip():
        return headline.strip()
    if isinstance(headline, list):
        for item in headline:
            if isinstance(item, str) and item.strip():
                return item.strip()
    return None


def _is_absolute_http_uri(value: object) -> bool:
    if not isinstance(value, str):
        return False
    cleaned = value.strip()
    if not cleaned or any(ch.isspace() for ch in cleaned):
        return False
    parts = urlsplit(cleaned)
    return parts.scheme.lower() in ("http", "https") and bool(parts.netloc)


def _has_structured_party_link(
    value: object,
    id_index: Mapping[str, list[dict[str, object]]],
    *,
    base_url: str = "",
    visited_ids: frozenset[str] = frozenset(),
) -> bool:
    """Evaluate whether an author/publisher value is a genuine entity link (not a plain string or unresolved stub)."""
    if value is None or isinstance(value, str):
        return False
    if isinstance(value, list):
        return any(
            _has_structured_party_link(
                item,
                id_index,
                base_url=base_url,
                visited_ids=visited_ids,
            )
            for item in value
        )
    if isinstance(value, dict):
        ref_id = _is_id_only_ref(value)
        if ref_id is not None:
            resolved, _ = _resolve_id_reference(
                ref_id,
                id_index,
                base_url=base_url,
                visited_ids=visited_ids,
            )
            return resolved
        return _node_defines_properties_beyond_id(
            value,
            id_index,
            base_url=base_url,
            visited_ids=visited_ids,
        )
    return False


def _node_has_entity_links(
    node: Mapping[str, object],
    id_index: Mapping[str, list[dict[str, object]]],
    *,
    base_url: str = "",
    visited_ids: frozenset[str] = frozenset(),
) -> bool:
    # 1. @id: must be a non-blank external HTTP(S) URI on a non-stub node, or a local
    #    fragment that resolves in the page-wide graph to a grounded non-stub node.
    raw_id = node.get("@id")
    if isinstance(raw_id, str) and raw_id.strip() and not _is_blank_node_id(raw_id):
        cleaned_id = raw_id.strip()
        if _is_absolute_http_uri(cleaned_id):
            if _is_non_stub_node(node):
                return True
            resolved, _ = _resolve_id_reference(
                cleaned_id,
                id_index,
                base_url=base_url,
                visited_ids=visited_ids,
            )
            if resolved:
                return True
        elif cleaned_id.startswith("#"):
            resolved_nodes = _lookup_id_nodes_in_index(cleaned_id, id_index, base_url=base_url)
            for ref_node in resolved_nodes:
                if _is_non_stub_node(ref_node):
                    for g_field in ("url", "sameAs", "@id"):
                        if _is_valid_grounding_ref(ref_node.get(g_field), base_url=base_url):
                            return True

    # 2. sameAs: must contain at least one valid absolute HTTP(S) URL.
    raw_same_as = node.get("sameAs")
    if raw_same_as is not None:
        candidates = raw_same_as if isinstance(raw_same_as, list) else [raw_same_as]
        for cand in candidates:
            cand_str = (
                cand.get("@id") or cand.get("url")
                if isinstance(cand, dict)
                else cand
            )
            if normalize_http_url(cand_str) is not None:
                return True

    # 3. author / publisher: reject plain strings and unresolved @id stubs.
    for party_field in ("publisher", "author"):
        if _has_structured_party_link(
            node.get(party_field),
            id_index,
            base_url=base_url,
            visited_ids=visited_ids,
        ):
            return True

    return False


def _extract_topic_entities_from_value(
    relation: Literal["about", "mentions", "knowsAbout"],
    value: object,
    id_nodes: Mapping[str, Mapping[str, object]],
    *,
    base_url: str = "",
) -> list[TopicEntity]:
    items = value if isinstance(value, list) else [value]
    topics: list[TopicEntity] = []
    for item in items:
        if isinstance(item, str):
            cleaned = item.strip()
            if not cleaned:
                continue
            if _is_absolute_http_uri(cleaned):
                norm_url = normalize_http_url(cleaned)
                topics.append(
                    TopicEntity(
                        relation=relation,
                        url=norm_url,
                        same_as=[norm_url] if norm_url and classify_same_as_url(norm_url)[1] else [],
                        grounded=True,
                    )
                )
            else:
                topics.append(
                    TopicEntity(
                        relation=relation,
                        name=cleaned,
                        grounded=False,
                    )
                )
        elif isinstance(item, dict):
            resolved_node: Mapping[str, object] = item
            raw_id = item.get("@id")
            cleaned_id = raw_id.strip() if isinstance(raw_id, str) and raw_id.strip() else None
            if cleaned_id:
                merged = id_nodes.get(cleaned_id)
                if merged is None and base_url and not _is_blank_node_id(cleaned_id):
                    resolved_key = normalize_http_url(cleaned_id, base_url=base_url)
                    if resolved_key:
                        merged = id_nodes.get(resolved_key)
                if merged is not None:
                    resolved_node = merged

            raw_name = resolved_node.get("name") or item.get("name")
            name: str | None = None
            if isinstance(raw_name, str) and raw_name.strip():
                name = raw_name.strip()
            elif isinstance(raw_name, list):
                for entry in raw_name:
                    if isinstance(entry, str) and entry.strip():
                        name = entry.strip()
                        break

            r_types = node_types(resolved_node) or node_types(item)
            entity_type = r_types[0] if r_types else None

            raw_url = resolved_node.get("url") or item.get("url")
            url: str | None = None
            if isinstance(raw_url, str):
                url = normalize_http_url(raw_url, base_url=base_url)
            elif isinstance(raw_url, list):
                for entry in raw_url:
                    url = normalize_http_url(entry, base_url=base_url)
                    if url:
                        break

            topic_same_as: list[str] = []
            for source_dict in (item, resolved_node):
                raw_sa = source_dict.get("sameAs")
                if raw_sa is not None:
                    sa_list = raw_sa if isinstance(raw_sa, list) else [raw_sa]
                    for sa_item in sa_list:
                        sa_raw = (
                            sa_item.get("@id") or sa_item.get("url")
                            if isinstance(sa_item, dict)
                            else sa_item
                        )
                        norm_sa = normalize_http_url(sa_raw)
                        if norm_sa:
                            append_unique(topic_same_as, norm_sa)

            effective_id = cleaned_id if cleaned_id and not _is_blank_node_id(cleaned_id) else None
            grounded = bool(
                topic_same_as
                or url
                or (effective_id and _is_absolute_http_uri(effective_id))
            )
            if name or url or topic_same_as or effective_id:
                topics.append(
                    TopicEntity(
                        relation=relation,
                        name=name,
                        entity_type=entity_type,
                        entity_id=effective_id,
                        url=url,
                        same_as=topic_same_as,
                        grounded=grounded,
                    )
                )
    return topics


def _extract_identifiers_from_value(value: object, target: list[str]) -> None:
    if isinstance(value, str):
        append_unique(target, value)
    elif isinstance(value, dict):
        prop_id = value.get("propertyID") or value.get("name")
        val = value.get("value")
        url = value.get("url") or value.get("@id")
        if isinstance(prop_id, str) and prop_id.strip() and isinstance(val, str) and val.strip():
            append_unique(target, f"{prop_id.strip()}:{val.strip()}")
        elif isinstance(val, str) and val.strip():
            append_unique(target, val.strip())
        elif isinstance(url, str) and url.strip():
            append_unique(target, url.strip())
    elif isinstance(value, list):
        for item in value:
            _extract_identifiers_from_value(item, target)


def build_normalized_graph(
    *,
    jsonld_blocks: list[object],
    microdata_items: Iterable[object] = (),
    rdfa_items: Iterable[object] = (),
    opengraph_items: Iterable[object] = (),
    dublincore_items: Iterable[object] = (),
    fallback_opengraph: Mapping[str, str] | None = None,
    fallback_dublincore: Mapping[str, list[str]] | None = None,
    twitter_cards: Mapping[str, str] | None = None,
    twitter_authors: Iterable[str] = (),
    twitter_publishers: Iterable[str] = (),
    scholarly_citation: Mapping[str, list[str]] | None = None,
    citation_authors: Iterable[str] = (),
    citation_publishers: Iterable[str] = (),
    base_url: str = "",
) -> NormalizedMetadataGraph:
    """Map raw ``extruct`` outputs and meta tags into a ``NormalizedMetadataGraph``."""
    detected_formats: set[str] = set()

    jsonld_entities = normalize_jsonld_blocks(jsonld_blocks, base_url=base_url)
    microdata_entities = normalize_microdata_items(microdata_items, base_url=base_url)
    rdfa_entities = normalize_rdfa_items(rdfa_items, base_url=base_url)

    if microdata_entities:
        detected_formats.add("microdata")
    if rdfa_entities:
        detected_formats.add("rdfa")

    opengraph, og_authors, og_publishers, og_published, og_modified = (
        normalize_opengraph_items(opengraph_items, fallback_og=fallback_opengraph)
    )
    if opengraph:
        detected_formats.add("opengraph")

    dublin_core, dc_authors, dc_publishers, dc_published, dc_modified = (
        normalize_dublincore_items(dublincore_items, fallback_dc=fallback_dublincore)
    )
    if dublin_core:
        detected_formats.add("dublincore")
        detected_formats.add("citation")

    merged_twitter = dict(twitter_cards or {})
    if merged_twitter:
        detected_formats.add("twitter-cards")

    merged_citation: dict[str, list[str]] = {
        k: list(v) for k, v in (scholarly_citation or {}).items()
    }
    for dc_key, dc_vals in dublin_core.items():
        bucket = merged_citation.setdefault(dc_key, [])
        for val in dc_vals:
            append_unique(bucket, val)
    if merged_citation:
        detected_formats.add("citation")

    all_entities = [*jsonld_entities, *microdata_entities, *rdfa_entities]
    id_index = index_entity_ids(
        [*jsonld_blocks, *(e.node for e in microdata_entities), *(e.node for e in rdfa_entities)],
        base_url=base_url,
    )

    return NormalizedMetadataGraph(
        entities=all_entities,
        id_index=id_index,
        detected_formats=detected_formats,
        opengraph=opengraph,
        twitter_cards=merged_twitter,
        dublin_core=dublin_core,
        scholarly_citation=merged_citation,
        og_authors=og_authors,
        og_publishers=og_publishers,
        og_published_date=og_published,
        og_modified_date=og_modified,
        dc_authors=dc_authors,
        dc_publishers=dc_publishers,
        dc_published_date=dc_published,
        dc_modified_date=dc_modified,
        twitter_authors=list(twitter_authors),
        twitter_publishers=list(twitter_publishers),
        citation_authors=list(citation_authors),
        citation_publishers=list(citation_publishers),
    )


def _parse_schema_bool(value: object) -> bool | None:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        cleaned = value.strip().lower()
        for prefix in ("https://schema.org/", "http://schema.org/"):
            if cleaned.startswith(prefix):
                cleaned = cleaned[len(prefix):]
        if cleaned == "true":
            return True
        if cleaned == "false":
            return False
        return None
    if isinstance(value, list):
        for item in value:
            parsed = _parse_schema_bool(item)
            if parsed is not None:
                return parsed
    return None


def _resolve_paywall_node(
    candidate: Mapping[str, object],
    merged_id_nodes: Mapping[str, Mapping[str, object]],
    *,
    base_url: str = "",
) -> Mapping[str, object]:
    raw_id = candidate.get("@id")
    if isinstance(raw_id, str) and raw_id.strip():
        cleaned_id = raw_id.strip()
        merged = merged_id_nodes.get(cleaned_id)
        if merged is None and base_url and not _is_blank_node_id(cleaned_id):
            resolved_key = normalize_http_url(cleaned_id, base_url=base_url)
            if resolved_key:
                merged = merged_id_nodes.get(resolved_key)
        if merged is not None:
            combined = dict(merged)
            for k, v in candidate.items():
                if k not in combined or combined[k] in (None, "", []):
                    combined[k] = v
            return combined
    return candidate


def _validate_paywall_markup(
    graph: NormalizedMetadataGraph,
    primary_entities: list[NormalizedEntity],
    merged_id_nodes: Mapping[str, Mapping[str, object]],
    *,
    base_url: str = "",
    soup: BeautifulSoup | None = None,
    issues: list[str],
) -> tuple[bool | None, bool, int, list[PaywallSelectorCheck], list[str], list[str]]:
    primary_free_values: list[bool] = []
    primary_entities_expecting_paywall: list[tuple[NormalizedEntity, str]] = []
    owners_with_valid_paywall_part: set[int] = set()

    for entity in primary_entities:
        val = _parse_schema_bool(entity.node.get("isAccessibleForFree"))
        if val is not None:
            primary_free_values.append(val)
        if val is False:
            e_types = node_types(entity.node)
            owner_label = e_types[0] if e_types else (entity.entity_id or "entity")
            primary_entities_expecting_paywall.append((entity, owner_label))

    paywall_has_part_count = 0
    paywall_selector_checks: list[PaywallSelectorCheck] = []
    missing_paywall_selectors: list[str] = []
    invalid_paywall_selectors: list[str] = []
    seen_checks: set[tuple[str | None, str | None, bool | None]] = set()

    for entity in graph.entities:
        raw_has_part = entity.node.get("hasPart")
        if raw_has_part is None:
            continue
        owner_types = node_types(entity.node)
        owner_label = owner_types[0] if owner_types else (entity.entity_id or "entity")
        parent_is_free = _parse_schema_bool(entity.node.get("isAccessibleForFree"))
        parts = raw_has_part if isinstance(raw_has_part, list) else [raw_has_part]

        for raw_part in parts:
            if not isinstance(raw_part, Mapping):
                continue
            part_node = _resolve_paywall_node(raw_part, merged_id_nodes, base_url=base_url)
            part_types = node_types(part_node)
            if "WebPageElement" not in part_types:
                continue

            part_is_free = _parse_schema_bool(part_node.get("isAccessibleForFree"))
            raw_selector = part_node.get("cssSelector")
            is_paywall_part = (part_is_free is False) or (
                part_is_free is None and parent_is_free is False and raw_selector is not None
            )

            if not is_paywall_part and raw_selector is None:
                continue

            if is_paywall_part:
                paywall_has_part_count += 1

            if raw_selector is None:
                check_key = (owner_label, None, part_is_free)
                if check_key not in seen_checks:
                    seen_checks.add(check_key)
                    paywall_selector_checks.append(
                        PaywallSelectorCheck(
                            css_selector=None,
                            is_accessible_for_free=part_is_free,
                            valid_syntax=False,
                            matched_node_count=0,
                            entity_type="WebPageElement",
                            owner_entity_type=owner_label,
                            error="Missing cssSelector",
                        )
                    )
                    issues.append(
                        f"{owner_label} hasPart WebPageElement with isAccessibleForFree=false is missing a cssSelector."
                    )
                continue

            selectors = raw_selector if isinstance(raw_selector, list) else [raw_selector]
            if not selectors:
                check_key = (owner_label, None, part_is_free)
                if check_key not in seen_checks:
                    seen_checks.add(check_key)
                    paywall_selector_checks.append(
                        PaywallSelectorCheck(
                            css_selector=None,
                            is_accessible_for_free=part_is_free,
                            valid_syntax=False,
                            matched_node_count=0,
                            entity_type="WebPageElement",
                            owner_entity_type=owner_label,
                            error="Empty cssSelector list",
                        )
                    )
                    issues.append(
                        f"{owner_label} hasPart WebPageElement with isAccessibleForFree=false is missing a cssSelector."
                    )
                continue

            for sel_item in selectors:
                if not isinstance(sel_item, str) or not sel_item.strip():
                    sel_display = str(sel_item) if sel_item is not None else ""
                    check_key = (owner_label, sel_display, part_is_free)
                    if check_key not in seen_checks:
                        seen_checks.add(check_key)
                        append_unique(invalid_paywall_selectors, sel_display)
                        paywall_selector_checks.append(
                            PaywallSelectorCheck(
                                css_selector=sel_display,
                                is_accessible_for_free=part_is_free,
                                valid_syntax=False,
                                matched_node_count=0,
                                entity_type="WebPageElement",
                                owner_entity_type=owner_label,
                                error="Empty or non-string cssSelector",
                            )
                        )
                        issues.append(
                            f"Invalid paywall cssSelector '{sel_display}' in {owner_label} hasPart WebPageElement: selector must be a non-empty string."
                        )
                    continue

                selector = sel_item.strip()
                check_key = (owner_label, selector, part_is_free)
                if check_key in seen_checks:
                    if is_paywall_part and selector not in invalid_paywall_selectors:
                        owners_with_valid_paywall_part.add(id(entity))
                    continue
                seen_checks.add(check_key)

                try:
                    if soup is not None:
                        matched_nodes = soup.select(selector)
                        matched_count = len(matched_nodes)
                    else:
                        soupsieve.compile(selector)
                        matched_count = 0
                except Exception as exc:  # noqa: BLE001 — isolate CSS selector syntax errors
                    append_unique(invalid_paywall_selectors, selector)
                    paywall_selector_checks.append(
                        PaywallSelectorCheck(
                            css_selector=selector,
                            is_accessible_for_free=part_is_free,
                            valid_syntax=False,
                            matched_node_count=0,
                            entity_type="WebPageElement",
                            owner_entity_type=owner_label,
                            error=str(exc),
                        )
                    )
                    issues.append(
                        f"Invalid paywall cssSelector '{selector}' in {owner_label} hasPart WebPageElement: {exc}"
                    )
                    continue

                paywall_selector_checks.append(
                    PaywallSelectorCheck(
                        css_selector=selector,
                        is_accessible_for_free=part_is_free,
                        valid_syntax=True,
                        matched_node_count=matched_count,
                        entity_type="WebPageElement",
                        owner_entity_type=owner_label,
                    )
                )
                if is_paywall_part:
                    owners_with_valid_paywall_part.add(id(entity))
                if soup is not None and matched_count == 0:
                    append_unique(missing_paywall_selectors, selector)
                    issues.append(
                        f"Paywall cssSelector '{selector}' in {owner_label} hasPart WebPageElement matched 0 DOM elements."
                    )

    for entity, owner_label in primary_entities_expecting_paywall:
        if id(entity) not in owners_with_valid_paywall_part:
            issues.append(
                f"Primary {owner_label} declares isAccessibleForFree=false without a valid hasPart WebPageElement paywall block."
            )

    if False in primary_free_values:
        is_accessible_for_free: bool | None = False
    elif True in primary_free_values:
        is_accessible_for_free = True
    elif any(check.is_accessible_for_free is False for check in paywall_selector_checks):
        is_accessible_for_free = False
    else:
        is_accessible_for_free = None

    paywall_declared = (is_accessible_for_free is False) or (paywall_has_part_count > 0)
    return (
        is_accessible_for_free,
        paywall_declared,
        paywall_has_part_count,
        paywall_selector_checks,
        missing_paywall_selectors,
        invalid_paywall_selectors,
    )


def _build_schema_findings(
    *,
    base_url: str,
    script_count: int,
    invalid_script_count: int,
    valid_context_count: int,
    has_microdata_or_rdfa: bool,
    entity_checks: list[EntityCheck],
    rendered_only_types: list[str] | None,
    same_as_links: list[SameAsLink],
    missing_paywall_selectors: list[str],
    invalid_paywall_selectors: list[str],
    issues: list[str],
) -> list[ValidationFinding]:
    """Derive structured ValidationFinding entries for SchemaReport without altering legacy issues."""
    findings: list[ValidationFinding] = []
    target = base_url or None

    if invalid_script_count > 0:
        findings.append(
            ValidationFinding(
                code="schema_invalid_jsonld",
                severity="error",
                message=f"Found {invalid_script_count} malformed JSON-LD script block(s).",
                target=target,
            )
        )

    if script_count > 0 and valid_context_count < script_count:
        missing_ctx = script_count - valid_context_count
        findings.append(
            ValidationFinding(
                code="schema_invalid_context",
                severity="error",
                message=f"{missing_ctx} JSON-LD block(s) are missing a valid schema.org @context.",
                target=target,
            )
        )

    if script_count == 0 and not has_microdata_or_rdfa:
        findings.append(
            ValidationFinding(
                code="schema_missing",
                severity="warning",
                message="No JSON-LD structured data blocks were found in raw HTML.",
                target=target,
            )
        )
    elif not entity_checks:
        findings.append(
            ValidationFinding(
                code="schema_no_supported_entities",
                severity="warning",
                message="No supported Schema.org entity types were found in structured data markup.",
                target=target,
            )
        )

    for check in entity_checks:
        if not check.complete:
            scope = "Primary" if check.is_primary else "Nested"
            severity: Literal["error", "warning"] = "warning"
            missing_list = ", ".join(check.missing_properties) if check.missing_properties else "required properties"
            findings.append(
                ValidationFinding(
                    code="schema_incomplete_entity",
                    severity=severity,
                    message=f"{scope} {check.entity_type} is missing required properties: {missing_list}.",
                    target=check.entity_type,
                )
            )

    if rendered_only_types:
        findings.append(
            ValidationFinding(
                code="schema_rendered_only_types",
                severity="warning",
                message=(
                    "Rendered-only JSON-LD types detected after JavaScript execution: "
                    f"{', '.join(rendered_only_types)}."
                ),
                target=", ".join(rendered_only_types),
            )
        )

    for selector in invalid_paywall_selectors:
        findings.append(
            ValidationFinding(
                code="schema_invalid_paywall_selector",
                severity="warning",
                message=f"Invalid paywall cssSelector '{selector}'.",
                target=selector or target,
            )
        )
    for selector in missing_paywall_selectors:
        findings.append(
            ValidationFinding(
                code="schema_missing_paywall_selector",
                severity="warning",
                message=f"Paywall cssSelector '{selector}' matched 0 DOM elements.",
                target=selector,
            )
        )

    for link in same_as_links:
        if not link.valid:
            findings.append(
                ValidationFinding(
                    code="schema_malformed_same_as",
                    severity="warning",
                    message=f"Malformed sameAs URL '{link.url}' is not a valid absolute HTTP(S) URL.",
                    target=link.url,
                )
            )
        elif link.is_self_referential:
            findings.append(
                ValidationFinding(
                    code="schema_self_referential_same_as",
                    severity="info",
                    message=f"Self-referential sameAs URL '{link.url}' points to the current page.",
                    target=link.url,
                )
            )

    for issue in issues:
        lower = issue.lower()
        if "conflicts with" in lower:
            findings.append(
                ValidationFinding(
                    code="schema_metadata_conflict",
                    severity="warning",
                    message=issue,
                    target=target,
                )
            )
        elif "unresolved @id" in lower or "cyclic @id" in lower or "empty @id" in lower:
            findings.append(
                ValidationFinding(
                    code="schema_dangling_id_ref",
                    severity="warning",
                    message=issue,
                    target=target,
                )
            )

    return findings


def validate_metadata_graph(
    graph: NormalizedMetadataGraph,
    *,
    base_url: str = "",
    html_title: str | None = None,
    canonical_url: str | None = None,
    script_count: int = 0,
    invalid_script_count: int = 0,
    valid_context_count: int = 0,
    initial_issues: Iterable[str] = (),
    rendered_types: set[str] | None = None,
    soup: BeautifulSoup | None = None,
) -> ExtractedMetadata:
    """Validate a ``NormalizedMetadataGraph`` and build ``ExtractedMetadata``."""
    types: set[str] = set()
    entity_checks: list[EntityCheck] = []
    has_entity_links = False
    issues: list[str] = list(initial_issues)
    recorded_dangling_issues: set[str] = set()

    detected_format_set = set(graph.detected_formats)
    if script_count > 0:
        detected_format_set.add("json-ld")

    def _record_dangling_issue(
        owner_label: str,
        field_name: str,
        ref_id: str,
        status: str,
    ) -> None:
        if status == "empty":
            msg = f"{owner_label}.{field_name} references empty @id target '{ref_id}'."
        elif status == "cyclic":
            msg = f"{owner_label}.{field_name} has cyclic @id reference '{ref_id}'."
        else:
            msg = f"{owner_label}.{field_name} references unresolved @id '{ref_id}'."
        if msg not in recorded_dangling_issues:
            recorded_dangling_issues.add(msg)
            issues.append(msg)

    primary_entities: list[NormalizedEntity] = []
    non_jsonld_entities: list[NormalizedEntity] = []

    for entity in graph.entities:
        node = entity.node
        is_primary = entity.is_primary
        source_fmt = entity.source_format
        own_id_str = entity.entity_id

        if is_primary:
            primary_entities.append(entity)
        if source_fmt in ("microdata", "rdfa"):
            non_jsonld_entities.append(entity)

        initial_visited = frozenset({own_id_str}) if own_id_str else frozenset()
        e_types = node_types(node)
        owner_label = e_types[0] if e_types else (own_id_str or f"{source_fmt} node")

        # Validate @id references on all properties (required and non-required)
        for prop_key, prop_val in node.items():
            if prop_key in ("@id", "@type", "@context", "@graph"):
                continue
            prop_dangling: list[tuple[str, str]] = []
            _validate_property_value(
                prop_val,
                graph.id_index,
                base_url=base_url,
                visited_ids=initial_visited,
                dangling_refs=prop_dangling,
            )
            for ref_id, status in prop_dangling:
                _record_dangling_issue(owner_label, prop_key, ref_id, status)

        node_has_links = _node_has_entity_links(
            node,
            graph.id_index,
            base_url=base_url,
            visited_ids=initial_visited,
        )
        if node_has_links:
            has_entity_links = True

        # Skip duplicate EntityCheck on nested @id-only references that resolve to a full node
        is_resolved_nested_ref = False
        if not is_primary:
            nested_ref_id = _is_id_only_ref(node)
            if nested_ref_id is not None:
                is_resolved_nested_ref, _ = _resolve_id_reference(
                    nested_ref_id,
                    graph.id_index,
                    base_url=base_url,
                )

        for entity_type in e_types:
            types.add(entity_type)
            if is_resolved_nested_ref:
                continue

            resolved_rule_type = resolve_schema_rule_type(entity_type)
            required_fields = ENTITY_REQUIRED_PROPERTIES.get(resolved_rule_type)
            if required_fields is not None:
                missing: list[str] = []
                for req_field in required_fields:
                    dangling_refs: list[tuple[str, str]] = []
                    is_populated, _ = _validate_property_value(
                        node.get(req_field),
                        graph.id_index,
                        base_url=base_url,
                        visited_ids=initial_visited,
                        dangling_refs=dangling_refs,
                    )
                    for ref_id, status in dangling_refs:
                        _record_dangling_issue(entity_type, req_field, ref_id, status)
                    if not is_populated:
                        missing.append(req_field)

                # Validate ISO 8601 datePublished syntax on Article and its subtypes
                invalid_date_published = False
                if (
                    is_schema_subtype_of(entity_type, "Article")
                    and "datePublished" not in missing
                ):
                    if not _is_valid_iso_date_value(node.get("datePublished")):
                        missing.append("datePublished")
                        invalid_date_published = True

                # Evaluate declarative nested-property rules for compound entities
                nested_rules = COMPOUND_ENTITY_RULES.get(resolved_rule_type, ())
                for nested_rule in nested_rules:
                    if not nested_rule.optional and nested_rule.property_name in missing:
                        continue
                    if nested_rule.optional and node.get(nested_rule.property_name) is None:
                        continue
                    nested_missing = _validate_nested_rule(
                        node,
                        nested_rule,
                        graph.id_index,
                        base_url=base_url,
                        visited_ids=initial_visited,
                    )
                    for path in nested_missing:
                        if path not in missing:
                            missing.append(path)

                entity_checks.append(
                    EntityCheck(
                        entity_type=entity_type,
                        complete=len(missing) == 0,
                        missing_properties=missing,
                        has_entity_links=node_has_links,
                        is_primary=is_primary,
                        source_format=source_fmt,
                        entity_id=own_id_str,
                        resolved_type=resolved_rule_type,
                    )
                )
                if missing:
                    scope_label = "Primary " if is_primary else "Nested "
                    fmt_suffix = "" if source_fmt == "json-ld" else f" ({source_fmt})"
                    if invalid_date_published:
                        issues.append(
                            f"{scope_label}{entity_type}{fmt_suffix} has invalid ISO 8601 datePublished value."
                        )
                    non_date_missing = [
                        prop for prop in missing if not (invalid_date_published and prop == "datePublished")
                    ]
                    if non_date_missing:
                        issues.append(
                            f"{scope_label}{entity_type}{fmt_suffix} is missing required properties: {', '.join(non_date_missing)}."
                        )
            elif is_primary and _VALID_SCHEMA_TYPE_RE.match(entity_type):
                # Baseline Thing check for valid unrecognized Schema.org primary types
                thing_populated = False
                for baseline_field in BASELINE_THING_PROPERTIES:
                    dangling_refs = []
                    is_populated, _ = _validate_property_value(
                        node.get(baseline_field),
                        graph.id_index,
                        base_url=base_url,
                        visited_ids=initial_visited,
                        dangling_refs=dangling_refs,
                    )
                    for ref_id, status in dangling_refs:
                        _record_dangling_issue(entity_type, baseline_field, ref_id, status)
                    if is_populated:
                        thing_populated = True
                        break

                baseline_missing = [] if thing_populated else ["|".join(BASELINE_THING_PROPERTIES)]
                entity_checks.append(
                    EntityCheck(
                        entity_type=entity_type,
                        complete=thing_populated,
                        missing_properties=baseline_missing,
                        has_entity_links=node_has_links,
                        is_primary=is_primary,
                        source_format=source_fmt,
                        entity_id=own_id_str,
                        resolved_type="Thing",
                    )
                )
                if baseline_missing:
                    fmt_suffix = "" if source_fmt == "json-ld" else f" ({source_fmt})"
                    issues.append(
                        f"Primary {entity_type}{fmt_suffix} is missing required properties: {', '.join(baseline_missing)}."
                    )

    # Cross-format consistency checks (URLs and titles/headlines)
    og_url = normalize_http_url(graph.opengraph.get("og:url"), base_url=base_url)
    og_title = graph.opengraph.get("og:title")

    if canonical_url and og_url:
        if normalize_url_for_comparison(canonical_url) != normalize_url_for_comparison(og_url):
            issues.append(
                f"OpenGraph og:url ({og_url}) conflicts with canonical URL ({canonical_url})."
            )

    if html_title and og_title and _titles_conflict(html_title, og_title):
        issues.append(
            f"OpenGraph og:title ('{og_title}') conflicts with HTML <title> ('{html_title}')."
        )

    for primary_entity in primary_entities:
        primary_node = primary_entity.node
        primary_types = node_types(primary_node)
        primary_label = primary_types[0] if primary_types else "entity"
        fmt_label = "JSON-LD" if primary_entity.source_format == "json-ld" else primary_entity.source_format

        is_site_level_entity = bool(primary_types) and any(
            entity_type in _SITE_LEVEL_URL_EXEMPT_TYPES
            or resolve_schema_rule_type(entity_type) in _SITE_LEVEL_URL_EXEMPT_TYPES
            for entity_type in primary_types
        )
        if not is_site_level_entity:
            entity_url = _extract_primary_entity_url(
                primary_node,
                graph.id_index,
                base_url=base_url,
            )
            if entity_url:
                norm_entity_url = normalize_url_for_comparison(entity_url)
                if canonical_url and norm_entity_url != normalize_url_for_comparison(canonical_url):
                    issues.append(
                        f"Primary {fmt_label} {primary_label} URL ({entity_url}) conflicts with canonical URL ({canonical_url})."
                    )
                if og_url and norm_entity_url != normalize_url_for_comparison(og_url):
                    issues.append(
                        f"Primary {fmt_label} {primary_label} URL ({entity_url}) conflicts with og:url ({og_url})."
                    )

        entity_headline = _extract_primary_entity_headline(primary_node)
        if entity_headline:
            if html_title and _titles_conflict(entity_headline, html_title):
                issues.append(
                    f"Primary {fmt_label} {primary_label} headline ('{entity_headline}') conflicts with HTML <title> ('{html_title}')."
                )
            if og_title and _titles_conflict(entity_headline, og_title):
                issues.append(
                    f"Primary {fmt_label} {primary_label} headline ('{entity_headline}') conflicts with og:title ('{og_title}')."
                )

    has_microdata_or_rdfa = bool(non_jsonld_entities)
    if script_count == 0 and not has_microdata_or_rdfa:
        issues.append("No JSON-LD structured data blocks were found in raw HTML.")
    elif not entity_checks:
        issues.append("No supported Schema.org entity types were found in structured data markup.")

    rendered_only_types: list[str] | None = None
    if rendered_types is not None:
        rendered_only_types = sorted(rendered_types - types)
        if rendered_only_types:
            issues.append(
                f"Rendered-only JSON-LD types detected after JavaScript execution: {', '.join(rendered_only_types)}."
            )

    # Extract sameAs authority signals and primary-entity topics/identifiers
    _, merged_id_nodes = _build_merged_id_maps(graph.id_index, base_url=base_url)
    self_targets = {
        normalize_url_for_comparison(u)
        for u in (base_url, canonical_url)
        if u
    }
    valid_same_as_urls: list[str] = []
    malformed_same_as_urls: list[str] = []
    for entity in graph.entities:
        raw_same_as = entity.node.get("sameAs")
        if raw_same_as is None:
            continue
        candidates = raw_same_as if isinstance(raw_same_as, list) else [raw_same_as]
        for cand in candidates:
            raw_cand = (
                cand.get("@id") or cand.get("url")
                if isinstance(cand, dict)
                else cand
            )
            normalized = normalize_http_url(raw_cand)
            if normalized:
                append_unique(valid_same_as_urls, normalized)
            elif isinstance(raw_cand, str) and raw_cand.strip():
                append_unique(malformed_same_as_urls, raw_cand.strip())
            elif raw_cand is not None and not isinstance(raw_cand, str):
                append_unique(malformed_same_as_urls, str(raw_cand))

    same_as_links: list[SameAsLink] = []
    authoritative_same_as: list[str] = []
    same_as_authorities: list[str] = []
    for bad_url in malformed_same_as_urls:
        same_as_links.append(
            SameAsLink(
                url=bad_url,
                authority=None,
                is_authoritative=False,
                is_self_referential=False,
                valid=False,
                error="Malformed sameAs URL",
            )
        )
        issues.append(f"Malformed sameAs URL '{bad_url}' is not a valid absolute HTTP(S) URL.")

    for sa_url in valid_same_as_urls:
        is_self = bool(self_targets) and normalize_url_for_comparison(sa_url) in self_targets
        authority, is_authoritative = classify_same_as_url(sa_url)
        same_as_links.append(
            SameAsLink(
                url=sa_url,
                authority=authority,
                is_authoritative=is_authoritative and not is_self,
                is_self_referential=is_self,
                valid=True,
            )
        )
        if is_self:
            issues.append(f"Self-referential sameAs URL '{sa_url}' points to the current page.")
        elif is_authoritative:
            append_unique(authoritative_same_as, sa_url)
            if authority:
                append_unique(same_as_authorities, authority)

    topic_entities: list[TopicEntity] = []
    seen_topic_keys: set[tuple[str, str | None, str | None, str | None]] = set()
    entity_identifiers: list[str] = []
    for primary_entity in primary_entities:
        p_node = primary_entity.node
        for relation in _TOPIC_RELATION_FIELDS:
            if relation in p_node:
                for topic in _extract_topic_entities_from_value(
                    relation,
                    p_node[relation],
                    merged_id_nodes,
                    base_url=base_url,
                ):
                    t_key = (topic.relation, topic.name, topic.entity_id, topic.url)
                    if t_key not in seen_topic_keys:
                        seen_topic_keys.add(t_key)
                        topic_entities.append(topic)
        if "identifier" in p_node:
            _extract_identifiers_from_value(p_node["identifier"], entity_identifiers)

    (
        is_accessible_for_free,
        paywall_declared,
        paywall_has_part_count,
        paywall_selector_checks,
        missing_paywall_selectors,
        invalid_paywall_selectors,
    ) = _validate_paywall_markup(
        graph,
        primary_entities,
        merged_id_nodes,
        base_url=base_url,
        soup=soup,
        issues=issues,
    )

    primary_checks = [check for check in entity_checks if check.is_primary]
    primary_content_checks = [
        check for check in primary_checks if check.entity_type not in SITE_WIDE_BOILERPLATE_TYPES
    ]
    if primary_content_checks:
        primary_entities_complete = all(check.complete for check in primary_content_checks)
    else:
        primary_entities_complete = bool(primary_checks) and all(
            check.complete for check in primary_checks
        )

    has_valid_jsonld = (
        script_count > 0
        and invalid_script_count == 0
        and valid_context_count == script_count
    )
    has_valid_non_jsonld_schema = script_count == 0 and any(
        check.source_format in ("microdata", "rdfa") and check.is_primary
        for check in entity_checks
    )
    schema_passed = (has_valid_jsonld or has_valid_non_jsonld_schema) and primary_entities_complete

    detected_formats = [fmt for fmt in _FORMAT_ORDER if fmt in detected_format_set]

    schema_findings = _build_schema_findings(
        base_url=base_url,
        script_count=script_count,
        invalid_script_count=invalid_script_count,
        valid_context_count=valid_context_count,
        has_microdata_or_rdfa=has_microdata_or_rdfa,
        entity_checks=entity_checks,
        rendered_only_types=rendered_only_types,
        same_as_links=same_as_links,
        missing_paywall_selectors=missing_paywall_selectors,
        invalid_paywall_selectors=invalid_paywall_selectors,
        issues=issues,
    )

    schema_report = SchemaReport(
        script_count=script_count,
        types=sorted(types),
        key_entities={entity: entity in types for entity in KEY_ENTITIES},
        invalid_script_count=invalid_script_count,
        passed=schema_passed,
        valid_context_count=valid_context_count,
        entity_checks=entity_checks,
        has_entity_links=has_entity_links,
        rendered_only_types=rendered_only_types,
        issues=issues,
        findings=schema_findings,
        detected_formats=detected_formats,
        opengraph=graph.opengraph,
        twitter_cards=graph.twitter_cards,
        dublin_core=graph.dublin_core,
        scholarly_citation=graph.scholarly_citation,
        authoritative_same_as=authoritative_same_as,
        same_as_authorities=same_as_authorities,
        same_as_links=same_as_links,
        topic_entities=topic_entities,
        entity_identifiers=entity_identifiers,
        is_accessible_for_free=is_accessible_for_free,
        paywall_declared=paywall_declared,
        paywall_has_part_count=paywall_has_part_count,
        paywall_selector_checks=paywall_selector_checks,
        missing_paywall_selectors=missing_paywall_selectors,
        invalid_paywall_selectors=invalid_paywall_selectors,
    )

    # Extract provenance signals from Microdata, RDFa, OpenGraph, Dublin Core,
    # Twitter Cards, and scholarly citation tags
    structured_authors: list[str] = []
    structured_grounded_authors: list[str] = []
    structured_author_profile_urls: list[str] = []
    structured_publishers: list[str] = []
    structured_same_as: list[str] = []
    structured_entity_ids: list[str] = []
    structured_license_urls: list[str] = []
    structured_acquire_license_urls: list[str] = []
    structured_credit_texts: list[str] = []
    structured_copyright_notices: list[str] = []
    structured_transcripts: list[str] = []
    structured_digital_source_types: list[str] = []
    structured_dates: dict[str, str | None] = {"published": None, "modified": None}

    _extract_structured_provenance(
        non_jsonld_entities,
        base_url=base_url,
        authors=structured_authors,
        grounded_authors=structured_grounded_authors,
        author_profile_urls=structured_author_profile_urls,
        publishers=structured_publishers,
        same_as=structured_same_as,
        entity_ids=structured_entity_ids,
        dates=structured_dates,
        id_index=graph.id_index,
        license_urls=structured_license_urls,
        acquire_license_urls=structured_acquire_license_urls,
        credit_texts=structured_credit_texts,
        copyright_notices=structured_copyright_notices,
        transcripts=structured_transcripts,
        digital_source_types=structured_digital_source_types,
    )

    primary_media_entities_missing_attribution: list[str] = []
    for primary_entity in primary_entities:
        primary_node = primary_entity.node
        media_types = [t for t in node_types(primary_node) if t in MEDIA_ENTITY_TYPES]
        if not media_types:
            continue
        initial_visited = (
            frozenset({primary_entity.entity_id}) if primary_entity.entity_id else frozenset()
        )
        has_attribution = any(
            _validate_property_value(
                primary_node.get(prop),
                graph.id_index,
                base_url=base_url,
                visited_ids=initial_visited,
            )[0]
            for prop in _MEDIA_ATTRIBUTION_FIELDS
        )
        if not has_attribution:
            label = media_types[0]
            if primary_entity.entity_id:
                label = f"{label} ({primary_entity.entity_id})"
            append_unique(primary_media_entities_missing_attribution, label)

    meta_authors: list[str] = []
    for author in (
        *graph.citation_authors,
        *graph.dc_authors,
        *graph.og_authors,
        *graph.twitter_authors,
    ):
        append_unique(meta_authors, author)

    meta_publishers: list[str] = []
    for pub in (
        *graph.citation_publishers,
        *graph.dc_publishers,
        *graph.og_publishers,
        *graph.twitter_publishers,
    ):
        append_unique(meta_publishers, pub)

    meta_published_date: str | None = None
    for key in _CITATION_PUBLISHED_DATE_KEYS:
        for raw_val in graph.scholarly_citation.get(key, ()):
            parsed_date = parse_metadata_date(raw_val)
            if parsed_date:
                meta_published_date = parsed_date
                break
        if meta_published_date:
            break
    if meta_published_date is None:
        meta_published_date = graph.dc_published_date or graph.og_published_date

    meta_modified_date: str | None = None
    for key in _CITATION_MODIFIED_DATE_KEYS:
        for raw_val in graph.scholarly_citation.get(key, ()):
            parsed_date = parse_metadata_date(raw_val)
            if parsed_date:
                meta_modified_date = parsed_date
                break
        if meta_modified_date:
            break
    if meta_modified_date is None:
        meta_modified_date = graph.dc_modified_date or graph.og_modified_date

    return ExtractedMetadata(
        schema_report=schema_report,
        detected_formats=detected_formats,
        opengraph=graph.opengraph,
        twitter_cards=graph.twitter_cards,
        dublin_core=graph.dublin_core,
        scholarly_citation=graph.scholarly_citation,
        structured_authors=structured_authors,
        structured_grounded_authors=structured_grounded_authors,
        structured_author_profile_urls=structured_author_profile_urls,
        structured_publishers=structured_publishers,
        structured_published_date=structured_dates["published"],
        structured_modified_date=structured_dates["modified"],
        structured_same_as=structured_same_as,
        structured_entity_ids=structured_entity_ids,
        structured_license_urls=structured_license_urls,
        structured_acquire_license_urls=structured_acquire_license_urls,
        structured_credit_texts=structured_credit_texts,
        structured_copyright_notices=structured_copyright_notices,
        structured_transcripts=structured_transcripts,
        structured_digital_source_types=structured_digital_source_types,
        primary_media_entities_missing_attribution=primary_media_entities_missing_attribution,
        meta_authors=meta_authors,
        meta_publishers=meta_publishers,
        meta_published_date=meta_published_date,
        meta_modified_date=meta_modified_date,
        graph=graph,
    )
