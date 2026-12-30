"""Unit tests for curated Schema.org subtype registry, strict stub filtering, and nested rule engine."""

import json

import pytest

from app.auditor import extract_schema
from app.metadata_validator import (
    ENTITY_REQUIRED_PROPERTIES,
    KEY_ENTITIES,
    SCHEMA_SUBTYPE_PARENTS,
    _has_structured_party_link,
    _node_defines_properties_beyond_id,
    _resolve_id_reference,
    _validate_property_value,
    is_schema_subtype_of,
    resolve_schema_rule_type,
)
from app.provenance import _is_non_stub_node


def _wrap_jsonld(payload: object) -> str:
    return (
        "<html><head>"
        f'<script type="application/ld+json">{json.dumps(payload)}</script>'
        "</head><body><h1>Test</h1></body></html>"
    )


# ---------------------------------------------------------------------------
# 1. Expanded curated type registry & subtype resolution
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("entity_type", "payload", "expected_resolved"),
    [
        (
            "LocalBusiness",
            {
                "@context": "https://schema.org",
                "@type": "LocalBusiness",
                "name": "Corner Bakery",
                "address": {"@type": "PostalAddress", "streetAddress": "123 Main St"},
            },
            "LocalBusiness",
        ),
        (
            "Restaurant",
            {
                "@context": "https://schema.org",
                "@type": "Restaurant",
                "name": "Bistro Nine",
                "address": {"@type": "PostalAddress", "streetAddress": "45 Oak Ave"},
            },
            "LocalBusiness",
        ),
        (
            "Event",
            {
                "@context": "https://schema.org",
                "@type": "Event",
                "name": "AI Search Summit",
                "startDate": "2026-09-15T09:00:00Z",
                "location": {"@type": "Place", "name": "Moscone Center"},
            },
            "Event",
        ),
        (
            "MusicEvent",
            {
                "@context": "https://schema.org",
                "@type": "MusicEvent",
                "name": "Summer Jazz Night",
                "startDate": "2026-07-20",
                "location": {"@type": "Place", "name": "Town Hall"},
            },
            "Event",
        ),
        (
            "Course",
            {
                "@context": "https://schema.org",
                "@type": "Course",
                "name": "Structured Data 101",
                "description": "Hands-on guide to Schema.org markup.",
            },
            "Course",
        ),
        (
            "ClaimReview",
            {
                "@context": "https://schema.org",
                "@type": "ClaimReview",
                "claimReviewed": "The earth is flat.",
                "reviewRating": {"@type": "Rating", "ratingValue": "1", "alternateName": "False"},
            },
            "ClaimReview",
        ),
        (
            "Recipe",
            {
                "@context": "https://schema.org",
                "@type": "Recipe",
                "name": "Sourdough Bread",
                "recipeIngredient": ["500g flour", "350g water", "10g salt"],
                "recipeInstructions": [{"@type": "HowToStep", "text": "Mix and ferment."}],
            },
            "Recipe",
        ),
        (
            "QAPage",
            {
                "@context": "https://schema.org",
                "@type": "QAPage",
                "mainEntity": {
                    "@type": "Question",
                    "name": "How do I validate JSON-LD?",
                    "acceptedAnswer": {"@type": "Answer", "text": "Use a Schema.org validator."},
                },
            },
            "QAPage",
        ),
        (
            "WebApplication",
            {
                "@context": "https://schema.org",
                "@type": "WebApplication",
                "name": "GEO Audit Studio",
                "applicationCategory": "DeveloperApplication",
            },
            "WebApplication",
        ),
        (
            "MobileApplication",
            {
                "@context": "https://schema.org",
                "@type": "MobileApplication",
                "name": "GEO Mobile",
                "applicationCategory": "UtilitiesApplication",
            },
            "SoftwareApplication",
        ),
        (
            "NewsMediaOrganization",
            {
                "@context": "https://schema.org",
                "@type": "NewsMediaOrganization",
                "name": "Daily Chronicle",
                "url": "https://chronicle.example",
            },
            "NewsMediaOrganization",
        ),
        (
            "Review",
            {
                "@context": "https://schema.org",
                "@type": "Review",
                "itemReviewed": {"@type": "Book", "name": "Clean Code"},
                "reviewRating": {"@type": "Rating", "ratingValue": "5"},
            },
            "Review",
        ),
        (
            "WebPage",
            {
                "@context": "https://schema.org",
                "@type": "WebPage",
                "name": "About Our Team",
            },
            "WebPage",
        ),
        (
            "ProfilePage",
            {
                "@context": "https://schema.org",
                "@type": "ProfilePage",
                "mainEntity": {"@type": "Person", "name": "Ada Lovelace"},
            },
            "ProfilePage",
        ),
        (
            "ItemList",
            {
                "@context": "https://schema.org",
                "@type": "ItemList",
                "itemListElement": [{"@type": "ListItem", "position": 1, "name": "First"}],
            },
            "ItemList",
        ),
    ],
)
def test_curated_types_and_subtypes_pass_when_complete(
    entity_type: str,
    payload: dict[str, object],
    expected_resolved: str,
):
    report = extract_schema(_wrap_jsonld(payload))
    assert report.passed is True, f"Expected pass for {entity_type}, issues={report.issues}"
    checks = [c for c in report.entity_checks if c.entity_type == entity_type]
    assert len(checks) == 1
    assert checks[0].is_primary is True
    assert checks[0].complete is True
    assert checks[0].missing_properties == []
    assert checks[0].resolved_type == expected_resolved


def test_curated_subtypes_fail_when_inherited_required_properties_missing():
    # Restaurant inherits required ("name", "address") from LocalBusiness
    html = _wrap_jsonld(
        {
            "@context": "https://schema.org",
            "@type": "Restaurant",
            "name": "Missing Address Cafe",
        }
    )
    report = extract_schema(html)
    assert report.passed is False
    checks = {c.entity_type: c for c in report.entity_checks}
    assert checks["Restaurant"].complete is False
    assert checks["Restaurant"].resolved_type == "LocalBusiness"
    assert checks["Restaurant"].missing_properties == ["address"]


def test_subtype_resolution_helpers_handle_multihop_and_cycles():
    assert resolve_schema_rule_type("Restaurant") == "LocalBusiness"
    assert resolve_schema_rule_type("MobileApplication") == "SoftwareApplication"
    assert resolve_schema_rule_type("LiveBlogPosting") == "BlogPosting"
    assert resolve_schema_rule_type("Car") == "Product"
    assert resolve_schema_rule_type("UnlistedCustomType") == "Thing"
    assert is_schema_subtype_of("LiveBlogPosting", "Article") is True
    assert is_schema_subtype_of("NewsMediaOrganization", "Organization") is True
    assert is_schema_subtype_of("Restaurant", "LocalBusiness") is True
    assert is_schema_subtype_of("Event", "Article") is False
    assert all(k in ENTITY_REQUIRED_PROPERTIES for k in KEY_ENTITIES)
    assert "Restaurant" in SCHEMA_SUBTYPE_PARENTS


# ---------------------------------------------------------------------------
# 2. Baseline Thing fallback for valid unrecognized Schema.org types
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("field_name,field_value", [
    ("name", "The Pragmatic Programmer"),
    ("headline", "Breaking Scientific Discovery"),
    ("url", "https://example.com/books/pragmatic"),
])
def test_unrecognized_valid_schema_type_passes_baseline_thing_check(field_name: str, field_value: str):
    html = _wrap_jsonld(
        {
            "@context": "https://schema.org",
            "@type": "Book",
            field_name: field_value,
        }
    )
    report = extract_schema(html)
    assert report.passed is True
    assert not any(
        "No supported Schema.org entity types were found" in issue for issue in report.issues
    )
    checks = {c.entity_type: c for c in report.entity_checks}
    assert checks["Book"].is_primary is True
    assert checks["Book"].complete is True
    assert checks["Book"].resolved_type == "Thing"
    assert checks["Book"].missing_properties == []


def test_unrecognized_valid_schema_type_without_baseline_fields_fails():
    html = _wrap_jsonld(
        {
            "@context": "https://schema.org",
            "@type": "Book",
            "isbn": "978-0135957059",
        }
    )
    report = extract_schema(html)
    assert report.passed is False
    assert not any(
        "No supported Schema.org entity types were found" in issue for issue in report.issues
    )
    checks = {c.entity_type: c for c in report.entity_checks}
    assert checks["Book"].complete is False
    assert checks["Book"].resolved_type == "Thing"
    assert checks["Book"].missing_properties == ["name|headline|url"]


# ---------------------------------------------------------------------------
# 3. Strict stub filtering (ignoring @id, @type, @context, @graph)
# ---------------------------------------------------------------------------


def test_type_only_stubs_rejected_by_property_and_link_helpers():
    person_stub = {"@type": "Person"}
    offer_stub = {"@type": "Offer"}
    id_type_stub = {"@id": "#author", "@type": "Person"}
    id_index = {"#author": [id_type_stub]}

    assert _validate_property_value(person_stub, {}) == (False, False)
    assert _validate_property_value(offer_stub, {}) == (False, False)
    assert _validate_property_value(id_type_stub, id_index)[0] is False
    assert _node_defines_properties_beyond_id(id_type_stub, id_index) is False
    assert _node_defines_properties_beyond_id(person_stub, {}) is False
    assert _resolve_id_reference("#author", id_index)[0] is False
    assert _has_structured_party_link(person_stub, {}) is False
    assert _has_structured_party_link(id_type_stub, id_index) is False
    assert _is_non_stub_node(id_type_stub) is False
    assert _is_non_stub_node({"@id": "#author", "@type": "Person", "@context": "https://schema.org"}) is False
    assert _is_non_stub_node({"@id": "#author", "@type": "Person", "name": "Ada"}) is True


def test_article_with_type_only_author_stub_fails_completeness_and_entity_links():
    html = _wrap_jsonld(
        {
            "@context": "https://schema.org",
            "@type": "Article",
            "headline": "Stub Author Test",
            "datePublished": "2026-01-15",
            "author": {"@id": "#author", "@type": "Person"},
        }
    )
    report = extract_schema(html)
    assert report.passed is False
    assert report.has_entity_links is False
    checks = {c.entity_type: c for c in report.entity_checks if c.is_primary}
    assert checks["Article"].complete is False
    assert checks["Article"].missing_properties == ["author"]


def test_product_with_type_only_offer_stub_fails_offers():
    html = _wrap_jsonld(
        {
            "@context": "https://schema.org",
            "@type": "Product",
            "name": "Stub Widget",
            "offers": {"@type": "Offer"},
        }
    )
    report = extract_schema(html)
    assert report.passed is False
    checks = {c.entity_type: c for c in report.entity_checks if c.is_primary}
    assert checks["Product"].complete is False
    assert "offers" in checks["Product"].missing_properties


# ---------------------------------------------------------------------------
# 4. Declarative nested rules for compound entities
# ---------------------------------------------------------------------------


def test_faqpage_nested_rules_inline_and_via_id_references():
    # Missing acceptedAnswer.text
    incomplete = extract_schema(
        _wrap_jsonld(
            {
                "@context": "https://schema.org",
                "@type": "FAQPage",
                "mainEntity": [{"@type": "Question", "name": "What is GEO?"}],
            }
        )
    )
    assert incomplete.passed is False
    faq_check = next(c for c in incomplete.entity_checks if c.entity_type == "FAQPage")
    assert faq_check.complete is False
    assert "mainEntity.acceptedAnswer.text" in faq_check.missing_properties

    # Valid via @id references
    via_id = extract_schema(
        _wrap_jsonld(
            {
                "@context": "https://schema.org",
                "@graph": [
                    {"@type": "FAQPage", "mainEntity": [{"@id": "#q1"}]},
                    {
                        "@id": "#q1",
                        "@type": "Question",
                        "name": "What is GEO?",
                        "acceptedAnswer": {"@id": "#a1"},
                    },
                    {"@id": "#a1", "@type": "Answer", "text": "Generative Engine Optimization."},
                ],
            }
        )
    )
    assert via_id.passed is True
    faq_ok = next(c for c in via_id.entity_checks if c.entity_type == "FAQPage")
    assert faq_ok.complete is True
    assert faq_ok.missing_properties == []


def test_qapage_nested_rules_accept_accepted_or_suggested_answer():
    # Valid with suggestedAnswer via @id
    with_suggested = extract_schema(
        _wrap_jsonld(
            {
                "@context": "https://schema.org",
                "@graph": [
                    {"@type": "QAPage", "mainEntity": {"@id": "#question"}},
                    {
                        "@id": "#question",
                        "@type": "Question",
                        "name": "Best way to test JSON-LD?",
                        "suggestedAnswer": [{"@id": "#ans-1"}],
                    },
                    {"@id": "#ans-1", "@type": "Answer", "text": "Run automated unit tests."},
                ],
            }
        )
    )
    assert with_suggested.passed is True

    # Missing both acceptedAnswer and suggestedAnswer
    missing_answer = extract_schema(
        _wrap_jsonld(
            {
                "@context": "https://schema.org",
                "@type": "QAPage",
                "mainEntity": {"@type": "Question", "name": "Unanswered?"},
            }
        )
    )
    assert missing_answer.passed is False
    qa_check = next(c for c in missing_answer.entity_checks if c.entity_type == "QAPage")
    assert "mainEntity.acceptedAnswer.text" in qa_check.missing_properties


def test_product_nested_rules_offer_aggregate_offer_and_aggregate_rating():
    # Offer missing priceCurrency
    missing_currency = extract_schema(
        _wrap_jsonld(
            {
                "@context": "https://schema.org",
                "@type": "Product",
                "name": "Pro Widget",
                "offers": {"@type": "Offer", "price": "29.99"},
            }
        )
    )
    assert missing_currency.passed is False
    prod_check = next(c for c in missing_currency.entity_checks if c.entity_type == "Product")
    assert prod_check.missing_properties == ["offers.priceCurrency"]
    assert any("offers.priceCurrency" in issue for issue in missing_currency.issues)

    # AggregateOffer valid with lowPrice + priceCurrency and valid AggregateRating via @id
    valid_agg = extract_schema(
        _wrap_jsonld(
            {
                "@context": "https://schema.org",
                "@graph": [
                    {
                        "@type": "Product",
                        "name": "Bundle Widget",
                        "offers": {"@id": "#agg-offer"},
                        "aggregateRating": {"@id": "#agg-rating"},
                    },
                    {
                        "@id": "#agg-offer",
                        "@type": "AggregateOffer",
                        "lowPrice": "19.99",
                        "priceCurrency": "USD",
                    },
                    {
                        "@id": "#agg-rating",
                        "@type": "AggregateRating",
                        "ratingValue": "4.7",
                        "ratingCount": 120,
                    },
                ],
            }
        )
    )
    assert valid_agg.passed is True

    # AggregateRating missing reviewCount/ratingCount fails
    bad_rating = extract_schema(
        _wrap_jsonld(
            {
                "@context": "https://schema.org",
                "@type": "Product",
                "name": "Rated Widget",
                "offers": {"@type": "Offer", "price": "15.00", "priceCurrency": "USD"},
                "aggregateRating": {"@type": "AggregateRating", "ratingValue": "4.5"},
            }
        )
    )
    assert bad_rating.passed is False
    bad_prod = next(c for c in bad_rating.entity_checks if c.entity_type == "Product")
    assert "aggregateRating.reviewCount|ratingCount" in bad_prod.missing_properties


def test_howto_nested_rules_step_and_section():
    # HowToStep missing text
    bad_step = extract_schema(
        _wrap_jsonld(
            {
                "@context": "https://schema.org",
                "@type": "HowTo",
                "name": "Brew Coffee",
                "step": [{"@type": "HowToStep", "name": "Step 1"}],
            }
        )
    )
    assert bad_step.passed is False
    ht_check = next(c for c in bad_step.entity_checks if c.entity_type == "HowTo")
    assert "step.text" in ht_check.missing_properties

    # Valid HowToStep
    good_step = extract_schema(
        _wrap_jsonld(
            {
                "@context": "https://schema.org",
                "@type": "HowTo",
                "name": "Brew Coffee",
                "step": [{"@type": "HowToStep", "text": "Pour hot water over grounds."}],
            }
        )
    )
    assert good_step.passed is True

    # Valid HowToSection with populated itemListElement
    good_section = extract_schema(
        _wrap_jsonld(
            {
                "@context": "https://schema.org",
                "@type": "HowTo",
                "name": "Brew Coffee",
                "step": [
                    {
                        "@type": "HowToSection",
                        "name": "Preparation",
                        "itemListElement": [{"@type": "HowToStep", "text": "Grind beans."}],
                    }
                ],
            }
        )
    )
    assert good_section.passed is True


def test_breadcrumblist_nested_rules():
    # Missing position
    missing_pos = extract_schema(
        _wrap_jsonld(
            {
                "@context": "https://schema.org",
                "@type": "BreadcrumbList",
                "itemListElement": [{"@type": "ListItem", "name": "Home"}],
            }
        )
    )
    assert missing_pos.passed is False
    bc_check = next(c for c in missing_pos.entity_checks if c.entity_type == "BreadcrumbList")
    assert "itemListElement.position" in bc_check.missing_properties

    # Valid with position and item (no name)
    valid_bc = extract_schema(
        _wrap_jsonld(
            {
                "@context": "https://schema.org",
                "@type": "BreadcrumbList",
                "itemListElement": [
                    {"@type": "ListItem", "position": 1, "item": "https://example.com/"},
                    {"@type": "ListItem", "position": 2, "name": "Docs"},
                ],
            }
        )
    )
    assert valid_bc.passed is True


# ---------------------------------------------------------------------------
# 5. Article & subtype ISO 8601 datePublished validation
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("article_type", ["Article", "NewsArticle", "LiveBlogPosting"])
@pytest.mark.parametrize("bad_date", ["June 1, 2026", "2026/06/01", "not-a-date", "2026-13-45"])
def test_article_and_subtypes_reject_non_iso_date_published(article_type: str, bad_date: str):
    report = extract_schema(
        _wrap_jsonld(
            {
                "@context": "https://schema.org",
                "@type": article_type,
                "headline": "ISO Date Check",
                "author": {"@type": "Person", "name": "Grace Hopper"},
                "datePublished": bad_date,
            }
        )
    )
    assert report.passed is False
    check = next(c for c in report.entity_checks if c.entity_type == article_type)
    assert check.complete is False
    assert "datePublished" in check.missing_properties
    assert any("ISO 8601 datePublished" in issue for issue in report.issues)


@pytest.mark.parametrize("good_date", ["2026-06-01", "2026-06-01T14:30:00Z", "2026-06-01T14:30:00+02:00"])
def test_article_accepts_valid_iso_date_published(good_date: str):
    report = extract_schema(
        _wrap_jsonld(
            {
                "@context": "https://schema.org",
                "@type": "LiveBlogPosting",
                "headline": "Valid ISO Date Check",
                "author": {"@type": "Person", "name": "Grace Hopper"},
                "datePublished": good_date,
            }
        )
    )
    assert report.passed is True
    check = next(c for c in report.entity_checks if c.entity_type == "LiveBlogPosting")
    assert check.complete is True
    assert check.resolved_type == "BlogPosting"


# ---------------------------------------------------------------------------
# 6. Cycle safety during nested compound-entity @id traversal
# ---------------------------------------------------------------------------


def test_cyclic_id_references_in_compound_entities_terminate_safely():
    html = _wrap_jsonld(
        {
            "@context": "https://schema.org",
            "@graph": [
                {
                    "@id": "#faq",
                    "@type": "FAQPage",
                    "mainEntity": [{"@id": "#q1"}],
                },
                {
                    "@id": "#q1",
                    "@type": "Question",
                    "name": "Cyclic Question?",
                    "acceptedAnswer": {"@id": "#q1"},
                },
            ],
        }
    )
    report = extract_schema(html)
    assert report.passed is False
    faq_check = next(c for c in report.entity_checks if c.entity_type == "FAQPage")
    assert faq_check.complete is False
    assert "mainEntity.acceptedAnswer.text" in faq_check.missing_properties
