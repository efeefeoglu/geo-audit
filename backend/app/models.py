from typing import Literal

from pydantic import AnyHttpUrl, BaseModel, Field


class AuditRequest(BaseModel):
    url: AnyHttpUrl


class AgentRule(BaseModel):
    agent: str
    status: Literal["allowed", "blocked", "unknown"]


class RobotsReport(BaseModel):
    url: str
    found: bool
    passed: bool
    agents: list[AgentRule]
    sitemaps: list[str] = Field(default_factory=list)
    error: str | None = None


class LLMsFileReport(BaseModel):
    url: str
    found: bool
    valid_markdown: bool
    has_h1: bool
    content_type: str | None = None
    byte_length: int | None = None
    truncated: bool = False
    has_blockquote_summary: bool = False
    section_count: int = 0
    link_count: int = 0
    issues: list[str] = Field(default_factory=list)
    error: str | None = None


class LLMsReport(BaseModel):
    passed: bool
    files: list[LLMsFileReport]


class JavaScriptReport(BaseModel):
    raw_word_count: int
    rendered_word_count: int | None
    raw_to_rendered_ratio: float | None
    js_reliant: bool | None
    rendering_available: bool = True
    error: str | None = None


class SchemaReport(BaseModel):
    script_count: int
    types: list[str]
    key_entities: dict[str, bool]
    invalid_script_count: int


class FeedLink(BaseModel):
    url: str
    type: str
    title: str | None = None


class DiscoveryReport(BaseModel):
    sitemap_url: str
    sitemap_source: Literal["robots", "default"]
    sitemap_found: bool
    sitemap_valid: bool
    sitemap_type: Literal["urlset", "sitemapindex"] | None = None
    url_count: int = 0
    latest_lastmod: str | None = None
    feeds: list[FeedLink] = Field(default_factory=list)
    passed: bool
    error: str | None = None


class ProvenanceReport(BaseModel):
    passed: bool
    canonical_url: str | None = None
    authors: list[str] = Field(default_factory=list)
    publishers: list[str] = Field(default_factory=list)
    published_date: str | None = None
    modified_date: str | None = None
    last_modified: str | None = None
    same_as: list[str] = Field(default_factory=list)
    entity_ids: list[str] = Field(default_factory=list)


class AuditResponse(BaseModel):
    requested_url: str
    final_url: str
    robots: RobotsReport
    llms: LLMsReport
    javascript: JavaScriptReport
    schema_org: SchemaReport = Field(alias="schema")
    provenance: ProvenanceReport
    discovery: DiscoveryReport

    model_config = {"populate_by_name": True}
