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


class AuditResponse(BaseModel):
    requested_url: str
    final_url: str
    robots: RobotsReport
    llms: LLMsReport
    javascript: JavaScriptReport
    schema_org: SchemaReport = Field(alias="schema")
    discovery: DiscoveryReport

    model_config = {"populate_by_name": True}
