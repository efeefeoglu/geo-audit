from typing import Literal

from pydantic import AnyHttpUrl, BaseModel, Field


class AuditRequest(BaseModel):
    url: AnyHttpUrl


class AgentRule(BaseModel):
    agent: str
    status: Literal["allowed", "blocked", "unknown"]
    category: Literal["search", "training"] = "search"


class PageDirective(BaseModel):
    source: Literal["x-robots-tag", "meta"]
    directive: Literal["noindex", "noai", "noimageai", "nosnippet", "none"]
    target: str | None = None


class RobotsReport(BaseModel):
    url: str
    found: bool
    passed: bool
    agents: list[AgentRule]
    evaluated_url: str | None = None
    search_passed: bool = True
    training_passed: bool = True
    page_directives: list[PageDirective] = Field(default_factory=list)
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

    model_config = {"populate_by_name": True}
