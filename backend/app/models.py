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


class EntityCheck(BaseModel):
    entity_type: str
    complete: bool
    missing_properties: list[str] = Field(default_factory=list)
    has_entity_links: bool = False


class SchemaReport(BaseModel):
    script_count: int
    types: list[str]
    key_entities: dict[str, bool]
    invalid_script_count: int
    passed: bool = False
    valid_context_count: int = 0
    entity_checks: list[EntityCheck] = Field(default_factory=list)
    has_entity_links: bool = False
    rendered_only_types: list[str] | None = None
    issues: list[str] = Field(default_factory=list)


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
