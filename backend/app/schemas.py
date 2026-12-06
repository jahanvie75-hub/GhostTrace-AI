from datetime import datetime
from pydantic import BaseModel, Field


class Event(BaseModel):
    id: str
    ts: datetime
    source: str
    event_type: str
    user: str = ""
    ip: str = ""
    host: str = ""
    description: str = ""
    bytes: int = 0
    score: int = 0
    severity: str = "Low"
    suspicious: bool = False
    stage: str = ""
    reasons: list[str] = Field(default_factory=list)
    confidence: int = 0
    raw: str = ""
    kind: str = "observed"  # always observed: events come straight from logs


class Link(BaseModel):
    source_event: str
    target_event: str
    shared: list[str]
    confidence: int
    kind: str = "inferred"  # relationships are AI/engine inferences, not facts


class Entity(BaseModel):
    id: str
    name: str
    type: str
    risk: int
    events: list[str]


class Edge(BaseModel):
    source: str
    target: str
    events: list[str]


class Evidence(BaseModel):
    id: str
    event_id: str
    source: str
    ts: datetime
    type: str
    description: str
    relevance: int
    confidence: int
    raw: str


class Narrative(BaseModel):
    summary: str
    confidence: str
    uncertainty: str
    missing_evidence: list[str]
    recommendations: list[str]


class Analysis(BaseModel):
    engine: str
    events: list[Event]
    chain: list[str]
    stages: list[str]
    links: list[Link]
    entities: list[Entity]
    edges: list[Edge]
    evidence: list[Evidence]
    risk_score: int
    risk_level: str
    narrative: Narrative


class InvestigationSummary(BaseModel):
    id: str
    name: str
    description: str = ""
    data_source: str = ""
    simulated: bool = False
    created_at: datetime
    events: int
    suspicious: int
    risk_score: int
    risk_level: str
    status: str


class Investigation(InvestigationSummary):
    analysis: Analysis
