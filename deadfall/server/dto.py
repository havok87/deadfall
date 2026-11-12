from __future__ import annotations

from datetime import datetime
from typing import Any, Generic, Literal, Optional, TypeVar

from pydantic import BaseModel, Field

T = TypeVar("T")


class PaginatedResponse(BaseModel, Generic[T]):
    items: list[T]
    total: int
    page: int
    page_size: int
    has_next: bool


class TaskSummary(BaseModel):
    id: int
    name: str
    status: str
    paused: bool = False
    company_id: Optional[int] = None
    exploration_id: Optional[int] = None
    created_at: datetime
    updated_at: datetime


class AssetCounts(BaseModel):
    total: int = 0
    by_type: dict[str, int] = Field(default_factory=dict)
    by_company: dict[int, int] = Field(default_factory=dict)


class FindingGroup(BaseModel):
    vulnclass: Optional[str] = None
    severity: str
    count: int
    finding_ids: list[int] = Field(default_factory=list)


class FindingStats(BaseModel):
    total: int = 0
    by_severity: dict[str, int] = Field(default_factory=dict)
    by_status: dict[str, int] = Field(default_factory=dict)
    groups: list[FindingGroup] = Field(default_factory=list)


class FindingTree(BaseModel):
    finding_id: int
    name: str
    severity: Literal["critical", "high", "medium", "low", "info"]
    asset_ids: list[int] = Field(default_factory=list)
    children: list[FindingTree] = Field(default_factory=list)


class ExplorationGraph(BaseModel):
    exploration_id: int
    nodes: list[dict[str, Any]] = Field(default_factory=list)
    edges: list[dict[str, Any]] = Field(default_factory=list)


class HealthResponse(BaseModel):
    status: str
    version: str
    uptime_seconds: float
    db_connected: bool


class StatsResponse(BaseModel):
    tasks_running: int = 0
    tasks_queued: int = 0
    findings_total: int = 0
    assets_total: int = 0
    ws_connections: int = 0


class AuthStatus(BaseModel):
    authenticated: bool
    user: Optional[str] = None
    roles: list[str] = Field(default_factory=list)


class TokenPair(BaseModel):
    access_token: str
    refresh_token: str
    expires_at: datetime


class LogEntry(BaseModel):
    id: int
    created_at: datetime
    level: str
    tag: Optional[str] = None
    text: str


class LogStream(BaseModel):
    entries: list[LogEntry] = Field(default_factory=list)
    cursor: Optional[int] = None
    has_more: bool = False


class ChatMessage(BaseModel):
    role: Literal["user", "assistant", "system"]
    content: str
    metadata: Optional[dict[str, Any]] = None
    created_at: Optional[datetime] = None


class ChatChunk(BaseModel):
    delta: str
    done: bool = False
    metadata: Optional[dict[str, Any]] = None


class ErrorResponse(BaseModel):
    error: str
    detail: Optional[str] = None
    code: Optional[str] = None
