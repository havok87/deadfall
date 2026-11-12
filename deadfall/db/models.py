from __future__ import annotations

from datetime import datetime
from typing import Literal, Optional

from pydantic import BaseModel, Field


# ---------------------------------------------------------------------------
# Companies & Scope
# ---------------------------------------------------------------------------


class Company(BaseModel):
    id: int
    name: str
    nkey: str
    logo: Optional[str] = None
    created_at: datetime
    updated_at: datetime


class CompanyScope(BaseModel):
    id: int
    company_id: int
    kind: str
    domain: Optional[str] = None
    net: Optional[str] = None
    value: Optional[str] = None
    raw: Optional[str] = None
    reason: Optional[str] = None
    created_at: datetime


# ---------------------------------------------------------------------------
# Assets
# ---------------------------------------------------------------------------


class Asset(BaseModel):
    id: int
    type: str
    company_id: Optional[int] = None
    company_source: Optional[str] = None
    task_ids: list[int] = Field(default_factory=list)
    domain: Optional[str] = None
    root_domain: Optional[str] = None
    ip: Optional[str] = None
    c_segment: Optional[str] = None
    port: Optional[int] = None
    icp: Optional[str] = None
    bound_domains: list[str] = Field(default_factory=list)
    open_ports: list[int] = Field(default_factory=list)
    record_type: Optional[str] = None
    record_value: Optional[str] = None
    bundle_id: Optional[str] = None
    app_name: Optional[str] = None
    category: Optional[str] = None
    app_description: Optional[str] = None
    app_icp: Optional[str] = None
    url: Optional[str] = None
    service_type: Optional[str] = None
    service_name: Optional[str] = None
    favicon_mmh3: Optional[str] = None
    status_code: Optional[int] = None
    content_length: Optional[int] = None
    page_title: Optional[str] = None
    technologies: list[str] = Field(default_factory=list)
    auth: Optional[str] = None
    method: Optional[str] = None
    params: Optional[str] = None
    extra: Optional[dict] = None
    created_at: datetime
    last_seen: Optional[datetime] = None
    updated_at: datetime


class AssetInterceptRule(BaseModel):
    id: int
    enabled: bool = True
    kind: str
    pattern: str
    note: Optional[str] = None
    builtin: bool = False
    created_at: datetime
    updated_at: datetime


# ---------------------------------------------------------------------------
# Explorations
# ---------------------------------------------------------------------------


class Exploration(BaseModel):
    id: int
    description: Optional[str] = None
    goal: Optional[str] = None
    status: str
    round_no: int = 0
    created_at: datetime
    updated_at: datetime


class ExplorationNode(BaseModel):
    id: int
    exploration_id: int
    kind: str
    payload: Optional[dict] = None
    priority: int = 0
    state: str
    origin: Optional[str] = None
    owner: Optional[str] = None
    blocked_reason: Optional[str] = None
    delete_reason: Optional[str] = None
    content_version: int = 0
    cold_since_round: Optional[int] = None
    created_at: datetime
    updated_at: datetime
    completed_at: Optional[datetime] = None


class ExplorationEdge(BaseModel):
    exploration_id: int
    src_id: int
    dst_id: int
    rel: str
    created_at: datetime


class ExplorationAnchor(BaseModel):
    node_id: int
    asset_id: int


# ---------------------------------------------------------------------------
# Task Constraints
# ---------------------------------------------------------------------------


class TaskConstraint(BaseModel):
    id: int
    exploration_id: int
    kind: str
    text: str
    origin: Optional[str] = None
    created_at: datetime
    updated_at: datetime


# ---------------------------------------------------------------------------
# Activity & Sessions
# ---------------------------------------------------------------------------


class Activity(BaseModel):
    id: int
    exploration_id: Optional[int] = None
    node_id: Optional[int] = None
    worker: Optional[str] = None
    kind: str
    tool: Optional[str] = None
    tool_use_id: Optional[str] = None
    is_error: bool = False
    summary: Optional[str] = None
    detail: Optional[str] = None
    metadata: Optional[dict] = None
    input_tokens: int = 0
    output_tokens: int = 0
    cache_read_tokens: int = 0
    cache_write_tokens: int = 0
    main_seg: Optional[int] = None
    created_at: datetime


class MainSession(BaseModel):
    exploration_id: int
    seq: int
    created_at: datetime


# ---------------------------------------------------------------------------
# Settings
# ---------------------------------------------------------------------------


class Setting(BaseModel):
    key: str
    value: Optional[str] = None
    updated_at: datetime


# ---------------------------------------------------------------------------
# LLM Profiles
# ---------------------------------------------------------------------------


class LlmProfile(BaseModel):
    id: int
    name: str
    format: Optional[str] = None
    base_url: Optional[str] = None
    proxy: Optional[str] = None
    model: str
    api_key: Optional[str] = None
    api_key_hint: Optional[str] = None
    rate_per_second: Optional[int] = None
    rate_per_minute: Optional[int] = None
    context_window_k: Optional[int] = None
    reasoning_effort: Optional[str] = None
    thinking_type: Optional[str] = None
    is_default: bool = False
    priority: int = 0
    pool_exclude: bool = False
    streaming: bool = True
    max_tokens: Optional[int] = None
    max_tokens_field: Optional[str] = None
    session_header_key: Optional[str] = None
    retry_connect_attempts: int = 0
    retry_connect_interval_ms: int = 0
    retry_empty_attempts: int = 0
    retry_empty_interval_ms: int = 0
    retry_stream_attempts: int = 0
    retry_stream_interval_ms: int = 0
    created_at: datetime
    updated_at: datetime


class LlmProfileHealth(BaseModel):
    profile_id: int
    fails: int = 0
    trips: int = 0
    open_until: Optional[datetime] = None
    last_error: Optional[str] = None
    last_at: Optional[datetime] = None


# ---------------------------------------------------------------------------
# Tasks
# ---------------------------------------------------------------------------


class TaskCategory(BaseModel):
    id: int
    name: str
    nkey: str
    created_at: datetime
    updated_at: datetime


class Task(BaseModel):
    id: int
    name: str
    category_id: Optional[int] = None
    description: Optional[str] = None
    goal: Optional[str] = None
    exploration_id: Optional[int] = None
    status: str
    paused: bool = False
    queued: bool = False
    queued_at: Optional[datetime] = None
    queue_mode: Optional[str] = None
    llm_profile_id: Optional[int] = None
    active_llm_profile_id: Optional[int] = None
    llm_chain_revision: int = 0
    llm_rotate: bool = False
    company_id: Optional[int] = None
    parent_ref: Optional[str] = None
    timeout_seconds: Optional[int] = None
    plan_heartbeat_seconds: Optional[int] = None
    plan_quiet_mode: bool = False
    coverage_enabled: bool = False
    pinned_at: Optional[datetime] = None
    first_run_at: Optional[datetime] = None
    deadline_at: Optional[datetime] = None
    archived_at: Optional[datetime] = None
    deleted_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    paused_at: Optional[datetime] = None
    created_at: datetime
    updated_at: datetime


class TaskArchive(BaseModel):
    id: int
    task_id: int
    state: str
    phase: Optional[str] = None
    progress: Optional[int] = None
    error: Optional[str] = None
    warnings: list[str] = Field(default_factory=list)
    format_version: int
    archive_path: Optional[str] = None
    sha256: Optional[str] = None
    original_size: Optional[int] = None
    compressed_size: Optional[int] = None
    task_name: Optional[str] = None
    task_description: Optional[str] = None
    task_goal: Optional[str] = None
    original_status: Optional[str] = None
    category_id_snapshot: Optional[int] = None
    category_name_snapshot: Optional[str] = None
    source_task_ids: list[int] = Field(default_factory=list)
    remaining_timeout_seconds: Optional[int] = None
    data_counts: Optional[dict] = None
    aggregate_stats: Optional[dict] = None
    archived_at: Optional[datetime] = None
    requested_at: Optional[datetime] = None
    created_at: datetime
    updated_at: datetime


class TaskTemplate(BaseModel):
    id: int
    name: str
    nkey: str
    description: Optional[str] = None
    goal: Optional[str] = None
    category_id: Optional[int] = None
    intercept_rules: Optional[dict] = None
    created_at: datetime
    updated_at: datetime


class TaskRelation(BaseModel):
    task_id: int
    source_task_id: int
    created_at: datetime


class TaskAssetLink(BaseModel):
    task_id: int
    asset_id: int
    source: Optional[str] = None
    source_summary: Optional[str] = None
    source_node_id: Optional[int] = None
    created_at: datetime
    updated_at: datetime


class TaskLlmProfile(BaseModel):
    task_id: int
    profile_id: int
    position: int = 0
    status: Optional[str] = None
    last_error: Optional[str] = None
    exhausted_at: Optional[datetime] = None
    created_at: datetime
    updated_at: datetime


class TaskScope(BaseModel):
    id: int
    task_id: int
    kind: str
    company_id: Optional[int] = None
    domain: Optional[str] = None
    net: Optional[str] = None
    value: Optional[str] = None
    source: Optional[str] = None
    reason: Optional[str] = None
    created_at: datetime


class TaskInterceptRule(BaseModel):
    id: int
    task_id: int
    enabled: bool = True
    action: str
    kind: str
    pattern: str
    note: Optional[str] = None
    created_at: datetime
    updated_at: datetime


class TaskCredential(BaseModel):
    id: int
    task_id: int
    domain: Optional[str] = None
    username: Optional[str] = None
    password: Optional[str] = None
    source: Optional[str] = None
    note: Optional[str] = None
    created_at: datetime
    updated_at: datetime


# ---------------------------------------------------------------------------
# Agents
# ---------------------------------------------------------------------------


class Agent(BaseModel):
    id: int
    key: str
    name: str
    description: Optional[str] = None
    role: Optional[str] = None
    builtin: bool = False
    enabled: bool = True
    llm_profile_id: Optional[int] = None
    current_prompt_id: Optional[int] = None
    max_turns: Optional[int] = None
    run_seconds: Optional[int] = None
    web_search: bool = False
    interactive_shell: bool = False
    wrapup_prompt: Optional[str] = None
    wrapup_max_turns: Optional[int] = None
    task_timeout_wrapup_prompt: Optional[str] = None
    task_timeout_wrapup_max_turns: Optional[int] = None
    trigger_run_mode: Optional[str] = None
    trigger_merge_mode: Optional[str] = None
    trigger_max_parallel: Optional[int] = None
    created_at: datetime
    updated_at: datetime


class AgentPrompt(BaseModel):
    id: int
    agent_id: int
    version: int
    template_text: str
    note: Optional[str] = None
    updated_by: Optional[str] = None
    created_at: datetime


class AgentPromptVar(BaseModel):
    id: int
    agent_id: int
    var_name: str
    description: Optional[str] = None
    example: Optional[str] = None
    source: Optional[str] = None


class AgentVisibility(BaseModel):
    agent_id: int
    resource_kind: str
    resource_id: Optional[int] = None
    mcp_tool_name: Optional[str] = None
    enabled: bool = True
    created_at: datetime


class AgentSkillVisibility(BaseModel):
    agent_id: int
    skill_name: str
    enabled: bool = True
    created_at: datetime


class AgentTrigger(BaseModel):
    id: int
    agent_key: str
    enabled: bool = True
    interval_sec: Optional[int] = None
    on_finding: bool = False
    on_goal_met: bool = False
    on_task_timeout: bool = False
    on_tool_call: bool = False
    on_task_create: bool = False
    interval_message: Optional[str] = None
    finding_message: Optional[str] = None
    goal_message: Optional[str] = None
    task_timeout_message: Optional[str] = None
    tool_call_message: Optional[str] = None
    task_create_message: Optional[str] = None
    tool_names: list[str] = Field(default_factory=list)
    last_fire: Optional[datetime] = None
    created_at: datetime
    updated_at: datetime


# ---------------------------------------------------------------------------
# MCP Servers & Tools
# ---------------------------------------------------------------------------


class McpServer(BaseModel):
    id: int
    name: str
    transport: str
    command: Optional[str] = None
    args: list[str] = Field(default_factory=list)
    env: Optional[dict] = None
    url: Optional[str] = None
    enabled: bool = True
    insecure: bool = False
    timeout_seconds: Optional[int] = None
    last_connect_at: Optional[datetime] = None
    last_connect_ok: Optional[bool] = None
    last_connect_err: Optional[str] = None
    created_at: datetime
    updated_at: datetime


class McpToolsCache(BaseModel):
    id: int
    server_id: int
    tool_name: str
    description: Optional[str] = None
    schema_: Optional[dict] = Field(default=None, alias="schema")
    discovered_at: datetime


# ---------------------------------------------------------------------------
# Tools & Skills
# ---------------------------------------------------------------------------


class Tool(BaseModel):
    key: str
    system: bool = False
    description: Optional[str] = None
    schema_: Optional[dict] = Field(default=None, alias="schema")
    agents: list[str] = Field(default_factory=list)
    enabled: bool = True
    kind: Optional[str] = None
    exec: Optional[str] = None
    deferred: bool = False
    updated_at: datetime

    model_config = {"populate_by_name": True}


class SkillUsage(BaseModel):
    id: int
    ts: datetime
    skill: str
    agent_key: Optional[str] = None
    task_id: Optional[int] = None
    exploration_id: Optional[int] = None
    intent_id: Optional[str] = None
    session_id: Optional[str] = None
    args_len: Optional[int] = None
    found: Optional[bool] = None


class ToolUsage(BaseModel):
    id: int
    ts: datetime
    tool_key: str
    agent_key: Optional[str] = None
    task_id: Optional[int] = None
    exploration_id: Optional[int] = None
    intent_id: Optional[str] = None
    session_id: Optional[str] = None


# ---------------------------------------------------------------------------
# Conversations
# ---------------------------------------------------------------------------


class Conversation(BaseModel):
    id: int
    agent_key: str
    title: Optional[str] = None
    llm_profile_id: Optional[int] = None
    pinned_at: Optional[datetime] = None
    created_at: datetime
    updated_at: datetime


class ConversationActivity(BaseModel):
    id: int
    conversation_id: int
    worker: Optional[str] = None
    kind: str
    tool: Optional[str] = None
    tool_use_id: Optional[str] = None
    is_error: bool = False
    summary: Optional[str] = None
    detail: Optional[str] = None
    input_tokens: int = 0
    output_tokens: int = 0
    cache_read_tokens: int = 0
    cache_write_tokens: int = 0
    created_at: datetime


# ---------------------------------------------------------------------------
# Intercept Rules
# ---------------------------------------------------------------------------


class InterceptRule(BaseModel):
    id: int
    name: str
    enabled: bool = True
    priority: int = 0
    match_target: str
    match_type: str
    pattern: str
    action: str
    message: Optional[str] = None
    timeout_enabled: bool = False
    timeout_seconds: Optional[int] = None
    timeout_action: Optional[str] = None
    created_at: datetime
    updated_at: datetime


class InterceptPending(BaseModel):
    id: int
    rule_id: int
    conversation_id: Optional[int] = None
    task_id: Optional[int] = None
    agent_name: Optional[str] = None
    tool_name: Optional[str] = None
    tool_input: Optional[dict] = None
    status: str
    reason: Optional[str] = None
    decided_at: Optional[datetime] = None
    created_at: datetime
    audit: Optional[dict] = None
    decision_source: Optional[str] = None


# ---------------------------------------------------------------------------
# Findings
# ---------------------------------------------------------------------------


class Finding(BaseModel):
    id: int
    task_id: Optional[int] = None
    node_id: Optional[int] = None
    vulnclass: Optional[str] = None
    name: str
    severity: Literal["critical", "high", "medium", "low", "info"]
    summary: Optional[str] = None
    evidence: Optional[dict] = None
    worker: Optional[str] = None
    asset_ids: list[int] = Field(default_factory=list)
    status: str
    report: Optional[dict] = None
    created_at: datetime
    evidence_version: int = 0
    report_evidence_version: int = 0


class FindingRetest(BaseModel):
    id: int
    finding_id: int
    conversation_id: Optional[int] = None
    status: str
    verdict: Optional[str] = None
    notes: Optional[str] = None
    snapshot: Optional[dict] = None
    summary: Optional[str] = None
    evidence: Optional[dict] = None
    error: Optional[str] = None
    created_at: datetime
    started_at: Optional[datetime] = None
    finished_at: Optional[datetime] = None


class TrafficEvidenceSnapshot(BaseModel):
    id: int
    source_traffic_id: Optional[int] = None
    captured_at: Optional[datetime] = None
    url: Optional[str] = None
    method: Optional[str] = None
    status: Optional[int] = None
    content_type: Optional[str] = None
    req_head: Optional[str] = None
    resp_head: Optional[str] = None
    req_hash: Optional[str] = None
    resp_hash: Optional[str] = None
    req_len: Optional[int] = None
    resp_len: Optional[int] = None
    unreferenced_at: Optional[datetime] = None
    created_at: datetime


class FindingTrafficBinding(BaseModel):
    id: int
    finding_id: int
    snapshot_id: int
    role: str
    note: Optional[str] = None
    position: int = 0
    created_at: datetime


# ---------------------------------------------------------------------------
# Scheduler
# ---------------------------------------------------------------------------


class SchedulerState(BaseModel):
    key: str
    value: Optional[str] = None


# ---------------------------------------------------------------------------
# Server Logs
# ---------------------------------------------------------------------------


class ServerLog(BaseModel):
    id: int
    created_at: datetime
    level: str
    tag: Optional[str] = None
    text: str


# ---------------------------------------------------------------------------
# Side Questions
# ---------------------------------------------------------------------------


class SideQuestionSession(BaseModel):
    session_key: str
    conversation_id: Optional[int] = None
    task_id: Optional[int] = None
    exploration_id: Optional[int] = None
    intent_id: Optional[str] = None
    run_id: Optional[str] = None
    version: int = 0
    snapshot: Optional[dict] = None
    generation: int = 0
    memory: Optional[dict] = None


class SideQuestionRequest(BaseModel):
    id: int
    ordinal: int
    session_key: str
    generation: int
    client_id: Optional[str] = None
    question: str
    answer: Optional[str] = None
    status: str
    error: Optional[str] = None
    model: Optional[str] = None
    snapshot_at: Optional[datetime] = None
    created_at: datetime
    sequence: Optional[int] = None
    usage: Optional[dict] = None
    context_info: Optional[dict] = None


# ---------------------------------------------------------------------------
# Notifications
# ---------------------------------------------------------------------------


class NotificationChannel(BaseModel):
    id: int
    name: str
    kind: str
    enabled: bool = True
    config: Optional[dict] = None
    mode: Optional[str] = None
    filter: Optional[dict] = None
    rate_per_min: Optional[int] = None
    created_at: datetime
    updated_at: datetime


class NotificationEvent(BaseModel):
    id: int
    kind: str
    finding_id: Optional[int] = None
    snapshot: Optional[dict] = None
    fanned_out: bool = False
    created_at: datetime


class NotificationDelivery(BaseModel):
    id: int
    event_id: int
    channel_id: int
    state: str
    attempts: int = 0
    next_attempt_at: Optional[datetime] = None
    last_error: Optional[str] = None
    batch_id: Optional[str] = None
    created_at: datetime
    sent_at: Optional[datetime] = None


# ---------------------------------------------------------------------------
# RSI Lessons
# ---------------------------------------------------------------------------


class RsiLesson(BaseModel):
    id: int
    dedupe_key: Optional[str] = None
    kind: str
    cue: str
    action: str
    category_id: Optional[int] = None
    company_id: Optional[int] = None
    status: str
    created_at: datetime
    updated_at: datetime


class RsiLessonEvidence(BaseModel):
    lesson_id: int
    source_kind: str
    source_id: int
    detail: Optional[str] = None


class RsiLessonUsage(BaseModel):
    lesson_id: int
    task_id: int
    mode: str
    shown_at: datetime
