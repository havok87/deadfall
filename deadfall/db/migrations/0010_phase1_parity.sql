-- Phase 1 ARTEX parity schema additions (PARITY-001 through PARITY-016).
-- All statements are idempotent so both fresh and upgraded databases converge cleanly.

-- PARITY-001: Deterministic finding fingerprint deduplication
ALTER TABLE findings ADD COLUMN IF NOT EXISTS fingerprint TEXT NOT NULL DEFAULT '';
CREATE INDEX IF NOT EXISTS idx_findings_task_fingerprint
    ON findings(task_id, fingerprint) WHERE fingerprint <> '';

-- PARITY-004: Hypothesis and capability ledgers for chained exploitation
CREATE TABLE IF NOT EXISTS task_hypotheses (
    id             BIGSERIAL PRIMARY KEY,
    task_id        BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    exploration_id BIGINT NOT NULL REFERENCES explorations(id) ON DELETE CASCADE,
    intent_id      BIGINT,
    title          TEXT NOT NULL,
    statement      TEXT NOT NULL DEFAULT '',
    vulnclass      TEXT NOT NULL DEFAULT '',
    target         TEXT NOT NULL DEFAULT '',
    status         TEXT NOT NULL DEFAULT 'open',
    evidence_refs  JSONB NOT NULL DEFAULT '[]',
    capability_ids JSONB NOT NULL DEFAULT '[]',
    priority       INT NOT NULL DEFAULT 5,
    origin         TEXT NOT NULL DEFAULT 'worker',
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT ck_task_hypotheses_status CHECK (status IN ('open', 'testing', 'confirmed', 'refuted', 'superseded'))
);
CREATE INDEX IF NOT EXISTS idx_task_hypotheses_task ON task_hypotheses(task_id, status, priority DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_task_hypotheses_exp ON task_hypotheses(exploration_id, id DESC);

CREATE TABLE IF NOT EXISTS task_capabilities (
    id             BIGSERIAL PRIMARY KEY,
    task_id        BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    exploration_id BIGINT NOT NULL REFERENCES explorations(id) ON DELETE CASCADE,
    intent_id      BIGINT,
    name           TEXT NOT NULL,
    kind           TEXT NOT NULL DEFAULT 'access',
    scope          TEXT NOT NULL DEFAULT '',
    detail         TEXT NOT NULL DEFAULT '',
    evidence_refs  JSONB NOT NULL DEFAULT '[]',
    active         BOOLEAN NOT NULL DEFAULT true,
    origin         TEXT NOT NULL DEFAULT 'worker',
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT ck_task_capabilities_kind CHECK (
        kind IN ('credential', 'session', 'access', 'code_exec', 'file_read', 'ssrf', 'info_leak', 'other')
    )
);
CREATE INDEX IF NOT EXISTS idx_task_capabilities_task ON task_capabilities(task_id, active, id DESC);
CREATE INDEX IF NOT EXISTS idx_task_capabilities_exp ON task_capabilities(exploration_id, id DESC);

-- PARITY-007: Planner progress persistence
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS planner_state TEXT NOT NULL DEFAULT 'idle';
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS planner_round INT NOT NULL DEFAULT 0;
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS planner_empty_rounds INT NOT NULL DEFAULT 0;
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS planner_last_error TEXT NOT NULL DEFAULT '';
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS planner_updated_at TIMESTAMPTZ;

-- PARITY-008: RSI lesson withdrawal & evidence history
ALTER TABLE rsi_lesson_evidence ADD COLUMN IF NOT EXISTS withdrawn_at TIMESTAMPTZ;
ALTER TABLE rsi_lesson_evidence ADD COLUMN IF NOT EXISTS withdrawn_reason TEXT NOT NULL DEFAULT '';
ALTER TABLE rsi_lessons ADD COLUMN IF NOT EXISTS withdrawn_at TIMESTAMPTZ;
ALTER TABLE rsi_lessons ADD COLUMN IF NOT EXISTS company_ids JSONB NOT NULL DEFAULT '[]';

-- PARITY-010: LLM context size telemetry
CREATE TABLE IF NOT EXISTS llm_context (
    id                   BIGSERIAL PRIMARY KEY,
    ts                   TIMESTAMPTZ NOT NULL DEFAULT now(),
    task_id              TEXT,
    exploration_id       BIGINT,
    worker               TEXT NOT NULL DEFAULT '',
    profile_name         TEXT NOT NULL DEFAULT '',
    model                TEXT NOT NULL DEFAULT '',
    system_static_bytes  INT NOT NULL DEFAULT 0,
    system_dynamic_bytes INT NOT NULL DEFAULT 0,
    tools_bytes          INT NOT NULL DEFAULT 0,
    tools_count          INT NOT NULL DEFAULT 0,
    messages_bytes       INT NOT NULL DEFAULT 0,
    messages_count       INT NOT NULL DEFAULT 0,
    user_bytes           INT NOT NULL DEFAULT 0,
    assistant_bytes      INT NOT NULL DEFAULT 0,
    tool_result_bytes    INT NOT NULL DEFAULT 0,
    last_message_bytes   INT NOT NULL DEFAULT 0,
    input_tokens         INT NOT NULL DEFAULT 0,
    output_tokens        INT NOT NULL DEFAULT 0,
    cache_read_tokens    INT NOT NULL DEFAULT 0,
    cache_write_tokens   INT NOT NULL DEFAULT 0,
    status               TEXT NOT NULL DEFAULT 'ok'
);
CREATE INDEX IF NOT EXISTS idx_llm_context_ts ON llm_context(ts DESC);
CREATE INDEX IF NOT EXISTS idx_llm_context_task_ts ON llm_context(task_id, ts DESC);

-- PARITY-011: Provider cache affinity (MaaS)
ALTER TABLE llm_profiles ADD COLUMN IF NOT EXISTS cache_affinity TEXT NOT NULL DEFAULT 'off';
ALTER TABLE llm_profiles ADD COLUMN IF NOT EXISTS cache_affinity_header TEXT NOT NULL DEFAULT '';
ALTER TABLE llm_profiles ADD COLUMN IF NOT EXISTS cache_ttl TEXT NOT NULL DEFAULT '';

-- PARITY-012: Bearer-authenticated Bedrock gateway profiles
ALTER TABLE llm_profiles ADD COLUMN IF NOT EXISTS auth_mode TEXT NOT NULL DEFAULT '';
ALTER TABLE llm_profiles ADD COLUMN IF NOT EXISTS aws_region TEXT NOT NULL DEFAULT '';
ALTER TABLE llm_profiles DROP CONSTRAINT IF EXISTS llm_profiles_format_check;
ALTER TABLE llm_profiles ADD CONSTRAINT llm_profiles_format_check
    CHECK (format IN ('openai','anthropic','openai-responses','ollama','bedrock','bedrock-openai'));

-- PARITY-016: Per-task scanner User-Agent for approved sites
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS scanner_user_agent TEXT NOT NULL DEFAULT '';
