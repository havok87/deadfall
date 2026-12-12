-- Orchestrator Phase 2 & Phase 3: persistent budgets, role-based model tiering,
-- append-only session turns, and structured orchestration telemetry.

ALTER TABLE tasks ADD COLUMN IF NOT EXISTS priority INTEGER NOT NULL DEFAULT 0;
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS budget_tokens BIGINT NOT NULL DEFAULT 0;
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS budget_turns INTEGER NOT NULL DEFAULT 0;
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS intent_budget_tokens BIGINT NOT NULL DEFAULT 0;
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS intent_budget_turns INTEGER NOT NULL DEFAULT 0;
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS spent_tokens BIGINT NOT NULL DEFAULT 0;
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS spent_turns INTEGER NOT NULL DEFAULT 0;

-- Normalized role-based model tiering on task_llm_profiles (role='' is the default task chain)
ALTER TABLE task_llm_profiles ADD COLUMN IF NOT EXISTS role TEXT NOT NULL DEFAULT '';
ALTER TABLE task_llm_profiles DROP CONSTRAINT IF EXISTS task_llm_profiles_pkey;
ALTER TABLE task_llm_profiles ADD PRIMARY KEY (task_id, role, profile_id);
ALTER TABLE task_llm_profiles DROP CONSTRAINT IF EXISTS task_llm_profiles_task_id_position_key;
ALTER TABLE task_llm_profiles ADD CONSTRAINT task_llm_profiles_task_id_role_position_key UNIQUE (task_id, role, position);
CREATE INDEX IF NOT EXISTS idx_task_llm_profiles_role_order ON task_llm_profiles(task_id, role, position);

-- Append-only worker turn transcripts (replaces quadratic full-blob rewrites)
CREATE TABLE IF NOT EXISTS session_turns (
    id BIGSERIAL PRIMARY KEY,
    exploration_id BIGINT NOT NULL REFERENCES explorations(id) ON DELETE CASCADE,
    node_id BIGINT NOT NULL REFERENCES exploration_nodes(id) ON DELETE CASCADE,
    turn_index INTEGER NOT NULL,
    role TEXT NOT NULL,
    content JSONB NOT NULL,
    tokens_in INTEGER NOT NULL DEFAULT 0,
    tokens_out INTEGER NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (node_id, turn_index)
);
CREATE INDEX IF NOT EXISTS idx_session_turns_node_turn ON session_turns(node_id, turn_index);

-- Structured orchestration metrics (queue wait, duration, cache hit, fail-loop, cost)
CREATE TABLE IF NOT EXISTS orchestration_metrics (
    id BIGSERIAL PRIMARY KEY,
    task_id BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    exploration_id BIGINT NOT NULL REFERENCES explorations(id) ON DELETE CASCADE,
    node_id BIGINT,
    kind TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT '',
    queue_wait_ms INTEGER NOT NULL DEFAULT 0,
    duration_ms INTEGER NOT NULL DEFAULT 0,
    turns INTEGER NOT NULL DEFAULT 0,
    tokens_in BIGINT NOT NULL DEFAULT 0,
    tokens_out BIGINT NOT NULL DEFAULT 0,
    cache_read_tokens BIGINT NOT NULL DEFAULT 0,
    findings_created INTEGER NOT NULL DEFAULT 0,
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_orch_metrics_task_ts ON orchestration_metrics(task_id, created_at DESC);
