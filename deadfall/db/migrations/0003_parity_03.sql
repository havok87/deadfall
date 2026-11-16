ALTER TABLE llm_profiles ADD COLUMN IF NOT EXISTS user_agent TEXT NOT NULL DEFAULT '';
ALTER TABLE findings ADD COLUMN IF NOT EXISTS counterevidence TEXT NOT NULL DEFAULT '';
ALTER TABLE findings ADD COLUMN IF NOT EXISTS confidence_rationale TEXT NOT NULL DEFAULT '';
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS deleting_at TIMESTAMPTZ;
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS run_token TEXT NOT NULL DEFAULT '';
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS goals_initialized BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE exploration_nodes ADD COLUMN IF NOT EXISTS lease_token TEXT NOT NULL DEFAULT '';
ALTER TABLE exploration_nodes ADD COLUMN IF NOT EXISTS lease_expires_at TIMESTAMPTZ;
ALTER TABLE exploration_nodes ADD COLUMN IF NOT EXISTS lease_heartbeat_at TIMESTAMPTZ;
CREATE INDEX IF NOT EXISTS idx_intent_lease_expiry
    ON exploration_nodes(lease_expires_at) WHERE kind='intent' AND state='running';
CREATE TABLE IF NOT EXISTS task_file_operations (
    id BIGSERIAL PRIMARY KEY,
    task_id BIGINT NOT NULL,
    kind TEXT NOT NULL,
    phase TEXT NOT NULL DEFAULT 'prepared',
    manifest JSONB NOT NULL DEFAULT '{}',
    warning TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_task_file_operations_pending
    ON task_file_operations(task_id, id) WHERE phase <> 'complete';
