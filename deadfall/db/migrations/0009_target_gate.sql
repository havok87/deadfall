ALTER TABLE tasks ADD COLUMN IF NOT EXISTS target_gate BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE conversations ADD COLUMN IF NOT EXISTS target_gate BOOLEAN NOT NULL DEFAULT FALSE;
CREATE TABLE IF NOT EXISTS target_pins (
    id BIGSERIAL PRIMARY KEY,
    task_id BIGINT REFERENCES tasks(id) ON DELETE CASCADE,
    conversation_id BIGINT REFERENCES conversations(id) ON DELETE CASCADE,
    host TEXT NOT NULL,
    port INTEGER NOT NULL CHECK (port BETWEEN 0 AND 65535),
    kind TEXT NOT NULL,
    pinned_ips JSONB NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    state TEXT NOT NULL DEFAULT 'active',
    name_only BOOLEAN NOT NULL DEFAULT FALSE,
    approved_by TEXT NOT NULL DEFAULT '',
    pending_id BIGINT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    revoked_at TIMESTAMPTZ,
    revoked_reason TEXT NOT NULL DEFAULT '',
    CHECK ((task_id IS NULL) <> (conversation_id IS NULL))
);
CREATE UNIQUE INDEX IF NOT EXISTS target_pin_task_active ON target_pins(task_id,host,port)
    WHERE state='active' AND task_id IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS target_pin_conversation_active ON target_pins(conversation_id,host,port)
    WHERE state='active' AND conversation_id IS NOT NULL;
CREATE TABLE IF NOT EXISTS target_exemption_changes (
    id BIGSERIAL PRIMARY KEY,
    exemptions JSONB NOT NULL,
    digest TEXT NOT NULL,
    changed_by TEXT NOT NULL,
    changed_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS target_pending_scope ON intercept_pending(task_id,conversation_id)
    WHERE status='pending' AND decision_source='target';
