-- Phase 4A ARTEX parity schema additions (PARITY-038, PARITY-039, PARITY-040, PARITY-042).
-- All statements are idempotent so both fresh and upgraded databases converge cleanly.

-- PARITY-038 & PARITY-040: Operator-owned egress allowlist grants (separate from coverage scope)
CREATE TABLE IF NOT EXISTS task_egress_grants (
    id             BIGSERIAL PRIMARY KEY,
    task_id        BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    kind           TEXT NOT NULL,
    value          TEXT NOT NULL,
    status         TEXT NOT NULL DEFAULT 'approved',
    frozen_entries JSONB NOT NULL DEFAULT '[]',
    note           TEXT NOT NULL DEFAULT '',
    requested_by   TEXT NOT NULL DEFAULT 'operator',
    approved_by    TEXT NOT NULL DEFAULT '',
    approved_at    TIMESTAMPTZ,
    revoked_at     TIMESTAMPTZ,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT ck_task_egress_grants_kind CHECK (kind IN ('domain', 'domain_suffix', 'ip', 'cidr', 'company')),
    CONSTRAINT ck_task_egress_grants_status CHECK (status IN ('pending', 'approved', 'denied', 'revoked'))
);
CREATE INDEX IF NOT EXISTS idx_task_egress_grants_task ON task_egress_grants(task_id, status, id DESC);

-- PARITY-038: Recent proxy/egress allow/deny decisions per task
CREATE TABLE IF NOT EXISTS task_egress_decisions (
    id         BIGSERIAL PRIMARY KEY,
    task_id    BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    host       TEXT NOT NULL DEFAULT '',
    port       INT NOT NULL DEFAULT 0,
    ip         TEXT NOT NULL DEFAULT '',
    decision   TEXT NOT NULL,
    reason     TEXT NOT NULL DEFAULT '',
    source     TEXT NOT NULL DEFAULT 'egress',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT ck_task_egress_decisions_val CHECK (decision IN ('allow', 'deny', 'pending'))
);
CREATE INDEX IF NOT EXISTS idx_task_egress_decisions_task ON task_egress_decisions(task_id, id DESC);
