-- Phase 3 ARTEX parity schema additions (PARITY-032 through PARITY-037).
-- All statements are idempotent so both fresh and upgraded databases converge cleanly.

-- PARITY-032: Inbound Chat Bridge (Telegram two-way bot & user access control)
CREATE TABLE IF NOT EXISTS chat_bridge_configs (
    id                    BIGSERIAL PRIMARY KEY,
    kind                  TEXT NOT NULL UNIQUE,
    enabled               BOOLEAN NOT NULL DEFAULT false,
    bot_token             TEXT NOT NULL DEFAULT '',
    base_url              TEXT NOT NULL DEFAULT 'https://api.telegram.org',
    poll_interval_seconds INT NOT NULL DEFAULT 2,
    default_agent_key     TEXT NOT NULL DEFAULT 'mainagent',
    allow_approvals       BOOLEAN NOT NULL DEFAULT true,
    last_update_id        BIGINT NOT NULL DEFAULT 0,
    last_poll_at          TIMESTAMPTZ,
    last_error            TEXT NOT NULL DEFAULT '',
    created_at            TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at            TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS chat_bridge_users (
    id               BIGSERIAL PRIMARY KEY,
    kind             TEXT NOT NULL DEFAULT 'telegram',
    external_user_id TEXT NOT NULL,
    external_chat_id TEXT NOT NULL DEFAULT '',
    username         TEXT NOT NULL DEFAULT '',
    display_name     TEXT NOT NULL DEFAULT '',
    role             TEXT NOT NULL DEFAULT 'operator',
    status           TEXT NOT NULL DEFAULT 'pending',
    conversation_id  BIGINT REFERENCES conversations(id) ON DELETE SET NULL,
    last_seen_at     TIMESTAMPTZ,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (kind, external_user_id),
    CONSTRAINT ck_chat_bridge_users_role CHECK (role IN ('admin', 'operator', 'viewer')),
    CONSTRAINT ck_chat_bridge_users_status CHECK (status IN ('pending', 'approved', 'blocked'))
);
CREATE INDEX IF NOT EXISTS idx_chat_bridge_users_status ON chat_bridge_users(kind, status);

CREATE TABLE IF NOT EXISTS chat_bridge_messages (
    id               BIGSERIAL PRIMARY KEY,
    kind             TEXT NOT NULL DEFAULT 'telegram',
    external_user_id TEXT NOT NULL DEFAULT '',
    external_chat_id TEXT NOT NULL DEFAULT '',
    direction        TEXT NOT NULL,
    command          TEXT NOT NULL DEFAULT '',
    body             TEXT NOT NULL DEFAULT '',
    meta             JSONB NOT NULL DEFAULT '{}',
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT ck_chat_bridge_messages_dir CHECK (direction IN ('inbound', 'outbound'))
);
CREATE INDEX IF NOT EXISTS idx_chat_bridge_messages_ts ON chat_bridge_messages(created_at DESC, id DESC);

-- PARITY-034: IAM users, identities, and session-backed JWT revocation
CREATE TABLE IF NOT EXISTS users (
    id           BIGSERIAL PRIMARY KEY,
    username     TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL DEFAULT '',
    role         TEXT NOT NULL DEFAULT 'admin',
    disabled     BOOLEAN NOT NULL DEFAULT false,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT ck_users_role CHECK (role IN ('admin', 'operator', 'viewer'))
);

CREATE TABLE IF NOT EXISTS identities (
    id            BIGSERIAL PRIMARY KEY,
    user_id       BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    provider      TEXT NOT NULL DEFAULT 'local',
    subject       TEXT NOT NULL,
    password_hash TEXT NOT NULL DEFAULT '',
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (provider, subject)
);
CREATE INDEX IF NOT EXISTS idx_identities_user ON identities(user_id);

CREATE TABLE IF NOT EXISTS sessions (
    id           TEXT PRIMARY KEY,
    user_id      BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash   TEXT NOT NULL DEFAULT '',
    ip           TEXT NOT NULL DEFAULT '',
    user_agent   TEXT NOT NULL DEFAULT '',
    expires_at   TIMESTAMPTZ NOT NULL,
    revoked_at   TIMESTAMPTZ,
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_sessions_user_active ON sessions(user_id, revoked_at, expires_at);

-- PARITY-035: Durable activity outbox for resilient activity writes
CREATE TABLE IF NOT EXISTS activity_outbox (
    id              BIGSERIAL PRIMARY KEY,
    payload         JSONB NOT NULL,
    attempts        INT NOT NULL DEFAULT 0,
    last_error      TEXT NOT NULL DEFAULT '',
    next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    delivered_at    TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_activity_outbox_pending
    ON activity_outbox(next_attempt_at, id) WHERE delivered_at IS NULL;

-- PARITY-036: Encrypted S3 task archive storage metadata
ALTER TABLE task_archives ADD COLUMN IF NOT EXISTS storage_backend TEXT NOT NULL DEFAULT 'local';
ALTER TABLE task_archives ADD COLUMN IF NOT EXISTS s3_bucket TEXT NOT NULL DEFAULT '';
ALTER TABLE task_archives ADD COLUMN IF NOT EXISTS s3_key TEXT NOT NULL DEFAULT '';
ALTER TABLE task_archives ADD COLUMN IF NOT EXISTS encryption_mode TEXT NOT NULL DEFAULT '';
