-- Phase 2 ARTEX parity schema additions (PARITY-017 through PARITY-031).
-- All statements are idempotent so both fresh and upgraded databases converge cleanly.

-- PARITY-017: Separate finding reporting lifecycle (report_state) from triage status
ALTER TABLE findings ADD COLUMN IF NOT EXISTS report_state TEXT NOT NULL DEFAULT 'none';
CREATE INDEX IF NOT EXISTS idx_findings_report_state ON findings(report_state);
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid = 'findings'::regclass AND conname = 'ck_findings_report_state'
    ) THEN
        ALTER TABLE findings
            ADD CONSTRAINT ck_findings_report_state
            CHECK (report_state IN ('none', 'submitted', 'accepted', 'rejected', 'duplicate'));
    END IF;
END $$;

-- PARITY-020: Assessment receiver registration and handoff log correlation
CREATE TABLE IF NOT EXISTS assessment_receivers (
    id         BIGSERIAL PRIMARY KEY,
    task_id    BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    name       TEXT NOT NULL,
    kind       TEXT NOT NULL DEFAULT 'http',
    endpoint   TEXT NOT NULL DEFAULT '',
    token_hash TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_assessment_receivers_task ON assessment_receivers(task_id, id DESC);

CREATE TABLE IF NOT EXISTS assessment_receiver_logs (
    id           BIGSERIAL PRIMARY KEY,
    receiver_id  BIGINT REFERENCES assessment_receivers(id) ON DELETE CASCADE,
    task_id      BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    received_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    method       TEXT NOT NULL DEFAULT '',
    path         TEXT NOT NULL DEFAULT '',
    source_ip    TEXT NOT NULL DEFAULT '',
    host         TEXT NOT NULL DEFAULT '',
    status       INT NOT NULL DEFAULT 200,
    headers      JSONB NOT NULL DEFAULT '{}',
    body_preview TEXT NOT NULL DEFAULT '',
    marker       TEXT NOT NULL DEFAULT '',
    raw          JSONB NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_assessment_logs_task_ts ON assessment_receiver_logs(task_id, received_at DESC);
CREATE INDEX IF NOT EXISTS idx_assessment_logs_marker ON assessment_receiver_logs(marker) WHERE marker <> '';

-- PARITY-022: Capture-proxy declarative rewrite rules
CREATE TABLE IF NOT EXISTS traffic_rewrite_rules (
    id           BIGSERIAL PRIMARY KEY,
    name         TEXT NOT NULL,
    enabled      BOOLEAN NOT NULL DEFAULT true,
    priority     INT NOT NULL DEFAULT 100,
    phase        TEXT NOT NULL DEFAULT 'request',
    match_host   TEXT NOT NULL DEFAULT '',
    match_path   TEXT NOT NULL DEFAULT '',
    match_method TEXT NOT NULL DEFAULT '',
    action       TEXT NOT NULL,
    target       TEXT NOT NULL DEFAULT '',
    value        TEXT NOT NULL DEFAULT '',
    replace_with TEXT NOT NULL DEFAULT '',
    note         TEXT NOT NULL DEFAULT '',
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT ck_traffic_rewrite_phase CHECK (phase IN ('request', 'response', 'both'))
);
CREATE INDEX IF NOT EXISTS idx_traffic_rewrite_rules_active ON traffic_rewrite_rules(enabled, priority, id);

-- PARITY-023: Constrained tampering hooks with versioning & rollback
CREATE TABLE IF NOT EXISTS traffic_hooks (
    id             BIGSERIAL PRIMARY KEY,
    name           TEXT NOT NULL UNIQUE,
    description    TEXT NOT NULL DEFAULT '',
    enabled        BOOLEAN NOT NULL DEFAULT false,
    phase          TEXT NOT NULL DEFAULT 'request',
    match_host     TEXT NOT NULL DEFAULT '',
    match_path     TEXT NOT NULL DEFAULT '',
    priority       INT NOT NULL DEFAULT 100,
    active_version INT NOT NULL DEFAULT 1,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT ck_traffic_hooks_phase CHECK (phase IN ('request', 'response', 'both'))
);
CREATE INDEX IF NOT EXISTS idx_traffic_hooks_active ON traffic_hooks(enabled, priority, id);

CREATE TABLE IF NOT EXISTS traffic_hook_versions (
    id         BIGSERIAL PRIMARY KEY,
    hook_id    BIGINT NOT NULL REFERENCES traffic_hooks(id) ON DELETE CASCADE,
    version    INT NOT NULL,
    code       TEXT NOT NULL,
    note       TEXT NOT NULL DEFAULT '',
    created_by TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (hook_id, version)
);
CREATE INDEX IF NOT EXISTS idx_traffic_hook_versions_hook ON traffic_hook_versions(hook_id, version DESC);

-- PARITY-026: Global proxy pool & connection testing
CREATE TABLE IF NOT EXISTS proxy_pool (
    id              BIGSERIAL PRIMARY KEY,
    name            TEXT NOT NULL UNIQUE,
    url             TEXT NOT NULL,
    note            TEXT NOT NULL DEFAULT '',
    enabled         BOOLEAN NOT NULL DEFAULT true,
    is_active       BOOLEAN NOT NULL DEFAULT false,
    last_test_ok    BOOLEAN,
    last_test_ms    INT,
    last_test_error TEXT NOT NULL DEFAULT '',
    last_tested_at  TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- PARITY-028: Support 'domain_suffix' asset/task intercept rule kind
DO $$
DECLARE
    c_name TEXT;
BEGIN
    SELECT conname INTO c_name
    FROM pg_constraint
    WHERE conrelid = 'asset_intercept_rules'::regclass
      AND contype = 'c'
      AND pg_get_constraintdef(oid) LIKE '%exact_domain%';
    IF c_name IS NOT NULL THEN
        EXECUTE format('ALTER TABLE asset_intercept_rules DROP CONSTRAINT %I', c_name);
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid = 'asset_intercept_rules'::regclass AND conname = 'ck_asset_intercept_rules_kind'
    ) THEN
        ALTER TABLE asset_intercept_rules
            ADD CONSTRAINT ck_asset_intercept_rules_kind
            CHECK (kind IN (
                'exact_domain', 'exact_ip', 'exact_url',
                'fuzzy_domain', 'fuzzy_ip', 'fuzzy_url',
                'cidr', 'domain_suffix'
            ));
    END IF;

    SELECT conname INTO c_name
    FROM pg_constraint
    WHERE conrelid = 'task_intercept_rules'::regclass
      AND contype = 'c'
      AND pg_get_constraintdef(oid) LIKE '%exact_domain%';
    IF c_name IS NOT NULL THEN
        EXECUTE format('ALTER TABLE task_intercept_rules DROP CONSTRAINT %I', c_name);
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid = 'task_intercept_rules'::regclass AND conname = 'ck_task_intercept_rules_kind'
    ) THEN
        ALTER TABLE task_intercept_rules
            ADD CONSTRAINT ck_task_intercept_rules_kind
            CHECK (kind IN (
                'exact_domain', 'exact_ip', 'exact_url',
                'fuzzy_domain', 'fuzzy_ip', 'fuzzy_url',
                'cidr', 'domain_suffix'
            ));
    END IF;
END $$;
