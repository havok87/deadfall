-- Keep historical metering intact: legacy rows used provider-dependent input
-- semantics. All newly metered rows use total input including both cache buckets.
ALTER TABLE llm_usage ADD COLUMN IF NOT EXISTS usage_semantics TEXT NOT NULL DEFAULT 'legacy';
ALTER TABLE llm_usage ALTER COLUMN usage_semantics SET DEFAULT 'normalized_v1';
ALTER TABLE llm_records ADD COLUMN IF NOT EXISTS usage_semantics TEXT NOT NULL DEFAULT 'legacy';
ALTER TABLE llm_records ALTER COLUMN usage_semantics SET DEFAULT 'normalized_v1';
CREATE INDEX IF NOT EXISTS idx_llm_usage_ts ON llm_usage(ts);

-- Empty explicit visibility must differ from a never-configured all-skills
-- default. Existing rows, including disabled rows, are explicit decisions.
ALTER TABLE agents ADD COLUMN IF NOT EXISTS skill_visibility_configured BOOLEAN NOT NULL DEFAULT false;
UPDATE agents a SET skill_visibility_configured=true
WHERE EXISTS (SELECT 1 FROM agent_skill_visibility v WHERE v.agent_id=a.id);
