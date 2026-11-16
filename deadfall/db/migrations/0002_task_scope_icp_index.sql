-- Value-leading equality probe for the ICP branch of scope coverage joins.
CREATE INDEX IF NOT EXISTS idx_ts_icp ON task_scope(value) WHERE kind = 'icp';
