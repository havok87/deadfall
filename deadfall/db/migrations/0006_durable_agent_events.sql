CREATE TABLE IF NOT EXISTS agent_events (
 id BIGSERIAL PRIMARY KEY, kind TEXT NOT NULL, task_id BIGINT,
 payload JSONB NOT NULL DEFAULT '{}', created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
ALTER TABLE agent_triggers ADD COLUMN IF NOT EXISTS event_cursor BIGINT NOT NULL DEFAULT 0;
CREATE TABLE IF NOT EXISTS agent_trigger_fires (
 id BIGSERIAL PRIMARY KEY, trigger_id BIGINT REFERENCES agent_triggers(id) ON DELETE CASCADE,
 event_id BIGINT, agent_key TEXT NOT NULL, task_id BIGINT, title TEXT NOT NULL, message TEXT NOT NULL,
 mergeable BOOLEAN NOT NULL DEFAULT true, state TEXT NOT NULL DEFAULT 'pending', lease_token TEXT NOT NULL DEFAULT '',
 lease_expires_at TIMESTAMPTZ, conversation_id BIGINT REFERENCES conversations(id) ON DELETE SET NULL,
 created_at TIMESTAMPTZ NOT NULL DEFAULT now(), UNIQUE(trigger_id,event_id)
);
CREATE INDEX IF NOT EXISTS agent_trigger_fires_pending ON agent_trigger_fires(id) WHERE state IN ('pending','running');
CREATE OR REPLACE FUNCTION emit_agent_event(event_kind TEXT, owner_task BIGINT, event_data JSONB) RETURNS BIGINT AS $$
DECLARE ident BIGINT;
BEGIN
 PERFORM pg_advisory_xact_lock(7337741006);
 INSERT INTO agent_events(kind,task_id,payload) VALUES(event_kind,owner_task,event_data) RETURNING id INTO ident;
 RETURN ident;
END;
$$ LANGUAGE plpgsql;
CREATE OR REPLACE FUNCTION capture_agent_event() RETURNS trigger AS $$
DECLARE owner_task BIGINT;
BEGIN
 IF TG_TABLE_NAME='tasks' THEN
  IF TG_OP='INSERT' THEN
   PERFORM emit_agent_event('task_create',NEW.id,jsonb_build_object('id',NEW.id));
  ELSIF NEW.status='timeout' AND OLD.status IS DISTINCT FROM NEW.status THEN
   PERFORM emit_agent_event('task_timeout',NEW.id,jsonb_build_object('id',NEW.id));
  END IF;
 ELSIF TG_TABLE_NAME='findings' THEN
  PERFORM emit_agent_event('finding',NEW.task_id,jsonb_build_object('id',NEW.id));
 ELSIF TG_TABLE_NAME='exploration_nodes' THEN
  IF NEW.kind='goal' AND NEW.state='met' AND (TG_OP='INSERT' OR OLD.state IS DISTINCT FROM NEW.state) THEN
   SELECT id INTO owner_task FROM tasks WHERE exploration_id=NEW.exploration_id;
   PERFORM emit_agent_event('goal_met',owner_task,jsonb_build_object('id',NEW.id));
  END IF;
 ELSIF TG_TABLE_NAME='activity' THEN
  IF NEW.kind='tool_result' AND NOT (NEW.is_error AND lower(NEW.tool) IN ('report_finding','insert_finding')) THEN
   SELECT id INTO owner_task FROM tasks WHERE exploration_id=NEW.exploration_id;
   PERFORM emit_agent_event('tool_call',owner_task,jsonb_build_object('id',NEW.id,'tool',lower(NEW.tool),'is_error',NEW.is_error,'detail',left(NEW.detail,4000)));
  END IF;
 END IF;
 RETURN NEW;
END;
$$ LANGUAGE plpgsql;
CREATE TRIGGER agent_events_tasks AFTER INSERT OR UPDATE OF status ON tasks FOR EACH ROW EXECUTE FUNCTION capture_agent_event();
CREATE TRIGGER agent_events_findings AFTER INSERT ON findings FOR EACH ROW EXECUTE FUNCTION capture_agent_event();
CREATE TRIGGER agent_events_goals AFTER INSERT OR UPDATE OF state ON exploration_nodes FOR EACH ROW EXECUTE FUNCTION capture_agent_event();
CREATE TRIGGER agent_events_tools AFTER INSERT ON activity FOR EACH ROW EXECUTE FUNCTION capture_agent_event();
CREATE OR REPLACE FUNCTION initialize_agent_trigger_cursor() RETURNS trigger AS $$
BEGIN
 IF TG_OP='INSERT' OR (NEW.enabled AND NOT OLD.enabled) THEN
  PERFORM pg_advisory_xact_lock(7337741006);
  NEW.event_cursor := coalesce((SELECT max(id) FROM agent_events),0);
 END IF;
 RETURN NEW;
END;
$$ LANGUAGE plpgsql;
CREATE TRIGGER agent_triggers_cursor BEFORE INSERT OR UPDATE OF enabled ON agent_triggers FOR EACH ROW EXECUTE FUNCTION initialize_agent_trigger_cursor();
