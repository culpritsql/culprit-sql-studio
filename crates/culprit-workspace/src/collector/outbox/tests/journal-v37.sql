-- Version-37 fixture schema from the warehouse prerequisite (b624c2dbf).
-- Rust sets up the matching identity and reserves a neutral saved connection row.
PRAGMA user_version=37;
PRAGMA application_id=1129663572;
CREATE TABLE metadata(id TEXT PRIMARY KEY, limits_json TEXT NOT NULL, owner_epoch INTEGER NOT NULL, sequence INTEGER NOT NULL,diagnostic_gc_generation INTEGER NOT NULL CHECK(diagnostic_gc_generation>=0),original_history_complete INTEGER NOT NULL CHECK(original_history_complete IN(0,1)),original_history_generation INTEGER NOT NULL CHECK(original_history_generation>=0));
CREATE TABLE captures(observation_id TEXT PRIMARY KEY,epoch INTEGER NOT NULL,sequence INTEGER NOT NULL,
connection TEXT NOT NULL,collection TEXT NOT NULL,request_json TEXT NOT NULL CHECK(length(CAST(request_json AS BLOB))<=131072),state TEXT NOT NULL,
source_work TEXT NOT NULL,charged_bytes INTEGER NOT NULL CHECK(charged_bytes>=0),problem TEXT,quarantine_rule TEXT,
manifest_sha TEXT,range_json TEXT,archive_range TEXT,archive_digest TEXT,
connection_pending_json TEXT CHECK(length(CAST(connection_pending_json AS BLOB))<=69632),
connection_empty_original INTEGER NOT NULL DEFAULT 0 CHECK(connection_empty_original IN(0,1)),
connection_result_json TEXT CHECK(length(CAST(connection_result_json AS BLOB))<=69632),
CHECK(connection_pending_json IS NULL OR connection_result_json IS NULL), UNIQUE(epoch,sequence));
CREATE TABLE batches(batch_id TEXT PRIMARY KEY,observation_id TEXT NOT NULL REFERENCES captures(observation_id),
stream TEXT NOT NULL,file TEXT NOT NULL,sha TEXT NOT NULL,rows INTEGER NOT NULL,bytes INTEGER NOT NULL);
CREATE TABLE range_heads(range_key TEXT PRIMARY KEY,observation_id TEXT NOT NULL REFERENCES captures(observation_id));
CREATE TABLE diagnostic_inputs(observation_id TEXT PRIMARY KEY,controller_version INTEGER NOT NULL,parent_json TEXT NOT NULL,source_json TEXT NOT NULL,connection TEXT NOT NULL,acknowledged INTEGER NOT NULL CHECK(acknowledged IN(0,1)),restored_json TEXT,charged_bytes INTEGER NOT NULL CHECK(charged_bytes>=0),restored_sha TEXT,evidence_only INTEGER NOT NULL DEFAULT 0 CHECK(evidence_only IN(0,1)),lineage_json TEXT,original_history_json TEXT);
CREATE TABLE diagnostic_heads(controller_key TEXT PRIMARY KEY,controller_version INTEGER NOT NULL,observation_id TEXT NOT NULL,checkpoint_json TEXT NOT NULL,capture_json TEXT NOT NULL);
CREATE TABLE diagnostic_original_groups(group_key TEXT PRIMARY KEY,observation_id TEXT NOT NULL,row_ordinal INTEGER NOT NULL CHECK(row_ordinal>=0),charged_bytes INTEGER NOT NULL CHECK(charged_bytes>=0));
CREATE TABLE diagnostic_episodes(controller_key TEXT NOT NULL,episode_id TEXT NOT NULL,revision TEXT NOT NULL,episode_json TEXT NOT NULL,PRIMARY KEY(controller_key,episode_id));
CREATE TABLE qualifications(connection TEXT NOT NULL,recipe_id TEXT NOT NULL,binding_json TEXT NOT NULL,charged_bytes INTEGER NOT NULL CHECK(charged_bytes>=0),PRIMARY KEY(connection,recipe_id));
CREATE TABLE diagnostic_pins(owner TEXT NOT NULL,observation_id TEXT NOT NULL,PRIMARY KEY(owner,observation_id));
CREATE INDEX diagnostic_pin_capture ON diagnostic_pins(observation_id);
CREATE TABLE diagnostic_steps(observation_id TEXT PRIMARY KEY,input_id TEXT NOT NULL,controller_key TEXT NOT NULL,expected_head TEXT,step_id TEXT NOT NULL,update_json TEXT,update_digest TEXT NOT NULL,result_json TEXT,archived INTEGER NOT NULL DEFAULT 0 CHECK(archived IN(0,1)),UNIQUE(input_id,step_id));
CREATE INDEX capture_state ON captures(state);
CREATE TABLE synthesized_outputs(analysis_id TEXT PRIMARY KEY,primary_observation_id TEXT NOT NULL,observation_id TEXT NOT NULL UNIQUE,output_digest TEXT NOT NULL,result_json TEXT);
CREATE INDEX capture_collection ON captures(connection,collection,state,epoch DESC,sequence DESC);
CREATE TABLE file_feed_heads(
feed_id TEXT PRIMARY KEY CHECK(length(feed_id)=64),
position TEXT CHECK(length(CAST(position AS BLOB))<=1024),
pending_capture TEXT UNIQUE REFERENCES captures(observation_id),
CHECK(position IS NOT NULL OR pending_capture IS NOT NULL));
CREATE TABLE synthesis_configuration(id INTEGER PRIMARY KEY CHECK(id=1),policy_key TEXT NOT NULL,registration_json TEXT NOT NULL,backfill_epoch INTEGER NOT NULL,backfill_sequence INTEGER NOT NULL);
CREATE TABLE synthesis_jobs(primary_id TEXT PRIMARY KEY,policy_key TEXT NOT NULL,primary_json TEXT NOT NULL,plan_json TEXT,queued_at TEXT NOT NULL);
CREATE TABLE synthesis_failure_watermark(id INTEGER PRIMARY KEY CHECK(id=1),total INTEGER NOT NULL CHECK(total>0),latest_json TEXT NOT NULL);
CREATE TABLE synthesis_processed(primary_id TEXT PRIMARY KEY,policy_key TEXT NOT NULL,result_json TEXT NOT NULL);
CREATE TABLE synthesis_context_heads(head_key TEXT PRIMARY KEY,scope_key TEXT NOT NULL,family_key TEXT NOT NULL,observation_id TEXT NOT NULL,capture_json TEXT NOT NULL,source_json TEXT NOT NULL,collected_from TEXT NOT NULL,collected_until TEXT NOT NULL,epoch INTEGER NOT NULL,sequence INTEGER NOT NULL);
CREATE INDEX synthesis_head_scope ON synthesis_context_heads(scope_key,family_key,epoch DESC,sequence DESC);
