//! The selected standby read reuses the replication projection and authentic request generation.
use super::{MAX_RECOVERY_PROCESSES, MAX_RECOVERY_RELATION_EDGES, MIN_RECOVERY_VERSION};
use crate::{
    family::{activity::generation_timestamp, iso_micros as iso},
    replication::{self, ReplayPauseAccess},
};
use culprit_model::{ActivityKey, Result};
use culprit_protocol::CollectionStop;

fn invalid() -> culprit_model::Error {
    CollectionStop::InvalidPage.error()
}

pub fn recovery_query(
    version: u32,
    standby: bool,
    database_oid: &str,
    pause: ReplayPauseAccess,
    actor: &ActivityKey,
) -> Result<(String, Vec<String>)> {
    if version < MIN_RECOVERY_VERSION || !standby {
        return Err(invalid());
    }
    let database =
        database_oid.parse::<u32>().ok().filter(|id| *id > 0 && id.to_string() == database_oid).ok_or_else(invalid)?;
    let replay = replication::selected_recovery(version, database, pause, "(SELECT at_text FROM stamp)");
    let process_cap = MAX_RECOVERY_PROCESSES + 1;
    let (lock_ctes, lock_columns, params) = recovery_projection(actor)?;
    // Both database views fetch the same PgStat_StatDBEntry in cache/snapshot mode. Its reset sets
    // the complete entry and stat_reset_timestamp together; unknown/none modes withhold deltas.
    Ok((
        format!(
            r#"WITH stamp AS MATERIALIZED(SELECT {at} AS at_text), startup AS MATERIALIZED(SELECT * FROM pg_catalog.pg_stat_activity WHERE backend_type='startup' AND pid<>pg_catalog.pg_backend_pid() LIMIT {process_cap}) {lock_ctes}
    SELECT 'pg_stat_database_conflicts'::text AS native_source,c.datid::text AS native_id,
        (pg_catalog.to_jsonb(c)||pg_catalog.jsonb_build_object('stats_reset',{reset},'observed_at',(SELECT at_text FROM stamp),
            'postmaster_started_at',{started},'stats_fetch_consistency',pg_catalog.current_setting('stats_fetch_consistency')))::text AS native_values
        FROM pg_catalog.pg_stat_database_conflicts c JOIN pg_catalog.pg_stat_database d ON d.datid=c.datid WHERE c.datid={database}
    UNION ALL {replay}
    UNION ALL SELECT 'pg_recovery_process'::text AS native_source,a.pid::text AS native_id,
        pg_catalog.jsonb_build_object('pid',a.pid::text,'started_at',{process_start},'database_oid',a.datid::text,
            'wait_type',a.wait_event_type,'wait_event',a.wait_event,{lock_columns})::text
        FROM startup a"#,
            at = iso("pg_catalog.clock_timestamp()"),
            reset = iso("d.stats_reset"),
            started = iso("pg_catalog.pg_postmaster_start_time()"),
            process_start = iso("a.backend_start")
        ),
        params,
    ))
}

// Startup is outside ProcArray. Read the actual queued and granted relation locks. A row limit would leave some out by
// chance, and a long backup on a standby has a lock on every table.
fn recovery_projection(actor: &ActivityKey) -> Result<(String, String, Vec<String>)> {
    let pid = actor
        .session
        .id
        .parse::<i32>()
        .ok()
        .filter(|id| *id > 0 && id.to_string() == actor.session.id)
        .ok_or_else(invalid)?;
    let request = actor.request.as_ref().ok_or_else(invalid)?;
    let started = generation_timestamp(&actor.session.generation)?;
    let query = generation_timestamp(&request.generation)?;
    let edge_limit = MAX_RECOVERY_RELATION_EDGES;
    let edge_lookahead = edge_limit + 1;
    let ctes = format!(
        r#", recovery_reader AS MATERIALIZED (
 SELECT r.pid,r.backend_start,r.datid,(r.leader_pid IS NULL AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_stat_activity child WHERE child.leader_pid=r.pid)) AS single_backend
 FROM pg_catalog.pg_stat_activity r WHERE r.pid={pid} AND r.backend_start=(($1::text[])[1])::timestamptz AND r.query_start=(($1::text[])[2])::timestamptz
 AND r.backend_type='client backend' AND r.state IN('active','fastpath function call')),
 actor_locks AS MATERIALIZED (
 SELECT l.pid,l.locktype,l.database,l.relation,l.mode,l.granted FROM pg_catalog.pg_locks l
 WHERE l.pid IN(SELECT pid FROM startup UNION ALL SELECT pid FROM recovery_reader) AND (l.locktype='relation' OR NOT l.granted)),
 recovery_locks AS MATERIALIZED (
 SELECT l.* FROM actor_locks l WHERE NOT l.granted
 OR (l.database,l.relation) IN(SELECT w.database,w.relation FROM actor_locks w WHERE NOT w.granted AND w.locktype='relation')),
 recovery_edges AS MATERIALIZED (
 SELECT w.pid,w.database,w.relation,w.mode,r.pid AS reader_pid,r.backend_start AS reader_start,r.single_backend,
 array_agg(DISTINCT h.mode ORDER BY h.mode) AS granted
 FROM recovery_locks w JOIN startup process ON process.pid=w.pid
 JOIN pg_catalog.pg_stat_activity current_process ON current_process.pid=process.pid AND current_process.backend_start=process.backend_start
 JOIN recovery_locks h ON h.locktype=w.locktype AND h.database=w.database AND h.relation=w.relation AND h.granted
 JOIN recovery_reader r ON r.pid=h.pid AND r.datid=w.database
 WHERE NOT w.granted AND w.locktype='relation' GROUP BY w.pid,w.database,w.relation,w.mode,r.pid,r.backend_start,r.single_backend)"#
    );
    let reader_start = iso("e.reader_start");
    let columns = format!(
        r#"'lock_snapshot_rows',(SELECT count(*) FROM recovery_locks),'edges_limited',(SELECT count(*) FROM(SELECT 1 FROM recovery_edges WHERE pid=a.pid LIMIT {edge_lookahead}) counted)>{edge_limit},
 'relation_edges',COALESCE((SELECT jsonb_agg(jsonb_build_object('database_oid',e.database::text,'relation_oid',e.relation::text,
 'requested_mode',e.mode,'reader_pid',e.reader_pid::text,'reader_started_at',{reader_start},'reader_single_backend',e.single_backend,'granted_modes',to_jsonb(e.granted)))
 FROM(SELECT * FROM recovery_edges WHERE pid=a.pid ORDER BY database,relation,mode LIMIT {edge_limit}) e),'[]'::jsonb)"#
    );
    Ok((ctes, columns, vec![started, query]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::NativeActivityIdentity;

    #[test]
    fn selected_recovery_is_local_and_uses_one_stamp_without_ungranted_functions() {
        let actor = ActivityKey {
            session: NativeActivityIdentity { id: "42".into(), generation: "2026-01-02T03:04:05.000001Z".into() },
            request: Some(NativeActivityIdentity { id: "statement".into(), generation: "2026-01-02T03:05:05Z".into() }),
            transaction: None,
        };
        let pause = ReplayPauseAccess { requested: false, state: false };
        let (sql, params) = recovery_query(180_000, true, "16384", pause, &actor).unwrap();
        assert!(sql.contains("WHERE c.datid=16384"));
        assert!(sql.contains("r.pid=42 AND r.backend_start=(($1::text[])[1])::timestamptz"));
        assert_eq!(params, ["2026-01-02T03:04:05.000001Z", "2026-01-02T03:05:05.000000Z"]);
        assert!(sql.matches("(SELECT at_text FROM stamp)").count() >= 2);
        assert!(!sql.contains("pg_catalog.pg_is_wal_replay_paused()"));
        assert!(!sql.contains("pg_catalog.pg_stat_replication"));
        assert!(recovery_query(180_000, false, "16384", pause, &actor).is_err());
        assert!(recovery_query(150_000, true, "16384", pause, &actor).is_ok());
        assert!(recovery_query(149_999, true, "16384", pause, &actor).is_err());
    }
}
