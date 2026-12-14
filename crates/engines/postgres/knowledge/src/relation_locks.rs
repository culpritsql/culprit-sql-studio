//! PostgreSQL relation lock tags, modes, and point-in-time blocker snapshots.
use crate::secondary_recovery::{PostgresRelationLockMode, PostgresRelationLockTag};
use culprit_model::{ActivityKey, blocking::OutputBlockingIssue, time::canonical_time};
use culprit_protocol::blocking::output::{OutputBlockingDependency, OutputLock, OutputPoint};
use culprit_protocol::{
    MAX_BLOCKING_LOOKUPS, MAX_BLOCKING_PARTICIPANTS, MAX_FOCUSED_LOCK_SNAPSHOT_ROWS, MAX_NATIVE_RELATION_LOCK_MODES,
    activity::{ActivityWaitOwner, NativeBlockingOwnerContext, NativeRelationLockEdge, TransactionWaitOwner},
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct PostgresLockBlocker {
    /// The original pg_blocking_pids result. Zero is an unresolved prepared-transaction owner.
    pub native_pid: String,
    /// Same-resource actor metadata guarded against the already reached original participant generation.
    pub actor: Option<ActivityKey>,
    /// Native activity/worker roster established a single backend, not a normalized parallel group leader.
    pub single_backend: bool,
    pub granted_modes: Vec<PostgresRelationLockMode>,
    pub waiting_mode: Option<PostgresRelationLockMode>,
    /// The same matched-actor query's wait, independently of the earlier Activity wait.
    #[serde(deserialize_with = "Option::deserialize")]
    pub output_context: Option<NativeBlockingOwnerContext>,
}
impl PostgresLockBlocker {
    fn is_valid(&self) -> bool {
        family_knowledge::maintenance_progress::oid(&self.native_pid)
            && self.actor.as_ref().is_none_or(|actor| {
                postgres_actor(actor) && actor.session.id == self.native_pid && self.native_pid != "0"
            })
            && (!self.single_backend || self.actor.is_some())
            && self.granted_modes.len() <= MAX_NATIVE_RELATION_LOCK_MODES
            && self.granted_modes.iter().all(PostgresRelationLockMode::is_valid)
            && self.granted_modes.iter().collect::<BTreeSet<_>>().len() == self.granted_modes.len()
            && self.waiting_mode.as_ref().is_none_or(PostgresRelationLockMode::is_valid)
            && self.output_context.as_ref().is_none_or(|context| {
                context.is_valid() && context.owner == self.owner() && context.actor == self.actor
            })
    }
    pub fn owner(&self) -> ActivityWaitOwner {
        if self.native_pid == "0" {
            ActivityWaitOwner::Transaction { native_id: "0".into(), owner: TransactionWaitOwner::Prepared }
        } else {
            ActivityWaitOwner::Session {
                id: self.native_pid.clone(),
                generation: self.actor.as_ref().map(|actor| actor.session.generation.clone()),
            }
        }
    }
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct PostgresLockPoint {
    pub observed_at: String,
    /// Expected original selector; waiter_matches separately records the native generation guard.
    pub waiter: ActivityKey,
    pub waiter_matches: bool,
    pub single_backend: bool,
    /// Retained relevant backend/parallel-worker rows, bounded separately from the lock snapshot.
    pub actor_rows: u32,
    pub resource: Option<PostgresRelationLockTag>,
    pub requested_mode: Option<PostgresRelationLockMode>,
    /// A bounded prefix is never a complete resource/mode census, even when the owning Activity frame reached EOF.
    pub snapshot_rows: u32,
    pub snapshot_limit: u32,
    pub snapshot_complete: bool,
    pub blockers_complete: bool,
    pub blockers: Vec<PostgresLockBlocker>,
}
impl OutputLock for PostgresLockPoint {
    type Relation = PostgresRelationLockTag;
    fn output_for(
        &self,
        owner: &ActivityWaitOwner,
    ) -> Result<Option<OutputPoint<'_, Self::Relation>>, OutputBlockingIssue> {
        if !self.waiter_matches || !self.single_backend || !self.snapshot_complete || !self.blockers_complete {
            return Err(OutputBlockingIssue::LockEvidenceLimited);
        }
        let Some(blocker) = self.blockers.iter().find(|blocker| &blocker.owner() == owner) else {
            return Ok(None);
        };
        if !blocker.single_backend {
            return Err(OutputBlockingIssue::PointChanged);
        }
        let context = blocker.output_context.as_ref().ok_or(OutputBlockingIssue::OwnerContextMissing)?;
        let kind = match self.edge(blocker) {
            NativeRelationLockEdge::GrantedConflict => OutputBlockingDependency::GrantedRelation {
                resource: self.resource.clone().ok_or(OutputBlockingIssue::PointChanged)?,
                requested_mode: self.requested_mode.as_ref().ok_or(OutputBlockingIssue::PointChanged)?.native().into(),
                granted_modes: blocker.granted_modes.iter().map(|mode| mode.native().into()).collect(),
            },
            NativeRelationLockEdge::Unknown if blocker.waiting_mode.is_none() => {
                OutputBlockingDependency::NativeSession
            }
            _ => return Err(OutputBlockingIssue::PointChanged),
        };
        Ok(Some(OutputPoint { observed_at: &self.observed_at, owner: context, kind }))
    }
}

impl PostgresLockPoint {
    pub fn fits_focused_blocking_capture(
        &self,
        engine: &culprit_model::EngineId,
        has_focused_blocking: bool,
        observed_from: &str,
        observed_until: &str,
    ) -> bool {
        *engine == crate::ID
            && has_focused_blocking
            && culprit_model::time::ObservationBounds::new(observed_from, observed_until)
                .is_some_and(|bounds| bounds.contains(&self.observed_at))
    }

    pub fn queue_point<Resource: From<PostgresRelationLockTag>>(
        &self,
    ) -> culprit_protocol::blocking::queue::QueuePoint<Resource> {
        use culprit_protocol::blocking::queue::{QueueEdge, QueuePoint};

        QueuePoint {
            observed_at: self.observed_at.clone(),
            object_label: None,
            settled_at: None,
            participant_matches: self.waiter_matches && self.single_backend,
            unavailable_issue: None,
            resource: self.resource.clone().map(Resource::from),
            requested_mode: self.requested_mode.as_ref().map(|mode| mode.native().into()),
            snapshot_rows: self.snapshot_rows,
            snapshot_limit: self.snapshot_limit,
            snapshot_complete: self.snapshot_complete && self.actor_rows <= MAX_BLOCKING_PARTICIPANTS,
            blockers_complete: self.blockers_complete,
            blockers: self
                .blockers
                .iter()
                .map(|owner| QueueEdge {
                    actor: owner.actor.clone(),
                    native_owner: owner.owner(),
                    waiting_mode: owner.waiting_mode.as_ref().map(|mode| mode.native().into()),
                    conflicting_granted_modes: owner
                        .granted_modes
                        .iter()
                        .filter(|mode| {
                            self.requested_mode.as_ref().and_then(|wanted| wanted.conflicts_with(mode)) == Some(true)
                        })
                        .map(|mode| mode.native().into())
                        .collect(),
                    relation: self.edge(owner),
                })
                .collect(),
        }
    }
}

impl PostgresLockPoint {
    pub fn is_valid_for(&self, key: &ActivityKey) -> bool {
        &self.waiter == key
            && postgres_actor(key)
            && key.request.is_some()
            && (!self.single_backend || self.waiter_matches && self.actor_rows <= MAX_BLOCKING_PARTICIPANTS)
            && self.actor_rows <= MAX_BLOCKING_PARTICIPANTS + 1
            && (!self.waiter_matches || self.actor_rows > 0)
            && self.blockers.iter().all(|owner| !owner.single_backend || self.actor_rows <= MAX_BLOCKING_PARTICIPANTS)
            && canonical_time(&self.observed_at).is_ok()
            && self.resource.as_ref().is_none_or(PostgresRelationLockTag::is_valid)
            && self.requested_mode.as_ref().is_none_or(PostgresRelationLockMode::is_valid)
            && (self.resource.is_some() == self.requested_mode.is_some())
            && self.snapshot_limit == MAX_FOCUSED_LOCK_SNAPSHOT_ROWS
            && self.snapshot_rows <= self.snapshot_limit + 1
            && (self.snapshot_complete == (self.snapshot_rows <= self.snapshot_limit))
            && self.blockers.len() <= MAX_BLOCKING_LOOKUPS as usize
            && self.blockers.iter().all(PostgresLockBlocker::is_valid)
            && self.blockers.iter().map(|owner| &owner.native_pid).collect::<BTreeSet<_>>().len() == self.blockers.len()
    }
    pub fn matches_lock_resource(&self, key: &ActivityKey, resource: Option<&str>, mode: Option<&str>) -> bool {
        self.is_valid_for(key)
            && self
                .requested_mode
                .as_ref()
                .is_none_or(|requested| resource == Some("relation") && mode == Some(requested.native()))
    }

    pub fn edge(&self, owner: &PostgresLockBlocker) -> NativeRelationLockEdge {
        if !self.waiter_matches
            || !self.single_backend
            || self.actor_rows > MAX_BLOCKING_PARTICIPANTS
            || !owner.single_backend
            || !self.snapshot_complete
            || !self.blockers_complete
            || self.resource.is_none()
            || owner.actor.is_none()
        {
            return NativeRelationLockEdge::Unknown;
        }
        let Some(requested) = &self.requested_mode else { return NativeRelationLockEdge::Unknown };
        let Some(granted) =
            owner.granted_modes.iter().map(|mode| requested.conflicts_with(mode)).collect::<Option<Vec<_>>>()
        else {
            return NativeRelationLockEdge::Unknown;
        };
        let Some(pending) =
            owner.waiting_mode.as_ref().map(|mode| requested.conflicts_with(mode)).unwrap_or(Some(false))
        else {
            return NativeRelationLockEdge::Unknown;
        };
        match (granted.into_iter().any(|conflict| conflict), pending) {
            (true, false) => NativeRelationLockEdge::GrantedConflict,
            (false, true) => NativeRelationLockEdge::PendingOnlyConflict,
            (true, true) => NativeRelationLockEdge::GrantedAndPendingConflict,
            (false, false) => NativeRelationLockEdge::Unknown,
        }
    }
}
fn postgres_actor(key: &ActivityKey) -> bool {
    let pid = key.session.id.parse::<i32>().ok();
    key.is_valid()
        && pid.is_some_and(|pid| pid > 0 && pid.to_string() == key.session.id)
        && canonical_time(&key.session.generation).is_ok()
        && key
            .request
            .as_ref()
            .is_none_or(|request| request.id == "statement" && canonical_time(&request.generation).is_ok())
        && key.transaction.as_deref().is_none_or(|at| canonical_time(at).is_ok())
}

#[cfg(test)]
mod tests;

impl culprit_protocol::activity::ActivityLock for PostgresLockPoint {
    fn is_valid_for_lock(&self, key: &ActivityKey, lock: &culprit_protocol::activity::LockWait<Self>) -> bool {
        self.matches_lock_resource(key, lock.resource.as_deref(), lock.mode.as_deref())
    }
}

/// Filtered/capped retention is not a bound on pg_locks or pg_blocking_pids internal lock-manager work.
pub fn focused_locks_query<R: culprit_protocol::NativeRow>(
    frame: &crate::backend_activity::ActivityFrame<R>,
    by_pid: &std::collections::BTreeMap<u32, usize>,
    visited: &std::collections::BTreeSet<usize>,
) -> culprit_model::Result<(String, Vec<String>)> {
    use culprit_protocol::{CollectionStop, MAX_BLOCKING_LOOKUPS, MAX_BLOCKING_PARTICIPANTS};
    if by_pid.len() > MAX_BLOCKING_PARTICIPANTS as usize || visited.len() > MAX_BLOCKING_LOOKUPS as usize {
        return Err(CollectionStop::RowLimit.error());
    }
    let mut params = Vec::with_capacity(by_pid.len() * 6);
    for index in by_pid.values() {
        push_focused_lock_target(&frame.records[*index], visited.contains(index), &mut params)?;
    }
    Ok((focused_locks_sql(), params))
}

pub(crate) fn focused_locks_sql() -> String {
    use culprit_protocol::{MAX_BLOCKING_LOOKUPS, MAX_BLOCKING_PARTICIPANTS, MAX_FOCUSED_LOCK_SNAPSHOT_ROWS};
    let limit = MAX_FOCUSED_LOCK_SNAPSHOT_ROWS;
    let lookahead = limit + 1;
    let owners = MAX_BLOCKING_LOOKUPS;
    let actor_limit = MAX_BLOCKING_PARTICIPANTS;
    let actor_lookahead = actor_limit + 1;
    let at = crate::family::iso_micros("stamp.at");
    format!(
        "WITH targets(pid,backend_start,query_start,xact_start,active,selected) AS (SELECT (($1::text[])[i])::int4,(($1::text[])[i+1])::timestamptz,NULLIF(($1::text[])[i+2],'')::timestamptz,NULLIF(($1::text[])[i+3],'')::timestamptz,(($1::text[])[i+4])::bool,(($1::text[])[i+5])::bool FROM pg_catalog.generate_series(1,COALESCE(pg_catalog.array_length($1::text[],1),0),6) AS i),
relevant_activity AS MATERIALIZED (
 SELECT a.pid,a.leader_pid,a.backend_start,a.query_start,a.xact_start,a.state,a.wait_event_type,a.wait_event
 FROM pg_catalog.pg_stat_activity a WHERE a.pid IN (SELECT pid FROM targets) OR a.leader_pid IN (SELECT pid FROM targets)
 LIMIT {actor_lookahead}),
actor_size AS (SELECT count(*) AS rows FROM relevant_activity),
current_actors AS MATERIALIZED (
 SELECT a.pid,a.wait_event_type,a.wait_event,(a.state IN ('active','fastpath function call')) AS active,(a.leader_pid IS NULL AND actor_size.rows<={actor_limit}
 AND NOT EXISTS(SELECT 1 FROM relevant_activity worker WHERE worker.leader_pid=a.pid)) AS single_backend
 FROM targets t JOIN relevant_activity a ON a.pid=t.pid AND a.backend_start=t.backend_start
 AND a.query_start IS NOT DISTINCT FROM t.query_start AND a.xact_start IS NOT DISTINCT FROM t.xact_start
 AND (a.state IN ('active','fastpath function call'))=t.active CROSS JOIN actor_size),
current_waiters AS MATERIALIZED (SELECT a.* FROM current_actors a JOIN targets t USING(pid) WHERE t.selected AND a.wait_event_type='Lock'),
native_edges AS MATERIALIZED (SELECT pid,pg_catalog.pg_blocking_pids(pid) AS owners FROM current_waiters),
owner_ids AS MATERIALIZED (SELECT DISTINCT e.pid AS waiter,unnest(e.owners) AS owner FROM native_edges e),
lock_snapshot AS MATERIALIZED (
 SELECT l.pid,l.locktype,l.database,l.relation,l.mode,l.granted,l.waitstart FROM pg_catalog.pg_locks l
 WHERE l.pid IN (SELECT pid FROM current_actors) LIMIT {lookahead}),
snapshot_size AS (SELECT count(*) AS rows FROM lock_snapshot),
retained_locks AS MATERIALIZED (SELECT * FROM lock_snapshot LIMIT {limit}),
waits AS MATERIALIZED (SELECT l.* FROM retained_locks l WHERE NOT l.granted AND l.pid IN (SELECT pid FROM current_waiters)),
lock_modes AS MATERIALIZED (
 SELECT pid,database,relation,array_agg(DISTINCT mode ORDER BY mode) FILTER(WHERE granted) AS granted,
 array_agg(DISTINCT mode ORDER BY mode) FILTER(WHERE NOT granted) AS waiting
 FROM retained_locks WHERE locktype='relation' GROUP BY pid,database,relation),
stamp AS (SELECT pg_catalog.clock_timestamp() AS at)
SELECT t.pid::text AS pid,{at} AS observed_at,(a.pid IS NOT NULL)::text AS waiter_matches,
 snapshot_size.rows::text AS snapshot_rows,actor_size.rows::text AS actor_rows,COALESCE(a.single_backend,false)::text AS single_backend,((SELECT count(*) FROM owner_ids o WHERE o.waiter=t.pid)<={owners})::text AS blockers_complete,
 w.mode,w.locktype,w.database::text AS database_oid,w.relation::text AS relation_oid,
 CASE WHEN stamp.at>=w.waitstart THEN floor(extract(epoch FROM stamp.at-w.waitstart)*1000)::text END AS elapsed_ms,
 n.nspname||'.'||o.relname AS object,CASE WHEN c.relkind IN ('i','I') THEN c.relname END AS index_name,
 COALESCE((SELECT jsonb_agg(jsonb_build_object('pid',x.owner::text,'actor_matches',oa.pid IS NOT NULL,'single_backend',COALESCE(oa.single_backend,false),'active',COALESCE(oa.active,false),'wait_event_type',oa.wait_event_type,'wait_event',oa.wait_event,
 'granted',COALESCE(to_jsonb(m.granted),'[]'::jsonb),'waiting',COALESCE(to_jsonb(m.waiting),'[]'::jsonb)) ORDER BY x.owner)
 FROM (SELECT owner FROM owner_ids WHERE waiter=t.pid ORDER BY owner LIMIT {owners}) x
 LEFT JOIN current_actors oa ON oa.pid=x.owner
 LEFT JOIN lock_modes m ON m.pid=x.owner AND m.database=w.database AND m.relation=w.relation),'[]'::jsonb)::text AS owners
FROM targets t CROSS JOIN stamp CROSS JOIN snapshot_size CROSS JOIN actor_size
LEFT JOIN current_actors a ON a.pid=t.pid LEFT JOIN waits w ON w.pid=t.pid
LEFT JOIN pg_catalog.pg_class c ON c.oid=w.relation AND (w.database=0 OR w.database=(SELECT oid FROM pg_catalog.pg_database WHERE datname=pg_catalog.current_database()))
LEFT JOIN pg_catalog.pg_index ix ON ix.indexrelid=c.oid LEFT JOIN pg_catalog.pg_class o ON o.oid=COALESCE(ix.indrelid,c.oid)
LEFT JOIN pg_catalog.pg_namespace n ON n.oid=o.relnamespace
WHERE t.selected ORDER BY t.pid"
    )
}

fn push_focused_lock_target<R: culprit_protocol::NativeRow>(
    record: &crate::backend_activity::ActivityRecord<R>,
    selected: bool,
    params: &mut Vec<String>,
) -> culprit_model::Result<()> {
    use crate::row_helpers::{invalid, text};
    let facts = record.facts.as_ref().ok_or_else(invalid)?;
    let pid: u32 = text(&record.row, "pid")?.parse().map_err(|_| invalid())?;
    let started = canonical_time(&facts.key.session.generation)?;
    let clock = |name: &str| -> culprit_model::Result<String> {
        record.native_text(name).map(|raw| canonical_time(&raw)).transpose().map(Option::unwrap_or_default)
    };
    let query = clock("query_start")?;
    let transaction = clock("transaction_start")?;
    let active = !facts.idle;
    params.push(pid.to_string());
    params.push(started);
    params.push(query);
    params.push(transaction);
    params.push(active.to_string());
    params.push(selected.to_string());
    Ok(())
}

#[cfg(test)]
mod blocking_wording_tests {
    use culprit_protocol::activity::LockWait;
    use culprit_protocol::blocking::{lock_kind_in, lock_phrase_in};

    #[test]
    fn postgres_lock_names_and_row_locks_read_as_words() {
        let profile = &culprit_postgres_portable::PROFILE;
        let ddl: LockWait<()> = LockWait {
            session: "1".into(),
            mode: Some("AccessExclusiveLock".into()),
            resource: Some("relation".into()),
            object: Some("public.orders".into()),
            index: None,
            native: None,
        };
        assert_eq!(lock_phrase_in(profile, None, Some(&ddl)).unwrap(), "a table-wide exclusive lock on public.orders");
        let row: LockWait<()> = LockWait {
            session: "9".into(),
            mode: Some("ShareLock".into()),
            resource: Some("transactionid".into()),
            object: Some("public.orders".into()),
            index: None,
            native: None,
        };
        assert_eq!(
            lock_phrase_in(profile, Some("Lock: transactionid"), Some(&row)).unwrap(),
            "a row lock on public.orders"
        );
        let tuple = LockWait { resource: Some("tuple".into()), ..row.clone() };
        assert_eq!(lock_kind_in(profile, None, Some(&tuple)).unwrap(), "a row lock");
        let row_excl =
            LockWait { mode: Some("RowExclusiveLock".into()), resource: Some("relation".into()), ..ddl.clone() };
        assert_eq!(lock_kind_in(profile, None, Some(&row_excl)).unwrap(), "a RowExclusiveLock");
        let siread = LockWait { mode: Some("SIREAD".into()), resource: Some("relation".into()), ..ddl };
        assert_eq!(lock_kind_in(profile, None, Some(&siread)).unwrap(), "a SIREAD lock");
    }
}
