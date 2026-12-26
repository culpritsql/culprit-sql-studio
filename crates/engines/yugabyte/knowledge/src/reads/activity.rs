//! A node-qualified YSQL metadata baseline. SQL text has a separate acquisition, and `blockers` asks for the locks.
mod blockers;
mod lock_waits;

pub use blockers::{LastAnswer, Polled};

use super::{
    native::{self, metadata},
    recipes::Registration,
};
use culprit_model::{MeasurementScope, Result, SourceFailure, StateSourceCoverage, time::canonical_time};
use culprit_protocol::text_query::NoticeRead;
use culprit_protocol::{
    CollectionBudget, CollectionStop, NativeReadContext, SourcePartition,
    activity::{ActivityFrame, ActivityPopulation, ActivitySnapshotDescription, CountedSessions},
};

use crate::{activity::local, family::rights::ALL_STATS, probe::Probe};

/// Three metadata reads at either bound, one local frame, the session's own setup, the lock view and the session history,
/// within a short deadline.
pub(super) const LIMIT: CollectionBudget = CollectionBudget {
    max_snapshot_rows: 500,
    page_rows: 500,
    max_queries: 10,
    statement_timeout_ms: 1_000,
    total_timeout_ms: 5_000,
    ..CollectionBudget::upper_limits()
};

pub(super) fn statements(read: &Registration, _: &Probe) -> Result<Vec<String>> {
    let poll = crate::activity::selected_query(read.limit.max_snapshot_rows as usize + 1);
    Ok(vec![poll, lock_waits::lock_waits_sql(), lock_waits::samples_sql()])
}

pub async fn capture<R: NoticeRead>(
    reader: &mut R,
    host: &str,
    port: u16,
    budget: &CollectionBudget,
) -> Result<Polled> {
    let before = metadata::read(reader, host, port).await?;
    let notices = reader.notices();
    let sql = crate::activity::selected_query(budget.max_snapshot_rows as usize + 1);
    let read_session = &mut *reader;
    let read = local::acquire(
        &before.probe.oid.to_string(),
        &before.node,
        budget.max_snapshot_rows as usize,
        |cap| async move { read_session.query(&sql, cap).await },
    )
    .await?;
    let after = metadata::read(reader, host, port).await?;
    if !before.same_activity_source(&after) {
        return Err(CollectionStop::SourceChanged.error());
    }
    let visible = before.probe.statement_role.is_none() && after.probe.statement_role.is_none() && read.fully_visible;
    let complete = visible && !read.limited && reader.notices() == notices;
    let source = format!("ysql-activity-{}", before.node);
    let observations: Vec<_> = read.rows.into_iter().flatten().collect();
    let mut coverage = StateSourceCoverage::observed(source.clone(), observations.len() as u32, complete);
    if before.probe.statement_role.is_some() || after.probe.statement_role.is_some() {
        coverage = coverage.with_failure(Some(SourceFailure::missing(ALL_STATS)));
    }
    if read.limited {
        coverage.stopped = Some(CollectionStop::RowLimit);
    } else if !complete {
        coverage.stopped = Some(CollectionStop::SourceUnavailable);
    }
    let context = NativeReadContext {
        target: before.database.clone().into(),
        partition: SourcePartition::Target,
        database_writable: None,
        observed_from: canonical_time(&before.probe.now)?,
        observed_until: canonical_time(&after.probe.now)?,
    };
    let snapshot = ActivitySnapshotDescription {
        database_writable: None,
        epoch: Some(before.activity_epoch().ok_or_else(native::invalid)?),
        observed_from: context.observed_from.clone(),
        observed_until: context.observed_until.clone(),
        at: read.at,
        scope: MeasurementScope::Node,
        population: ActivityPopulation::NodeClientBackendsAndConnectionWorkers,
        native_rows: read.native_rows,
        counted: CountedSessions { waiting_for_lock: read.waiting_rows, ..CountedSessions::default() },
        observations: observations.len() as u32,
        coverage,
    };
    if !snapshot.is_valid() {
        return Err(CollectionStop::SourceChanged.error());
    }
    Ok(Polled { frame: ActivityFrame { context, snapshot, rows: observations }, node: before.node })
}
