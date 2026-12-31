//! A node-qualified YSQL metadata baseline. `blockers` asks for the locks after it, or for the SQL of new statements.
mod blockers;
mod lock_waits;

pub use blockers::{LastAnswer, Polled};

use super::{
    approval::Approval,
    native::{self, metadata},
    recipes::{Registration, TELEMETRY},
};
use culprit_model::{
    MeasurementScope, Result, SourceFailure, StateSourceCoverage, UtcInstant,
    coverage::{SourcePart, WhyPartial},
    time::canonical_time,
};
use culprit_protocol::text_query::NoticeRead;
use culprit_protocol::{
    CollectionBudget, CollectionStop, NativeReadContext, SourcePartition,
    activity::{ActivityFrame, ActivityPopulation, ActivitySnapshotDescription, CountedSessions, MOST_SESSIONS},
};

use crate::{
    activity::local,
    family::{rights::ALL_STATS, statement_texts},
    probe::Probe,
};

/// The session's own setup, one question about the server at either bound, one local frame, and then the lock view with the
/// session history or one question for the SQL of new statements, within a short deadline. The view is asked once more if it
/// leaves out somebody who may still wait.
///
/// Measured on 2026.1.2 with two processors. What counts is that each poll has a new session, because the first use of a
/// catalog fetches it from the cluster's master: 340 ms of CPU for the sessions, and 450 to 750 ms with the locks. In a
/// session that stays open they take 10 and 20 to 75 ms. 280 idle sessions cost about as much as none. A node without a
/// free processor doesn't always answer within the second, and then the poll fails.
pub(super) const LIMIT: CollectionBudget =
    CollectionBudget { max_snapshot_rows: MOST_SESSIONS, page_rows: MOST_SESSIONS, max_queries: 7, ..TELEMETRY };

pub(super) fn statements(read: &Registration, server: &Probe) -> Result<Vec<String>> {
    let poll = crate::activity::selected_query(server.compatibility, read.limit.max_snapshot_rows as usize + 1);
    let mut statements = vec![poll, lock_waits::lock_waits_sql(), lock_waits::samples_sql(server.own_node())];
    if statement_texts::sessions_name_statements(server.compatibility) {
        statements.push(statement_texts::sql());
    }
    Ok(statements)
}

pub async fn capture<R: NoticeRead>(
    reader: &mut R,
    host: &str,
    port: u16,
    budget: &CollectionBudget,
    approval: Approval<'_>,
) -> Result<Polled> {
    approval.ensure_active()?;
    let before = metadata::activity(reader, host, port).await?;
    approval.admit(reader, &before)?;
    let notices = reader.notices();
    let sql = crate::activity::selected_query(before.probe.compatibility, budget.max_snapshot_rows as usize + 1);
    let read_session = &mut *reader;
    let read = local::acquire(
        &before.probe.oid.to_string(),
        &before.node,
        budget.max_snapshot_rows as usize,
        |cap| async move { read_session.query(&sql, cap).await },
    )
    .await?;
    let after = metadata::activity(reader, host, port).await?;
    if !before.same_activity_source(&after) {
        return Err(CollectionStop::SourceChanged.error());
    }
    let context = match before.completed_action_context(&after) {
        Some(node) => node,
        None => NativeReadContext {
            target: before.database.clone().into(),
            partition: SourcePartition::Target,
            database_writable: None,
            observed_from: canonical_time(&before.probe.now)?,
            observed_until: canonical_time(&after.probe.now)?,
        },
    };
    approval.complete(reader, &context)?;
    let visible = before.probe.statement_role.is_none() && after.probe.statement_role.is_none() && read.fully_visible;
    let warned = reader.notices() != notices;
    let part = if read.limited {
        Some(SourcePart::FirstRows { of: None })
    } else {
        // A login that lacks the right reads that instead.
        (warned || !read.fully_visible).then_some(SourcePart::Because(WhyPartial::LeftOut))
    };
    let is_whole = visible && part.is_none();
    let source = format!("ysql-activity-{}", before.node);
    let observations: Vec<_> = read.rows.into_iter().flatten().collect();
    let started_at = before.probe.started.as_deref().and_then(|at| UtcInstant::parse(at).ok());
    let mut coverage = StateSourceCoverage::collected(source.clone(), observations.len() as u32)
        .with_part(part)
        .with_server_start(started_at);
    if before.probe.statement_role.is_some() || after.probe.statement_role.is_some() {
        coverage = coverage.with_failure(Some(SourceFailure::missing(ALL_STATS)));
    }
    if !read.limited && !is_whole {
        coverage.stopped = Some(CollectionStop::SourceUnavailable);
    }
    let snapshot = ActivitySnapshotDescription {
        database_writable: context.database_writable,
        epoch: Some(before.activity_epoch().ok_or_else(native::invalid)?),
        observed_from: context.observed_from.clone(),
        observed_until: context.observed_until.clone(),
        at: read.at,
        scope: MeasurementScope::Node,
        population: ActivityPopulation::NodeClientBackendsAndConnectionWorkers,
        native_rows: read.native_rows,
        // The warning can be about sessions that the count didn't see.
        counted: if warned { CountedSessions::default() } else { read.counted },
        observations: observations.len() as u32,
        coverage,
    };
    if !snapshot.is_valid() {
        return Err(CollectionStop::SourceChanged.error());
    }
    let frame = ActivityFrame { context, snapshot, rows: observations };
    let server = &before.probe;
    Ok(Polled { frame, own_node: server.own_node(), compatibility: server.compatibility, node: before.node })
}
