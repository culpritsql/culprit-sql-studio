//! A node-qualified YSQL metadata baseline. `blockers` asks for the locks after it, or for the SQL of new statements.
mod blockers;
mod lock_waits;

pub use blockers::{LastAnswer, Polled};

#[cfg(any(test, feature = "native-test-support"))]
use super::recorded;
use super::{
    STATS_AND_CLUSTER,
    approval::Approval,
    declaration::{DeclaredRecipe, Form, FormedRead, TELEMETRY},
    native::{self, metadata},
};
use culprit_model::{
    MeasurementScope, Result, SourceFailure, StateSourceCoverage, UtcInstant,
    coverage::{SourcePart, WhyPartial},
    derived_diagnosis::EvidenceUse,
    releases::Releases,
    time::canonical_time,
};
use culprit_protocol::text_query::NoticeRead;
use culprit_protocol::{
    CollectionBudget, CollectionStop, NativeReadContext, RecipePurpose, SourcePartition,
    activity::{ActivityFrame, ActivityPopulation, ActivitySnapshotDescription, CountedSessions, MOST_SESSIONS},
    declared_reads::{Approval as Approved, OnStandby, ReadId, Repeats},
    recipes::RecipeSubject,
    saved_scan::ScanUse,
};

#[cfg(any(test, feature = "native-test-support"))]
use crate::family::scripted::{Answers, row};
use crate::{
    activity::local,
    family::{declared::Recipe, rights::ALL_STATS, statement_texts},
    own_scans::NodeAnalysis,
    probe::Probe,
};

/// A poll names its source after the node that answered.
pub const SOURCE: &str = "ysql-activity";

pub struct Activity;

/// The session's own setup, one question about the server at either bound, one local frame, and then the lock view with the
/// session history or one question for the SQL of new statements, within a short deadline. The view is asked once more if it
/// leaves out somebody who may still wait.
///
/// Measured on 2026.1.2 with two processors. What counts is that each poll has a new session, because the first use of a
/// catalog fetches it from the cluster's master: 340 ms of CPU for the sessions, and 450 to 750 ms with the locks. In a
/// session that stays open they take 10 and 20 to 75 ms. 280 idle sessions cost about as much as none. A node without a
/// free processor doesn't always answer within the second, and then the poll fails.
const LIMIT: CollectionBudget =
    CollectionBudget { max_snapshot_rows: MOST_SESSIONS, page_rows: MOST_SESSIONS, max_queries: 7, ..TELEMETRY };

impl DeclaredRecipe for Activity {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("yugabyte.activity"),
        version: 9,
        purpose: RecipePurpose::Baseline,
        subjects: &[RecipeSubject::Database],
        repeats: Repeats::AsForEveryEngine,
        approval: Approved::WithoutNumbers(
            Releases::Every,
            "One statement took up to 770 ms on 2025.2 and 399 on 2026.1 beside work that kept 95 to 97 % of the \
             processors busy, and never more than 150 otherwise. This question names who blocks whom.",
        ),
        on_standby: OnStandby::Answers,
        sources: &[SOURCE],
        limit: LIMIT,
        rights: STATS_AND_CLUSTER,
    };
    const READ_BY: ScanUse<NodeAnalysis> = ScanUse::EvidenceOnly(EvidenceUse::Incidents);

    /// Somebody waits, and then nobody does. So the poll after that has time to ask for the SQL of new statements.
    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<Answers> {
        let text = recorded::statement();
        let bytes = text.len().to_string();
        let shown = [
            ("observed_at", Some(recorded::NOW)),
            ("query_id", Some("5")),
            ("user_id", Some("10")),
            ("query", Some(&*text)),
            ("query_bytes", Some(&*bytes)),
            ("query_cut", Some("false")),
        ];
        [false, true]
            .map(|is_calm| {
                Answers::default()
                    .to(["WITH shown AS ("], [row(&shown)])
                    .to(["yb_lock_status"], [recorded::nameless_wait(is_calm)])
                    .to(["ConflictResolution_WaitOnConflictingTxns"], [])
                    .to(["pg_stat_activity"], [recorded::actor("42", is_calm), recorded::actor("43", is_calm)])
            })
            .into()
    }

    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({"elapsed_ms": "20", "waiting_on_lock": false})
    }
}

impl FormedRead for Activity {
    const FORM: Form = Form::Activity;

    fn statements(limit: &CollectionBudget, server: &Probe) -> Result<Vec<String>> {
        let poll = crate::activity::selected_query(server.compatibility, limit.max_snapshot_rows as usize + 1);
        let mut statements = vec![poll, lock_waits::lock_waits_sql(), lock_waits::samples_sql(server.own_node())];
        if statement_texts::sessions_name_statements(server.compatibility) {
            statements.push(statement_texts::sql());
        }
        Ok(statements)
    }
}

pub async fn capture<R: NoticeRead>(
    reader: &mut R,
    host: &str,
    port: u16,
    budget: &CollectionBudget,
    approval: Approval<'_>,
) -> Result<Polled> {
    approval.ensure_active()?;
    let before = metadata::identity(reader, host, port).await?;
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
    let after = metadata::identity(reader, host, port).await?;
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
    let source = format!("{SOURCE}-{}", before.node);
    let observations: Vec<_> = read.rows.into_iter().flatten().collect();
    let started_at = before.probe.started.as_deref().and_then(|at| UtcInstant::parse(at).ok());
    let mut coverage = StateSourceCoverage::collected(source.clone(), observations.len() as u32)
        .with_part(part)
        .with_unfit_rows(read.unfit)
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
