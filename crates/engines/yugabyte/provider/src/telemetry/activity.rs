//! A node-qualified YSQL metadata baseline. SQL text and lock RPCs have separate acquisition.
use crate::native::{self, metadata};
use culprit_model::{ErrorCode, MeasurementScope, Result, StateSourceCoverage, time::canonical_time};
use culprit_pgwire_host::{Connector, NativeRead, NoticeRead, ReadSession};
use culprit_protocol::text_query::MeteredQuery as _;
use culprit_protocol::{
    CollectionBudget, CollectionStop, NativeReadContext, SourcePartition, SourceShutdown,
    activity::{ActivityFrame, ActivityPopulation, ActivitySnapshotDescription},
};
use culprit_read::{ClientReadMetrics, NativeFrozenCapture};
use culprit_yugabyte_knowledge::{activity::local, family::activity_point::BackendPoint};

const MAX_BASELINE_ROWS: u32 = 500;
const MAX_BASELINE_QUERIES: u32 = 8; // Three metadata reads at either bound, one local frame and owned setup.
pub fn bounded_budget(requested: &CollectionBudget) -> CollectionBudget {
    let mut budget = requested.clone();
    budget.max_snapshot_rows = budget.max_snapshot_rows.min(MAX_BASELINE_ROWS);
    budget.page_rows = budget.page_rows.min(MAX_BASELINE_ROWS);
    budget.max_queries = budget.max_queries.min(MAX_BASELINE_QUERIES);
    budget.statement_timeout_ms = budget.statement_timeout_ms.min(1_000);
    budget.total_timeout_ms = budget.total_timeout_ms.min(5_000);
    budget
}
pub struct ActivityReader {
    io: ReadSession,
    host: String,
    port: u16,
    budget: CollectionBudget,
    observed: bool,
}
impl ActivityReader {
    pub(crate) fn new(connector: Connector, budget: &CollectionBudget) -> Self {
        let budget = bounded_budget(budget);
        Self {
            host: connector.host.clone(),
            port: connector.port,
            io: ReadSession::new(connector, budget.clone()),
            budget,
            observed: false,
        }
    }
}
#[async_trait::async_trait]
impl NativeFrozenCapture for ActivityReader {
    type Frame = ActivityFrame<BackendPoint>;
    type Work = ClientReadMetrics;
    async fn observe(&mut self) -> Result<Self::Frame> {
        let frame = capture(&mut self.io, &self.host, self.port, &self.budget).await?;
        self.observed = true;
        Ok(frame)
    }
    async fn verify(&mut self) -> Result<bool> {
        Ok(self.observed)
    }
    fn query_count(&self) -> u32 {
        self.io.queries()
    }
    fn read_metrics(&self) -> Option<ClientReadMetrics> {
        self.io.metrics()
    }
    async fn close(&mut self) -> SourceShutdown {
        self.io.close().await
    }
}
async fn capture<R: NoticeRead>(
    reader: &mut R,
    host: &str,
    port: u16,
    budget: &CollectionBudget,
) -> Result<ActivityFrame<BackendPoint>> {
    let before = metadata::read(reader, host, port).await?;
    let notices = reader.notices();
    let sql = culprit_yugabyte_knowledge::activity::selected_query(budget.max_snapshot_rows as usize + 1);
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
        coverage.error_code = Some(ErrorCode::PermissionDenied);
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
        observations: observations.len() as u32,
        coverage,
    };
    if !snapshot.is_valid() {
        return Err(CollectionStop::SourceChanged.error());
    }
    Ok(ActivityFrame { context, snapshot, rows: observations })
}
