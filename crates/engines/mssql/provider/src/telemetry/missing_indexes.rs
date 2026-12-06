//! Native optimizer recommendations and optional query links from the admitted database catalog.
use super::{
    database_observation::{DatabaseObservation, ObservedDatabase},
    subject::{DatabaseAuthority, Identity},
};
use crate::{
    SourceReadMetrics,
    conn::Pool,
    missing_indexes,
    read::{NativeRead, ReadSession, invalid_data, source_failure},
};
use culprit_model::{ErrorCode, Result, SourceState, StateSourceCoverage};
use culprit_mssql_knowledge::{
    catalog::missing_indexes::{MissingIndexFrame, MssqlMissingIndexSnapshot},
    read_sources::catalog::MISSING_INDEXES,
};
use culprit_protocol::{CollectionBudget, CollectionStop, SourceShutdown};
use culprit_read::NativeFrozenCapture;
use std::sync::Arc;

pub type MissingIndexCapture = Box<dyn NativeFrozenCapture<Frame = MissingIndexFrame, Work = SourceReadMetrics>>;
pub(crate) fn open(pool: Arc<Pool>, budget: &CollectionBudget, host: String, port: u16) -> Result<MissingIndexCapture> {
    let budget = super::streamed::catalog_budget(budget);
    let io = ReadSession::collection(pool, budget.clone())?;
    Ok(from_reader(io, &budget, host, port))
}
fn from_reader<R: NativeRead + 'static>(
    io: R,
    budget: &CollectionBudget,
    host: String,
    port: u16,
) -> MissingIndexCapture {
    Box::new(MissingIndexReader {
        io,
        max_rows: (budget.max_snapshot_rows as usize).min(super::MAX_BUFFERED_FAMILY_ROWS),
        host,
        port,
        observed: None,
    })
}
struct MissingIndexReader<R> {
    io: R,
    max_rows: usize,
    host: String,
    port: u16,
    observed: Option<ObservedDatabase>,
}
impl<R: NativeRead> MissingIndexReader<R> {
    async fn read(
        &mut self,
        database: &DatabaseObservation,
    ) -> Result<(StateSourceCoverage, Vec<MssqlMissingIndexSnapshot>)> {
        let source = MISSING_INDEXES.id.to_owned();
        if !database.metadata_visible {
            return Ok((StateSourceCoverage::unavailable(source, ErrorCode::PermissionDenied, None), vec![]));
        }
        if self.max_rows == 0 {
            return Err(CollectionStop::RowLimit.error());
        }
        database.owner.admit(&mut self.io).await?;
        let database_id = match &database.owner {
            Identity::CatalogDatabase(owner) => Some(owner.database_id()),
            Identity::Database { .. } => None,
            _ => return Err(invalid_data()),
        };
        match missing_indexes::read_for_database(&mut self.io, self.max_rows, database_id).await {
            Ok(read) => {
                let code = read.query_link_failure.map(|error| error.code);
                let mut coverage = StateSourceCoverage::observed(source, read.indexes.len() as u32, code.is_none());
                coverage.error_code = code;
                Ok((coverage, read.indexes.into_iter().map(|native| native.sample).collect()))
            }
            Err(error) => Ok((source_failure(source, error)?, vec![])),
        }
    }
}
#[async_trait::async_trait]
impl<R: NativeRead> NativeFrozenCapture for MissingIndexReader<R> {
    type Frame = MissingIndexFrame;
    type Work = SourceReadMetrics;
    async fn observe(&mut self) -> Result<MissingIndexFrame> {
        let started =
            DatabaseObservation::start(DatabaseAuthority::Catalog, &mut self.io, &self.host, self.port).await?;
        let (mut coverage, indexes) = self.read(&started).await?;
        let observed = started.finish(&mut self.io).await?;
        if !observed.metadata_visible && matches!(coverage.state, SourceState::Empty | SourceState::Collected) {
            coverage.state = SourceState::Partial;
            coverage.complete_scope = false;
            coverage.error_code = Some(ErrorCode::PermissionDenied);
        }
        let local = matches!(observed.owner, Identity::CatalogDatabase(_));
        let frame = MissingIndexFrame {
            target: observed.owner.target(),
            partition: observed.owner.partition()?,
            window: observed.window.clone(),
            local,
            coverage,
            indexes,
        };
        self.observed = Some(observed);
        Ok(frame)
    }
    async fn verify(&mut self) -> Result<bool> {
        self.observed.as_ref().ok_or_else(invalid_data)?.verify(&mut self.io, &self.host, self.port).await
    }
    fn query_count(&self) -> u32 {
        self.io.queries()
    }
    fn read_metrics(&self) -> Option<SourceReadMetrics> {
        self.io.source_metrics()
    }
    async fn close(&mut self) -> SourceShutdown {
        self.io.close().await
    }
}

#[cfg(test)]
pub(in crate::telemetry) fn fixture<R: NativeRead + 'static>(
    io: R,
    request: &culprit_core::telemetry::CollectionRequest,
) -> Result<Box<dyn culprit_core::telemetry::TelemetrySource>> {
    let mut request = request.clone();
    request.budget = super::streamed::catalog_budget(&request.budget);
    let native = from_reader(io, &request.budget, "fixture.invalid".into(), 1433);
    Ok(Box::new(culprit_core::facts::mssql::bind_missing_index_capture(
        native,
        &request,
        culprit_core::facts::mssql::bind_reader_work,
    )?))
}
