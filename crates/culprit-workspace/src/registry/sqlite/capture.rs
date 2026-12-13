//! Frame settled file observations for the host snapshot pager.

use super::{SqliteBinding, recipes};
use culprit_core::{
    TelemetryProvider,
    facts::sqlite::selected::bind_rows,
    read_adapter::{SnapshotBuffer, SnapshotReader, SnapshotRecheck, SnapshotRecord, SnapshotSource},
    telemetry::*,
};
use culprit_model::error::{Error, ErrorCode, Result};
use culprit_model::{error_detail::CollectionStop, time::SourceContinuity};
use culprit_protocol::SnapshotScope;
use culprit_protocol::{SourcePartition, SourceShutdown};
use culprit_read::ReadBatch;
use culprit_sqlite_provider::CaptureReader;

fn invalid() -> Error {
    CollectionStop::InvalidPage.error()
}

#[async_trait::async_trait]
impl TelemetryProvider for SqliteBinding {
    fn telemetry_source(
        &self,
        input: culprit_core::TelemetryRequest<'_>,
    ) -> Result<Box<dyn culprit_core::telemetry::TelemetrySource>> {
        let request = input.require_ordinary()?;
        request.validate()?;
        request.subject.require_database()?;
        let recipe = recipes::select(request)
            .ok_or_else(|| Error::new(ErrorCode::Unsupported, culprit_model::t!("collection.unsupported")))?;
        let request = recipe.bounded_request(request);
        let native = self.0.capture_reader(recipe.native_dataset, &request.budget)?;
        Ok(Box::new(SnapshotSource::new(
            Reader { native, dataset: recipe.dataset, records: None, observed_until: String::new(), scope: None },
            &request,
        )?))
    }
}

struct Reader {
    native: CaptureReader,
    dataset: SnapshotDataset,
    records: Option<SnapshotBuffer>,
    observed_until: String,
    scope: Option<SnapshotScope>,
}

#[async_trait::async_trait]
impl SnapshotReader for Reader {
    type Row = SnapshotRecord;
    async fn describe(&mut self, request: &CollectionRequest) -> Result<CollectionDescription> {
        let captured = self.native.observe().await?;
        let source = captured.source;
        let selection = captured.selection;
        let records = bind_rows(selection.rows)?
            .into_iter()
            .map(|record| SnapshotRecord { source: source.into(), record, complete_scope: true })
            .collect();
        self.records = Some(SnapshotBuffer::new(records, &request.budget)?);
        self.observed_until = selection.until.as_str().into();
        self.scope = Some(if selection.applicable {
            SnapshotScope::Available { source: source.into(), complete: true, error_code: None }
        } else {
            SnapshotScope::NotApplicable { source: source.into() }
        });
        Ok(CollectionDescription {
            partition: SourcePartition::Target,
            target: captured.database.into(),
            source: source.into(),
            continuity: SourceContinuity::Unverified,
            observation: SourceObservation::paged(PagedSnapshotDescription {
                dataset: self.dataset,
                observed_from: selection.from.as_str().into(),
                sources: vec![source.into()],
            }),
        })
    }
    async fn begin(&mut self, _: &CollectionRequest) -> Result<()> {
        Ok(())
    }
    async fn next_batch(&mut self) -> Result<ReadBatch<SnapshotRecord>> {
        self.records.as_mut().ok_or_else(invalid)?.next_batch()
    }
    fn decode(&self, row: &SnapshotRecord, _: &CollectionDescription) -> Result<SnapshotRecord> {
        Ok(row.clone())
    }
    async fn recheck(&mut self, _: &CollectionDescription) -> Result<SnapshotRecheck> {
        Ok(SnapshotRecheck {
            settings_context: None,
            execution: None,
            unchanged: self.native.file_unchanged(),
            observed_until: self.observed_until.clone(),
            scopes: vec![self.scope.take().ok_or_else(invalid)?],
        })
    }
    fn query_count(&self) -> u32 {
        self.native.query_count()
    }
    fn read_metrics(&self) -> Option<ReadWorkMetrics> {
        self.native.read_metrics().map(Into::into)
    }
    async fn close(&mut self) -> SourceShutdown {
        self.native.shutdown()
    }
}
