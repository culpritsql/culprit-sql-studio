//! Select a bounded file read and bind its native rows to the common snapshot pager.

use super::{SqliteBinding, recipes};
use crate::{TelemetryProvider, TelemetryRequest};
use culprit_core::{
    Observation, ObservationBody,
    read_adapter::{PageBinding, SnapshotRecord},
    telemetry::{
        BuiltinCaptureFiles, CollectionDescription, PagedSnapshotDescription, SourceObservation, TelemetryRecord,
        TelemetrySource,
    },
};
use culprit_model::Result;
use culprit_read::SnapshotSource;
use culprit_sqlite_knowledge::{
    reads,
    selected::{SelectedHeader, SelectedRow},
};

#[async_trait::async_trait]
impl TelemetryProvider for SqliteBinding {
    /// A file has no logins, so no read of it needs a right that a server could name.
    fn journal_sessions(&self, journal: std::sync::Arc<dyn culprit_protocol::lost_read::SessionJournal>) {
        self.0.journal_reads(journal);
    }
    async fn check_lost_read(
        &self,
        sessions: &culprit_protocol::lost_read::RecordedSessions,
    ) -> culprit_protocol::lost_read::ReadCheck {
        culprit_sqlite_host::native::lost_read(sessions)
    }
    fn telemetry_source(&self, input: TelemetryRequest<'_>) -> Result<Box<TelemetrySource>> {
        let request = input.require_ordinary()?;
        request.validate()?;
        let read = recipes::select(request)?;
        let request = recipes::bounded_request(request, read);
        let native = self.0.capture_reader(read, &request.budget)?;
        Ok(Box::new(SnapshotSource::new(native, SelectedPageBinding, &request)?))
    }
}

/// A file snapshot has one source. The selected native declaration supplies its name and dataset together.
struct SelectedPageBinding;

impl PageBinding<BuiltinCaptureFiles, SelectedHeader, SelectedRow> for SelectedPageBinding {
    fn description(&self, header: &SelectedHeader) -> Result<CollectionDescription> {
        header.read.require_file(&header.database, header.read.source)?;
        Ok(CollectionDescription::of_read(
            header.database.clone().into(),
            culprit_protocol::SourcePartition::Target,
            header.read.source,
            SourceObservation::paged(PagedSnapshotDescription {
                dataset: header.read.dataset.recorded(),
                observed_from: header.observed_from.as_str().into(),
                sources: vec![header.read.source.into()],
            }),
        ))
    }

    fn record(&self, row: SelectedRow, header: &SelectedHeader, _: &CollectionDescription) -> Result<SnapshotRecord> {
        Ok(SnapshotRecord { source: header.read.source.into(), record: bind_row(row)?, complete_scope: true })
    }
}

fn bind_row(row: SelectedRow) -> Result<TelemetryRecord> {
    Ok(match row {
        SelectedRow::Setting(row) => TelemetryRecord::Setting(row.into()),
        SelectedRow::Counters { source, counters } => TelemetryRecord::Operational(Observation::sample(
            source,
            counters.key()?,
            ObservationBody::CounterSet(counters),
        )),
        SelectedRow::Own { source, key, fact } => {
            TelemetryRecord::Operational(Observation::engine_sample(source, key, fact.into()))
        }
        SelectedRow::Catalog(evidence) => TelemetryRecord::from_catalog(reads::SCHEMA_SOURCE, evidence)?,
    })
}
