use super::streamed::{SnapshotAcquisition, SnapshotRecipe};
use crate::{read::NativeRead, statistics, value::Rec};
use culprit_core::{Result, Source, telemetry::*};
pub(super) struct Statistics;
#[async_trait::async_trait]
impl SnapshotRecipe for Statistics {
    type Layout = ();
    const DATASET: SnapshotDataset = SnapshotDataset::Statistics;
    const NAME: &'static str = "statistics-state";
    const SOURCE: &'static Source = &crate::sources::STATISTICS;
    const ACQUISITION: SnapshotAcquisition = SnapshotAcquisition::DatabaseCatalog;
    const REQUIRES_FULL_METADATA: bool = true;
    async fn layout<R: NativeRead>(&self, _reader: &mut R, _budget: &CollectionBudget) -> Result<Option<()>> {
        Ok(Some(()))
    }
    fn query(&self, _: &()) -> String {
        statistics::select_sql()
    }
    fn complete_record_scope(&self, record: &TelemetryRecord) -> bool {
        matches!(record,TelemetryRecord::Operational(culprit_core::Observation { body:culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(culprit_core::facts::MssqlFact::MssqlStatistics(statistics))), .. }) if statistics.properties_available)
    }
    fn decode(&self, row: &Rec, _: &(), _source: &CollectionDescription) -> Result<TelemetryRecord> {
        let statistics = culprit_mssql_knowledge::catalog::statistics::MssqlStatisticsSnapshot::decode(row)?;
        Ok(TelemetryRecord::Operational(culprit_core::Observation::sample(
            Self::SOURCE.name,
            statistics.key()?,
            culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                culprit_core::facts::MssqlFact::MssqlStatistics(Box::new(statistics)),
            )),
        )))
    }
}
