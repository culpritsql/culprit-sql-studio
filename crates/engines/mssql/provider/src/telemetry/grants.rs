use super::streamed::{SnapshotAcquisition, SnapshotRecipe};
use crate::{
    grants::{Layout, decode, select_sql},
    read::NativeRead,
    value::Rec,
};
use culprit_core::{Result, Source, telemetry::*};
use culprit_mssql_knowledge::dataset::MssqlDataset;
pub(super) struct Grants;
#[async_trait::async_trait]
impl SnapshotRecipe for Grants {
    type Layout = Layout;
    const DATASET: SnapshotDataset = SnapshotDataset::Mssql(MssqlDataset::StatementGrants);
    const NAME: &'static str = crate::sources::GRANTS.name;
    const SOURCE: &'static Source = &crate::sources::GRANTS;
    const ACQUISITION: SnapshotAcquisition = SnapshotAcquisition::AzureDatabaseCache;
    async fn layout<R: NativeRead>(&self, reader: &mut R, _budget: &CollectionBudget) -> Result<Option<Layout>> {
        Layout::read(reader).await
    }
    fn query(&self, layout: &Layout) -> String {
        select_sql(layout, 0)
    }
    fn complete_record_scope(&self, record: &TelemetryRecord) -> bool {
        matches!(record,TelemetryRecord::Operational(culprit_core::Observation { body:culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(culprit_core::facts::MssqlFact::MssqlStatementGrants(grants))), .. }) if grants.context.identity.has_plan_handle())
    }
    fn decode(&self, row: &Rec, layout: &Layout, _source: &CollectionDescription) -> Result<TelemetryRecord> {
        let grants = decode(row, layout)?;
        Ok(TelemetryRecord::Operational(culprit_core::Observation::sample(
            Self::SOURCE.name,
            grants.context.identity.key()?,
            culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                culprit_core::facts::MssqlFact::MssqlStatementGrants(Box::new(grants)),
            )),
        )))
    }
}
