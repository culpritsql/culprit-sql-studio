//! An explicit unqualified source reuses the common streamed snapshot's one native owner.
use super::streamed::{SnapshotAcquisition, SnapshotRecipe};
use crate::{
    read::{NativeRead, ReadError, invalid_data},
    value::Rec,
};
use culprit_core::{Result, Source, telemetry::*};
use culprit_mssql_knowledge::resources::hyperscale_log_components::{
    COMPONENTS, HYPERSCALE_LOG_COMPONENTS_SOURCE, LAYOUT, Layout,
};
use culprit_mssql_knowledge::{dataset::MssqlDataset, source_read::MssqlQuestion};

pub(super) struct HyperscaleLogComponents;
#[cfg(test)]
pub(super) const STANDALONE_QUERY_COUNT: u32 = 8;

pub(super) fn bounded_budget(caller: &CollectionBudget) -> CollectionBudget {
    culprit_mssql_knowledge::resources::hyperscale_log_components::bounded_budget(
        caller,
        crate::read::ReadSession::SESSION_SETUP_QUERIES,
    )
}

async fn read_layout(reader: &mut impl NativeRead) -> Result<Layout> {
    let rows = reader.query(LAYOUT, vec![], 1).await.map_err(ReadError::into_error)?;
    let [row] = rows.as_slice() else { return Err(invalid_data()) };
    Layout::decode(row)
}

#[async_trait::async_trait]
impl SnapshotRecipe for HyperscaleLogComponents {
    type Layout = Layout;
    const ACQUISITION: SnapshotAcquisition = SnapshotAcquisition::AzureDatabaseCache;
    const DATASET: SnapshotDataset = SnapshotDataset::Mssql(MssqlDataset::HyperscaleLogComponents);
    const NAME: &'static str = HYPERSCALE_LOG_COMPONENTS_SOURCE;
    const SOURCE_READ: Option<SourceReadQuestion> =
        Some(SourceReadQuestion::Mssql(MssqlQuestion::HyperscaleLogComponents));
    const SOURCE: &'static Source = &crate::sources::HYPERSCALE_LOG_COMPONENTS;
    async fn layout<R: NativeRead>(&self, reader: &mut R, _: &CollectionBudget) -> Result<Option<Layout>> {
        read_layout(reader).await.map(Some)
    }
    fn query(&self, _: &Layout) -> String {
        COMPONENTS.into()
    }
    fn decode(&self, row: &Rec, layout: &Layout, source: &CollectionDescription) -> Result<TelemetryRecord> {
        if source.observation.collection() != TelemetryCollection::Snapshot(Self::DATASET) {
            return Err(invalid_data());
        }
        let point = layout.component(row, source.target.database().ok_or_else(invalid_data)?)?;
        Ok(TelemetryRecord::Operational(culprit_core::Observation::sample(
            Self::SOURCE.name,
            point.key()?,
            culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                culprit_core::facts::MssqlFact::HyperscaleLogComponent(Box::new(point)),
            )),
        )))
    }
    async fn recheck<R: NativeRead>(&self, reader: &mut R, layout: &Layout) -> Result<()> {
        if &read_layout(reader).await? != layout {
            return Err(CollectionStop::SourceChanged.error());
        }
        Ok(())
    }
}
#[cfg(test)]
pub(super) mod tests;
