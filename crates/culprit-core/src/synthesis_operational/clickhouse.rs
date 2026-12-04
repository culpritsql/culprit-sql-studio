use super::*;
use culprit_model::{Result, Roster, SourceId};
use culprit_protocol::MeaningKey;
use std::sync::Arc;

impl OperationalFacts {
    pub fn declared_meaning(roster: Arc<Roster>) -> Result<Option<(MeaningKey, Arc<OperationalProjector>)>> {
        let owner = crate::engine_ids::CLICKHOUSE;
        if roster.resolve(&owner).is_err() {
            return Ok(None);
        }
        let dataset = SnapshotDataset::Operational;
        Ok(Some((
            MeaningKey {
                owner,
                stream: dataset.stream(),
                dataset: dataset.qualified_name()?,
                source: SourceId::parse(CLICKHOUSE_OPERATIONAL_SOURCE)?,
            },
            Arc::new(crate::facts::clickhouse::retained::Projection::declared(roster)),
        )))
    }

    pub fn recorded_meaning(source: &CollectionDescription) -> Option<&'static OperationalProjector> {
        if is_clickhouse_operational_source(&source.source) && source.observation.snapshot().is_some() {
            Some(&crate::facts::clickhouse::retained::RECORDED_PROJECTION)
        } else {
            None
        }
    }
}
