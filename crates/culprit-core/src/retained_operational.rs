//! The union installs the concrete operational interpretations used by retained readers.
use culprit_model::{Result, Roster, SourceId};
use culprit_protocol::{MeaningKey, OperationalDomain, OperationalMeaning};
use std::sync::Arc;

use crate::{DerivedQuery, Finding, SnapshotDraft as Snapshot, WindowTelemetry, telemetry::*};

pub struct OperationalFacts;

impl OperationalDomain for OperationalFacts {
    type Read = CapturedOperationalRead;
    type Snapshot = Snapshot;
    type Row = TelemetryRecord;
    type Finding = Finding;
    type Query = DerivedQuery;
    type Window = WindowTelemetry;
    type Description = CollectionDescription;
}

pub type OperationalProjector = dyn OperationalMeaning<OperationalFacts>;

pub fn declared(roster: Arc<Roster>) -> Result<Option<(MeaningKey, Arc<OperationalProjector>)>> {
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

pub fn recorded(source: &CollectionDescription) -> Option<&'static OperationalProjector> {
    if is_clickhouse_operational_source(&source.source) && source.observation.snapshot().is_some() {
        Some(&crate::facts::clickhouse::retained::RECORDED_PROJECTION)
    } else {
        None
    }
}
