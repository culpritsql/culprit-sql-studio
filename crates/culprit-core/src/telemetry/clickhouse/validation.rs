use super::*;
use culprit_clickhouse_knowledge::reads::{self, NativeRow, Operational, ReadScope};
use culprit_model::{SourceId, UtcInstant};
use culprit_protocol::{CapturedRead, CollectionDescriptionFields, ObservationFrame, Sample};

fn invalid() -> crate::Error {
    CollectionStop::InvalidPage.error()
}

pub(crate) fn protocol_partition(partition: &SourcePartition) -> culprit_protocol::SourcePartition {
    match partition {
        SourcePartition::Target => culprit_protocol::SourcePartition::Target,
        SourcePartition::InstanceLocal { member, epoch } => culprit_protocol::SourcePartition::InstanceLocal {
            member: member.clone().map(Into::into),
            epoch: epoch.clone(),
        },
    }
}

fn description(source: &CollectionDescription) -> Result<CollectionDescriptionFields<ReadScope>> {
    let SourceObservation::Snapshot { snapshot, header: None, scope } = &source.observation else {
        return Err(invalid());
    };
    if snapshot.dataset != SnapshotDataset::Operational {
        return Err(invalid());
    }
    let (target, scope) = match (&source.target, scope.as_ref(), source.source.as_str()) {
        (CollectionTarget::Shared(node), None, CLICKHOUSE_NODE_SOURCE) => {
            (culprit_protocol::CollectionTarget::Shared(node.clone().into()), ReadScope::Node)
        }
        (CollectionTarget::Database(target), None, CLICKHOUSE_OPERATIONAL_SOURCE) => {
            (culprit_protocol::CollectionTarget::Database(target.clone()), ReadScope::Database)
        }
        (
            CollectionTarget::Database(target),
            Some(crate::facts::EngineFact::Clickhouse(crate::facts::ClickhouseFact::ClickHouseInvestigationScope {
                focus,
            })),
            CLICKHOUSE_OPERATIONAL_SOURCE,
        ) => (
            culprit_protocol::CollectionTarget::Database(target.clone()),
            ReadScope::RecordedRequest { focus: focus.clone() },
        ),
        _ => return Err(invalid()),
    };
    let description = CollectionDescriptionFields {
        target,
        partition: protocol_partition(&source.partition),
        source: SourceId::parse(&source.source)?,
        observation: ObservationFrame::Snapshot {
            observed_from: UtcInstant::parse(&snapshot.observed_from)?,
            observed_until: UtcInstant::parse(&snapshot.observed_until)?,
            records: snapshot.records,
            sources: snapshot.sources.clone(),
        },
        continuity: culprit_model::SourceContinuity::Unverified,
        scope,
    };
    description.validate()?;
    Ok(description)
}

pub(crate) fn check_header(source: &CollectionDescription) -> Result<()> {
    reads::check_operational_header(&description(source)?)
}

pub(crate) fn check_record(source: &CollectionDescription, record: &TelemetryRecord) -> Result<()> {
    let TelemetryRecord::Operational(observation) = record else { return Err(invalid()) };
    let point = record.clickhouse_observation().ok_or_else(invalid)?;
    if !point.fits_source(source)
        || point.source_name() != observation.source
        || identity_key(&point.identity())? != observation.key
    {
        return Err(invalid());
    }
    Ok(())
}

/// Validate the native row before accepting an existing Core observation's saved route.
pub trait ClickHouseSourceFit {
    fn fits_source(&self, source: &CollectionDescription) -> bool;
}

impl ClickHouseSourceFit for ClickHouseObservation {
    fn fits_source(&self, source: &CollectionDescription) -> bool {
        description(source)
            .is_ok_and(|description| reads::check_operational_header(&description).is_ok() && self.fits(&description))
    }
}

pub(crate) fn check_capture(
    source: &CollectionDescription,
    records: &[TelemetryRecord],
    roster: &crate::Roster,
) -> Result<()> {
    let description = description(source)?;
    let ObservationFrame::Snapshot { observed_until, .. } = &description.observation else {
        return Err(invalid());
    };
    let mut rows = Vec::with_capacity(records.len());
    for record in records {
        let TelemetryRecord::Operational(observation) = record else { return Err(invalid()) };
        let row = record.clickhouse_observation().ok_or_else(invalid)?;
        rows.push(Sample {
            source: SourceId::parse(observation.source.as_str())?,
            key: observation.key.clone(),
            // The original union binds health samples to the completed acquisition frame.
            // Their native clocks remain in the row.
            observed_at: observed_until.clone(),
            row: row.clone(),
        });
    }
    let read = CapturedRead::<Operational> { description, rows, read_complete: true };
    reads::check_operational(&read, &read.description.target, &read.description.partition, roster)?;
    Ok(())
}
