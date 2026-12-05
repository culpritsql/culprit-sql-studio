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
    checked_observation(source, record.operational().ok_or_else(invalid)?).map(|_| ())
}

fn observation(row: &crate::Observation) -> Result<&ClickHouseObservation> {
    let crate::ObservationBody::Engine(crate::facts::EngineFact::Clickhouse(
        crate::facts::ClickhouseFact::Observation(point),
    )) = &row.body
    else {
        return Err(invalid());
    };
    Ok(point)
}

pub(crate) fn checked_observation<'a>(
    source: &CollectionDescription,
    row: &'a crate::Observation,
) -> Result<&'a ClickHouseObservation> {
    let description = description(source)?;
    reads::check_operational_header(&description)?;
    let point = observation(row)?;
    reads::operational_row_matches(&description, point, &row.source, &row.key).then_some(point).ok_or_else(invalid)
}

pub(crate) fn point_fits(point: &ClickHouseObservation, source: &CollectionDescription) -> bool {
    description(source)
        .is_ok_and(|description| reads::check_operational_header(&description).is_ok() && point.fits(&description))
}

pub(crate) fn check_capture(
    source: &CollectionDescription,
    records: &[TelemetryRecord],
    roster: &crate::Roster,
) -> Result<()> {
    checked_rows(source, operational_rows(records)?, true, roster).map(drop)
}

pub(crate) fn qualify_captured_observations<'a>(
    source: &CollectionDescription,
    records: impl IntoIterator<Item = &'a TelemetryRecord>,
    read_complete: bool,
) -> Result<Vec<ClickHouseObservation>> {
    let read = capture_read(source, operational_rows(records)?, read_complete)?;
    reads::qualify_operational(&read, &read.description.target, &read.description.partition)?;
    Ok(read.rows.into_iter().map(|sample| sample.row).collect())
}

fn operational_rows<'a>(records: impl IntoIterator<Item = &'a TelemetryRecord>) -> Result<Vec<&'a crate::Observation>> {
    records.into_iter().map(|record| record.operational().ok_or_else(invalid)).collect()
}

pub(crate) fn checked_rows<'a>(
    source: &CollectionDescription,
    observations: impl IntoIterator<Item = &'a crate::Observation>,
    read_complete: bool,
    roster: &crate::Roster,
) -> Result<Vec<ClickHouseObservation>> {
    let read = capture_read(source, observations, read_complete)?;
    reads::check_operational(&read, &read.description.target, &read.description.partition, roster)?;
    Ok(read.rows.into_iter().map(|sample| sample.row).collect())
}

fn capture_read<'a>(
    source: &CollectionDescription,
    observations: impl IntoIterator<Item = &'a crate::Observation>,
    read_complete: bool,
) -> Result<CapturedRead<Operational>> {
    let description = description(source)?;
    let ObservationFrame::Snapshot { observed_until, .. } = &description.observation else {
        return Err(invalid());
    };
    let mut rows = Vec::new();
    for row in observations {
        rows.push(Sample {
            source: SourceId::parse(row.source.as_str()).map_err(|_| invalid())?,
            key: row.key.clone(),
            // The original union binds health samples to the completed acquisition frame.
            // Their native clocks remain in the row.
            observed_at: observed_until.clone(),
            row: observation(row)?.clone(),
        });
    }
    Ok(CapturedRead::<Operational> { description, rows, read_complete })
}
