use super::{CollectionDescription, EngineFact, SnapshotDataset, TelemetryRecord};
use culprit_clickhouse_knowledge::evidence::ClickHouseObservation;
use culprit_clickhouse_knowledge::reads::{self, NativeRow, Operational, QualifiedOperationalPoint, ReadScope};
use culprit_model::SourceId;
use culprit_model::error::Result;
use culprit_model::error_detail::CollectionStop;
use culprit_protocol::{CapturedRead, CollectionDescriptionFields};

fn invalid() -> culprit_model::error::Error {
    CollectionStop::InvalidPage.error()
}

fn description(source: &CollectionDescription) -> Result<CollectionDescriptionFields<ReadScope>> {
    source.declared_snapshot(SnapshotDataset::Operational, |scope| {
        let focus = match scope {
            None => None,
            Some(EngineFact::Clickhouse(fact)) => Some(fact.investigation().ok_or_else(invalid)?),
            Some(_) => return Err(invalid()),
        };
        let scope = ReadScope::bind_operational(&source.target, &source.source, focus)?;
        Ok((SourceId::parse(&source.source)?, scope))
    })
}

pub(crate) fn check_header(source: &CollectionDescription) -> Result<()> {
    reads::check_operational_header(&description(source)?)
}

pub(crate) fn check_record(source: &CollectionDescription, record: &TelemetryRecord) -> Result<()> {
    source.qualified_columnar_point(record.operational().ok_or_else(invalid)?).map(|_| ())
}

fn observation(row: &crate::Observation) -> Result<&ClickHouseObservation> {
    let crate::ObservationBody::Engine(crate::facts::EngineFact::Clickhouse(
        culprit_clickhouse_knowledge::evidence::ClickhouseFact::Observation(point),
    )) = &row.body
    else {
        return Err(invalid());
    };
    Ok(point)
}

impl CollectionDescription {
    pub(crate) fn qualified_columnar_point<'a>(
        &self,
        row: &'a crate::Observation,
    ) -> Result<QualifiedOperationalPoint<'a>> {
        QualifiedOperationalPoint::bind(&description(self)?, observation(row).ok(), &row.source, &row.key)
    }
}

pub(crate) fn point_fits(point: &ClickHouseObservation, source: &CollectionDescription) -> bool {
    description(source)
        .is_ok_and(|description| reads::check_operational_header(&description).is_ok() && point.fits(&description))
}

pub fn check_capture(
    source: &CollectionDescription,
    records: &[TelemetryRecord],
    roster: &culprit_model::Roster,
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
    roster: &culprit_model::Roster,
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
    Operational::bind_snapshot(
        description(source)?,
        observations.into_iter().map(|row| (row.observed_sample(), observation(row).ok())),
        read_complete,
    )
}
