use super::*;
use culprit_core::evidence::EvidenceCapture;
use culprit_core::evidence::NativeProjection;
use culprit_core::{Capability, WindowClickHouseCapture, locate_error};

pub(super) static LEGACY_PROJECTION: Projection = Projection { roster: None };

pub(super) struct Projection {
    roster: Option<std::sync::Arc<culprit_model::Roster>>,
}

impl Projection {
    pub(super) fn declared(roster: std::sync::Arc<culprit_model::Roster>) -> Self {
        Self { roster: Some(roster) }
    }
}

fn validated<'a>(
    row: &'a culprit_core::Observation,
    source: &CollectionDescription,
) -> Result<&'a ClickHouseObservation> {
    let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Clickhouse(
        culprit_core::facts::ClickhouseFact::Observation(point),
    )) = &row.body
    else {
        return Err(locate_error!(DeliveryProblem::Integrity.error()));
    };
    if point.is_valid()
        && point.fits_source(source)
        && row.source == point.source_name()
        && point.identity().key()? == row.key
    {
        Ok(point)
    } else {
        Err(locate_error!(DeliveryProblem::Integrity.error()))
    }
}

impl OperationalProjection for Projection {
    fn populate(&self, read: &CapturedOperationalRead, snapshot: &mut Snapshot) -> Result<()> {
        if let Some(roster) = &self.roster {
            let source = &read.description;
            if read.read_complete {
                let records = read.observations.iter().cloned().map(TelemetryRecord::Operational).collect::<Vec<_>>();
                culprit_core::facts::clickhouse::check_operational_capture(source, &records, roster)?;
            } else {
                culprit_core::facts::clickhouse::check_operational_header(source)?;
            }
        }

        let observations = read
            .observations
            .iter()
            .map(|row| validated(row, &read.description).cloned())
            .collect::<Result<Vec<_>>>()?;
        snapshot.workload = ClickHouseObservation::captured_workload(&observations)?;
        if snapshot.workload.is_some() {
            snapshot.server.capabilities.push(Capability::ClickHouseQueryLog);
        }
        culprit_core::facts::clickhouse::set_observations(snapshot, observations);
        Ok(())
    }

    fn includes(&self, row: &TelemetryRecord, finding: &Finding) -> bool {
        finding.check == "clickhouse-health"
            && row
                .clickhouse_observation()
                .and_then(ClickHouseObservation::incident_subject)
                .is_some_and(|subject| finding.id.strip_prefix("clickhouse-health:") == Some(&subject))
    }

    /// A representative belongs to a single recorded family and its own capture interval.
    fn representative(
        &self,
        original: &dyn OriginalProjection<NativeProjection>,
        finding: &Finding,
    ) -> Result<Option<DerivedQuery>> {
        let [query] = finding.queries.as_slice() else {
            return Ok(None);
        };
        for (position, row) in original.records().iter().enumerate() {
            if let Some(point @ ClickHouseObservation::QueryFamily(family)) = row.row().record.clickhouse_observation()
                && family.family == query.id
            {
                return Ok(Some(DerivedQuery {
                    identity: NativeQueryIdentity {
                        query_id: family.family.clone(),
                        qualifiers: point.identity().qualifiers,
                    },
                    reference: original.reference(position)?,
                    sql: family.sample.clone(),
                }));
            }
        }
        Ok(None)
    }

    fn append_window(
        &self,
        capture: &EvidenceCapture,
        original: DiagnosticCaptureRef,
        window: &mut WindowTelemetry,
    ) -> Result<()> {
        let source = capture.source();
        let header = source.observation.snapshot().ok_or_else(|| locate_error!(DeliveryProblem::Integrity.error()))?;
        let observations = capture
            .records()
            .iter()
            .filter_map(|record| match &record.row().record {
                TelemetryRecord::Operational(row)
                    if matches!(
                        row.body,
                        culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Clickhouse(
                            culprit_core::facts::ClickhouseFact::Observation(_)
                        ))
                    ) =>
                {
                    Some(validated(row, source).cloned())
                }
                _ => None,
            })
            .collect::<Result<_>>()?;
        window.clickhouse.push(WindowClickHouseCapture {
            original,
            observed_from: header.observed_from.clone(),
            observed_until: header.observed_until.clone(),
            sources: header.sources.clone(),
            read_complete: capture.is_read_complete(),
            observations,
        });
        Ok(())
    }
}
