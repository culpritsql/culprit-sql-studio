//! Replay the exact operational capture with the owner facts it recorded.
use super::*;
use crate::{
    Capability, DerivedQuery, Finding, Result, WindowClickHouseCapture, WindowTelemetry, locate_error,
    synthesis_operational::OperationalFacts,
};
use culprit_model::error_detail::DeliveryProblem;
use culprit_protocol::{OperationalMeaning, OperationalRows, OperationalWindow};

pub(crate) static RECORDED_PROJECTION: Projection = Projection { roster: None };

pub(crate) struct Projection {
    roster: Option<std::sync::Arc<culprit_model::Roster>>,
}

impl Projection {
    pub(crate) fn declared(roster: std::sync::Arc<culprit_model::Roster>) -> Self {
        Self { roster: Some(roster) }
    }
}

fn validated<'a>(row: &'a crate::Observation, source: &CollectionDescription) -> Result<&'a ClickHouseObservation> {
    let crate::ObservationBody::Engine(crate::facts::EngineFact::Clickhouse(
        crate::facts::ClickhouseFact::Observation(point),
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

impl OperationalMeaning<OperationalFacts> for Projection {
    fn populate(&self, read: &CapturedOperationalRead, snapshot: &mut Snapshot) -> Result<()> {
        if let Some(roster) = &self.roster {
            let source = &read.description;
            if read.read_complete {
                let records = read.observations.iter().cloned().map(TelemetryRecord::Operational).collect::<Vec<_>>();
                crate::facts::clickhouse::check_operational_capture(source, &records, roster)?;
            } else {
                crate::facts::clickhouse::check_operational_header(source)?;
            }
        }

        let observations = read
            .observations
            .iter()
            .map(|row| validated(row, &read.description).cloned())
            .collect::<Result<Vec<_>>>()?;
        let (workload, native) =
            super::split_workload(ClickHouseObservation::project_captured_workload(&observations)?)?;
        snapshot.set_portable_workload(workload, native)?;
        if snapshot.workload.is_some() {
            snapshot.server.capabilities.push(Capability::ClickHouseQueryLog);
        }
        crate::facts::clickhouse::set_observations(snapshot, observations);
        Ok(())
    }

    fn includes(&self, row: &TelemetryRecord, finding: &Finding) -> bool {
        finding.check == "clickhouse-health"
            && row
                .clickhouse_observation()
                .and_then(ClickHouseObservation::incident_subject)
                .is_some_and(|subject| finding.id.strip_prefix("clickhouse-health:") == Some(subject.as_str()))
    }

    /// A representative belongs to a single recorded family and its own capture interval.
    fn representative(
        &self,
        original: &dyn OperationalRows<TelemetryRecord>,
        finding: &Finding,
    ) -> Result<Option<DerivedQuery>> {
        let [query] = finding.queries.as_slice() else {
            return Ok(None);
        };
        for (position, row) in original.rows().enumerate() {
            if let Some(point @ ClickHouseObservation::QueryFamily(family)) = row.clickhouse_observation()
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
        capture: OperationalWindow<'_, CollectionDescription, TelemetryRecord>,
        window: &mut WindowTelemetry,
    ) -> Result<()> {
        let source = capture.source;
        let header = source.observation.snapshot().ok_or_else(|| locate_error!(DeliveryProblem::Integrity.error()))?;
        let observations = capture
            .rows
            .filter_map(|record| match record {
                TelemetryRecord::Operational(row)
                    if matches!(
                        row.body,
                        crate::ObservationBody::Engine(crate::facts::EngineFact::Clickhouse(
                            crate::facts::ClickhouseFact::Observation(_)
                        ))
                    ) =>
                {
                    Some(validated(row, source).cloned())
                }
                _ => None,
            })
            .collect::<Result<_>>()?;
        window.clickhouse.push(WindowClickHouseCapture {
            original: capture.original,
            observed_from: header.observed_from.clone(),
            observed_until: header.observed_until.clone(),
            sources: header.sources.clone(),
            read_complete: capture.read_complete,
            observations,
        });
        Ok(())
    }
}
