//! Replay the exact operational capture with the owner facts it recorded.
use super::*;
use crate::{
    Capability, DerivedQuery, Finding, Result, WindowClickHouseCapture, WindowTelemetry,
    evidence::{EvidenceCapture, NativeProjection},
    locate_error,
    retained_synthesis::collected_evidence::native_operations::OperationalProjection,
};
use culprit_evidence::original_projection::OriginalProjection;
use culprit_model::{Roster, error_detail::DeliveryProblem};

pub(crate) struct Projection;

impl OperationalProjection for Projection {
    fn populate(&self, read: &CapturedOperationalRead, snapshot: &mut Snapshot, roster: &Roster) -> Result<()> {
        let observations = checked_rows(&read.description, &read.observations, read.read_complete, roster)?;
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
        original: &dyn OriginalProjection<NativeProjection>,
        finding: &Finding,
    ) -> Result<Option<DerivedQuery>> {
        let [query] = finding.queries.as_slice() else {
            return Ok(None);
        };
        for (position, row) in original.records().iter().map(|row| &row.row().record).enumerate() {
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
        capture: &EvidenceCapture,
        original: DiagnosticCaptureRef,
        window: &mut WindowTelemetry,
        roster: &Roster,
    ) -> Result<()> {
        let source = capture.source();
        roster.require(&source.target.engine())?;
        let header = source.observation.snapshot().ok_or_else(|| locate_error!(DeliveryProblem::Integrity.error()))?;
        let observations = capture
            .records()
            .iter()
            .filter_map(|record| {
                let record = &record.row().record;
                record.clickhouse_observation()?;
                record.operational()
            })
            .map(|row| {
                checked_observation(source, row).cloned().map_err(|_| locate_error!(DeliveryProblem::Integrity.error()))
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
