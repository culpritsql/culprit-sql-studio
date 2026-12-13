//! Attach the retained failed step to its own job outcome and cite that exact history row.
use super::super::{Explanation, IncidentHistoryEvidence, OriginalProjection, Result, TelemetryRecord, invalid};
use crate::evidence::NativeProjection;
use crate::telemetry::SourceObservation;
use culprit_model::locate_error;
use culprit_mssql::agent_jobs::incidents::failed_agent_run_steps;
use culprit_mssql::agent_jobs::{MssqlAgentMetadataRecheck, MssqlAgentObject};
use culprit_mssql::synthesis::agent_steps::annotate_failed_step;
use std::collections::BTreeMap;

pub struct FailedSteps<'a>(BTreeMap<(&'a str, usize), usize>);
impl<'a> FailedSteps<'a> {
    pub fn new(originals: &[&'a dyn OriginalProjection<NativeProjection>]) -> Self {
        let mut steps = BTreeMap::new();
        for &original in originals {
            let SourceObservation::Snapshot {
                snapshot,
                header: None,
                scope: Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlAgentJobsScope { metadata })),
            } = &original.source().observation
            else {
                continue;
            };
            if !original.is_read_complete()
                || !crate::telemetry::agent_metadata_matches_source(metadata, original.source(), snapshot)
                || metadata.recheck != MssqlAgentMetadataRecheck::Unchanged
                || !metadata.available(MssqlAgentObject::History)
            {
                continue;
            }
            let history = original.records().iter().enumerate().filter_map(|(position, record)| {
                let TelemetryRecord::Operational(row) = &record.row().record else { return None };
                let crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
                    crate::facts::MssqlFact::MssqlAgentHistory(point),
                )) = &row.body
                else {
                    return None;
                };
                (crate::telemetry::agent_accepts_row(metadata, snapshot, row)
                    && point.key().is_ok_and(|key| key == row.key))
                .then_some((position, point.as_ref()))
            });
            steps.extend(
                failed_agent_run_steps(history)
                    .into_iter()
                    .map(|(summary, step)| ((original.capture_manifest_sha256(), summary), step)),
            );
        }
        Self(steps)
    }
    pub fn annotate(
        &self,
        original: &dyn OriginalProjection<NativeProjection>,
        position: usize,
        answer: &mut Explanation,
    ) -> Result<()> {
        let Some(&step) = self.0.get(&(original.capture_manifest_sha256(), position)) else { return Ok(()) };
        let TelemetryRecord::Operational(row) = &original.records()[step].row().record else {
            return Err(locate_error!(invalid()));
        };
        let crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
            crate::facts::MssqlFact::MssqlAgentHistory(history),
        )) = &row.body
        else {
            return Err(locate_error!(invalid()));
        };
        let annotation = annotate_failed_step(history);
        answer.append_mechanism_message(annotation.detail_message);
        let reference = original.reference(step)?;
        answer.context_evidence.push(IncidentHistoryEvidence {
            label: annotation.evidence_label,
            capture: reference.capture_ref(),
            reference: Some(reference),
            availability: annotation.availability,
        });
        Ok(())
    }
}
